-- 005_partitions_and_quotas.sql
-- Rolling per-account device state, atomic rate / quota counters, telemetry
-- partition maintenance and evidence retention.

-- ---------------------------------------------------------------------------
-- Account x device observations
-- ---------------------------------------------------------------------------

-- One row per (account, physical device key) with its most recent network
-- context. Backs the regional-pricing geo-history check, the new-device /
-- unusual-geo takeover check and the 7 / 30 day distinct-device and geo
-- dispersion counts used for account-sharing detection.
CREATE TABLE account_device_observations (
    site_id         uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    account_id      text NOT NULL,
    device_key      text NOT NULL,
    country         char(2),
    asn             integer,
    ip_subnet       cidr,
    is_vpn_or_proxy boolean NOT NULL DEFAULT false,
    first_seen_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz NOT NULL DEFAULT now(),
    hit_count       bigint NOT NULL DEFAULT 1,
    PRIMARY KEY (site_id, account_id, device_key)
);

CREATE INDEX idx_account_device_observations_recent
    ON account_device_observations (site_id, account_id, last_seen_at DESC);
CREATE INDEX idx_account_device_observations_device
    ON account_device_observations (site_id, device_key, last_seen_at DESC);

-- ---------------------------------------------------------------------------
-- Rate and quota counters
-- ---------------------------------------------------------------------------

-- Fixed-window counters bumped with a single atomic statement:
--     INSERT INTO rate_and_quota_counters (site_id, bucket_type, bucket_key, window_start)
--     VALUES ($1, $2, $3, $4)
--     ON CONFLICT (site_id, bucket_type, bucket_key, window_start)
--     DO UPDATE SET count = rate_and_quota_counters.count + 1, updated_at = now()
--     RETURNING count;
-- The fillfactor leaves room for heap-only updates of these hot rows.
CREATE TABLE rate_and_quota_counters (
    site_id      uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    bucket_type  text NOT NULL
                 CHECK (bucket_type IN ('paywall_meter', 'sms_otp_device', 'sms_otp_subnet',
                                        'collision_tier_incentive_budget', 'mx_domain_signup_surge',
                                        'login_stuffing_device')),
    bucket_key   text NOT NULL,
    window_start timestamptz NOT NULL,
    count        integer NOT NULL DEFAULT 1,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (site_id, bucket_type, bucket_key, window_start)
) WITH (fillfactor = 70);

-- ---------------------------------------------------------------------------
-- Telemetry partitions
-- ---------------------------------------------------------------------------

-- Catch-all for rows outside every weekly partition (back-filled history for
-- replay, clock skew, a missed maintenance run). Rows are adopted into a weekly
-- partition when one is created for their range.
CREATE TABLE telemetry_events_default PARTITION OF telemetry_events DEFAULT;

-- Creates the weekly partition (Monday 00:00 UTC, 168 hours) that contains
-- p_ts. Returns the new partition name, or NULL when it already exists.
--
-- The child is built detached, receives any matching rows parked in the
-- default partition, and is then attached, so the parent table itself is never
-- locked exclusively.
CREATE FUNCTION ensure_telemetry_partition(p_ts timestamptz)
RETURNS text
LANGUAGE plpgsql
AS $$
DECLARE
    v_parent  regclass := to_regclass('telemetry_events');
    v_schema  name;
    v_default regclass;
    v_lo      timestamptz := date_trunc('week', p_ts, 'UTC');
    v_hi      timestamptz := date_trunc('week', p_ts, 'UTC') + interval '168 hours';
    v_name    text;
BEGIN
    IF v_parent IS NULL THEN
        RAISE EXCEPTION 'telemetry_events is not visible on the current search_path';
    END IF;
    IF p_ts IS NULL THEN
        RAISE EXCEPTION 'p_ts must not be null';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended('telemetry_events_partition_maintenance', 0));

    v_name := 'telemetry_events_y' || to_char(v_lo AT TIME ZONE 'UTC', 'IYYY"w"IW');

    SELECT n.nspname
    INTO v_schema
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.oid = v_parent;

    IF EXISTS (
        SELECT 1
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = v_parent
          AND c.relname = v_name
    ) THEN
        RETURN NULL;
    END IF;

    SELECT NULLIF(p.partdefid, 0)::regclass
    INTO v_default
    FROM pg_partitioned_table p
    WHERE p.partrelid = v_parent;

    EXECUTE format('CREATE TABLE %I.%I (LIKE %s INCLUDING DEFAULTS INCLUDING CONSTRAINTS)',
                   v_schema, v_name, v_parent);

    IF v_default IS NOT NULL THEN
        EXECUTE format(
            'WITH moved AS (DELETE FROM %s WHERE created_at >= %L AND created_at < %L RETURNING *) '
            'INSERT INTO %I.%I SELECT * FROM moved',
            v_default, v_lo, v_hi, v_schema, v_name);
    END IF;

    EXECUTE format('ALTER TABLE %s ATTACH PARTITION %I.%I FOR VALUES FROM (%L) TO (%L)',
                   v_parent, v_schema, v_name, v_lo, v_hi);

    RETURN v_name;
END;
$$;

-- Idempotent partition upkeep; schedule it at least weekly.
--   * creates the weekly partitions covering [now - 2 weeks, now + p_weeks_ahead weeks]
--   * drops weekly partitions whose upper bound is older than p_retain_days
--   * purges rows of the same age from the default partition, so retention is
--     uniform regardless of where a row was stored
-- Returns one row per change. Dropping takes a brief exclusive lock on
-- telemetry_events: callers on a busy system should SET LOCAL lock_timeout.
CREATE FUNCTION maintain_telemetry_partitions(p_retain_days integer DEFAULT 75, p_weeks_ahead integer DEFAULT 4)
RETURNS TABLE (action text, partition_name text, detail text)
LANGUAGE plpgsql
AS $$
DECLARE
    v_parent    regclass := to_regclass('telemetry_events');
    v_default   regclass;
    v_now       timestamptz := now();
    v_cutoff    timestamptz;
    v_this_week timestamptz;
    v_lo        timestamptz;
    v_upper     timestamptz;
    v_created   text;
    v_rows      bigint;
    v_part      record;
BEGIN
    IF v_parent IS NULL THEN
        RAISE EXCEPTION 'telemetry_events is not visible on the current search_path';
    END IF;
    IF p_retain_days IS NULL OR p_retain_days < 1 THEN
        RAISE EXCEPTION 'p_retain_days must be >= 1, got %', p_retain_days;
    END IF;
    IF p_weeks_ahead IS NULL OR p_weeks_ahead < 0 THEN
        RAISE EXCEPTION 'p_weeks_ahead must be >= 0, got %', p_weeks_ahead;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended('telemetry_events_partition_maintenance', 0));

    v_cutoff := v_now - make_interval(days => p_retain_days);
    v_this_week := date_trunc('week', v_now, 'UTC');

    FOR i IN -2 .. p_weeks_ahead LOOP
        v_lo := v_this_week + make_interval(hours => 168 * i);
        -- never create a partition that retention would drop straight away
        CONTINUE WHEN v_lo + interval '168 hours' < v_cutoff;
        v_created := ensure_telemetry_partition(v_lo);
        IF v_created IS NOT NULL THEN
            action := 'created';
            partition_name := v_created;
            detail := format('[%s, %s)', v_lo, v_lo + interval '168 hours');
            RETURN NEXT;
        END IF;
    END LOOP;

    SELECT NULLIF(p.partdefid, 0)::regclass
    INTO v_default
    FROM pg_partitioned_table p
    WHERE p.partrelid = v_parent;

    FOR v_part IN
        SELECT c.oid::regclass AS rel,
               c.relname,
               pg_get_expr(c.relpartbound, c.oid) AS bound
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = v_parent
          AND c.oid IS DISTINCT FROM v_default::oid
        ORDER BY c.relname
    LOOP
        v_upper := (regexp_match(v_part.bound, 'TO \(''([^'']+)''\)'))[1]::timestamptz;
        IF v_upper IS NOT NULL AND v_upper < v_cutoff THEN
            EXECUTE format('DROP TABLE %s', v_part.rel);
            action := 'dropped';
            partition_name := v_part.relname;
            detail := format('upper bound %s', v_upper);
            RETURN NEXT;
        END IF;
    END LOOP;

    IF v_default IS NOT NULL THEN
        EXECUTE format('DELETE FROM %s WHERE created_at < %L', v_default, v_cutoff);
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        IF v_rows > 0 THEN
            action := 'purged_default_rows';
            SELECT c.relname INTO partition_name FROM pg_class c WHERE c.oid = v_default;
            detail := v_rows::text;
            RETURN NEXT;
        END IF;
    END IF;

    RETURN;
END;
$$;

-- ---------------------------------------------------------------------------
-- Evidence retention
-- ---------------------------------------------------------------------------

-- Deletes evidence rows past retain_until in bounded batches; returns the
-- number of rows removed (call repeatedly until it returns 0).
CREATE FUNCTION purge_expired_payment_evidence(p_batch_size integer DEFAULT 5000)
RETURNS integer
LANGUAGE sql
AS $$
    WITH expired AS (
        SELECT e.site_id, e.external_payment_id
        FROM payment_evidence e
        WHERE e.retain_until < now()
        ORDER BY e.retain_until
        LIMIT greatest(p_batch_size, 1)
        FOR UPDATE SKIP LOCKED
    ),
    deleted AS (
        DELETE FROM payment_evidence e
        USING expired x
        WHERE e.site_id = x.site_id
          AND e.external_payment_id = x.external_payment_id
        RETURNING 1
    )
    SELECT count(*)::integer FROM deleted;
$$;

-- Partitions must exist before the first event is written.
SELECT maintain_telemetry_partitions(75, 4);
