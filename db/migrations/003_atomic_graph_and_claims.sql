-- 003_atomic_graph_and_claims.sql
-- Atomic provenance graph (nodes + revocable typed edges, no irreversible
-- cluster ids), the typed neighbourhood traversal and durable incentive claims.

-- ---------------------------------------------------------------------------
-- Graph nodes
-- ---------------------------------------------------------------------------

CREATE TABLE entities (
    id                            bigserial PRIMARY KEY,
    site_id                       uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    entity_type                   text NOT NULL
                                  CHECK (entity_type IN ('account', 'cookie', 'canonical_email', 'psp_card_fp',
                                                         'fp_stable_hw', 'weak_card_tuple', 'ip_subnet', 'phone_hash')),
    entity_key                    text NOT NULL,
    collision_tier                text
                                  CHECK (collision_tier IN ('TIER_HIGH_COLLISION', 'TIER_DEDICATED_DESKTOP', 'UNKNOWN')),
    -- Positive maturity: granted on evidence, never on mere absence of disputes.
    verified_good_at              timestamptz,
    verified_good_reason          text
                                  CHECK (verified_good_reason IS NULL OR verified_good_reason IN
                                         ('3ds2_authenticated', 'irreversible_rail_history', 'manual_vip',
                                          'aged_clean_cycles', 'historical_import', 'card_reissue_inherited')),
    manual_vip                    boolean NOT NULL DEFAULT false,
    auto_top_up_frozen            boolean NOT NULL DEFAULT false,
    saved_cards_frozen            boolean NOT NULL DEFAULT false,
    clean_authenticated_ltv_cents bigint NOT NULL DEFAULT 0,
    clean_irreversible_ltv_cents  bigint NOT NULL DEFAULT 0,
    clean_payment_cycles          integer NOT NULL DEFAULT 0,
    first_paid_at                 timestamptz,
    first_seen_at                 timestamptz NOT NULL DEFAULT now(),
    last_seen_at                  timestamptz NOT NULL DEFAULT now(),
    metadata                      jsonb NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (site_id, entity_type, entity_key),
    -- Target of the tenant-scoped composite foreign keys below: every row that
    -- references an entity must carry that entity's own site_id.
    UNIQUE (site_id, id)
);

-- ---------------------------------------------------------------------------
-- Graph edges
-- ---------------------------------------------------------------------------

CREATE TABLE entity_links (
    id             bigserial PRIMARY KEY,
    site_id        uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    entity_a_id    bigint NOT NULL,
    entity_b_id    bigint NOT NULL,
    link_class     text NOT NULL CHECK (link_class IN ('hard', 'soft')),
    link_type      text NOT NULL
                   CHECK (link_type IN ('cookie', 'same_session', 'canonical_email', 'psp_card_fingerprint',
                                        'fp_stable_hw', 'weak_card_tuple', 'checkout_ip')),
    confidence     numeric(4,3) NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    -- Second anchor that confirmed a fingerprint link (cookie,
    -- eligible_ip_subnet, ...). Mandatory when either endpoint is a
    -- TIER_HIGH_COLLISION entity, see the trigger below.
    corroborated_by text,
    provenance     jsonb NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    obs_count      integer NOT NULL DEFAULT 1,
    revoked_at     timestamptz,
    revoked_by     text,
    revoked_reason text,
    -- Both endpoints must live in the link's own site; this also cascades.
    CONSTRAINT entity_links_entity_a_fkey
        FOREIGN KEY (site_id, entity_a_id) REFERENCES entities (site_id, id) ON DELETE CASCADE,
    CONSTRAINT entity_links_entity_b_fkey
        FOREIGN KEY (site_id, entity_b_id) REFERENCES entities (site_id, id) ON DELETE CASCADE,
    -- Canonical undirected ordering: one row per pair, never both A->B and B->A.
    CONSTRAINT entity_links_canonical_order CHECK (entity_a_id < entity_b_id),
    CONSTRAINT entity_links_class_matches_type CHECK (
        (link_class = 'hard' AND link_type IN ('cookie', 'same_session', 'canonical_email', 'psp_card_fingerprint'))
        OR
        (link_class = 'soft' AND link_type IN ('fp_stable_hw', 'weak_card_tuple', 'checkout_ip'))
    )
);

-- At most one live edge per pair and type; revoked rows remain as history.
CREATE UNIQUE INDEX idx_entity_links_active_uniq
    ON entity_links (site_id, entity_a_id, entity_b_id, link_type)
    WHERE revoked_at IS NULL;

-- Covering traversal indexes, one per direction of the undirected edge.
CREATE INDEX idx_entity_links_traverse_a
    ON entity_links (site_id, entity_a_id, link_class)
    INCLUDE (entity_b_id, link_type, confidence)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_entity_links_traverse_b
    ON entity_links (site_id, entity_b_id, link_class)
    INCLUDE (entity_a_id, link_type, confidence)
    WHERE revoked_at IS NULL;

-- A high-collision device (stock phone or laptop GPU, software renderer,
-- privacy browser) is never merged on its fingerprint alone: a live
-- fp_stable_hw edge touching a TIER_HIGH_COLLISION entity needs a second anchor.
CREATE FUNCTION entity_links_guard_high_collision() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM entities e
        WHERE e.id IN (NEW.entity_a_id, NEW.entity_b_id)
          AND e.collision_tier = 'TIER_HIGH_COLLISION'
    ) THEN
        RAISE EXCEPTION
            'fp_stable_hw link between entities % and % touches a TIER_HIGH_COLLISION entity and requires corroborated_by',
            NEW.entity_a_id, NEW.entity_b_id
            USING ERRCODE = 'check_violation',
                  TABLE = 'entity_links',
                  CONSTRAINT = 'entity_links_high_collision_corroboration';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_entity_links_guard_high_collision
    BEFORE INSERT OR UPDATE ON entity_links
    FOR EACH ROW
    WHEN (NEW.link_type = 'fp_stable_hw' AND NEW.corroborated_by IS NULL AND NEW.revoked_at IS NULL)
    EXECUTE FUNCTION entity_links_guard_high_collision();

-- ---------------------------------------------------------------------------
-- Typed neighbourhood traversal
-- ---------------------------------------------------------------------------

-- Follows live (non-revoked) edges of one site outwards from the seed entities.
-- Admissible paths:
--     1 hop : hard | soft
--     2 hops: hard -> hard | hard -> soft | soft -> hard
-- soft -> soft is never followed, so two soft coincidences cannot chain.
--
-- One row per reachable entity (seeds included, with min_hops = 0):
--     min_hops       : length of the shortest admissible path
--     path_strength  : 'seed', else 'hard' when at least one admissible path
--                      uses hard edges only, else 'soft'
--     via_link_types : link types, in seed-to-entity order, of the representative
--                      path (strongest first, then shortest, then lowest by
--                      array comparison so the result is deterministic)
-- Seed ids that do not belong to p_site_id are ignored.
--
-- Every hop is a nested-loop probe of the covering traversal indexes. The
-- plan does not depend on the arguments, so it is built once per session
-- (PL/pgSQL statement cache, generic plan) instead of on every call.
CREATE FUNCTION traverse_entity_neighborhood(p_site_id uuid, p_seed_entity_ids bigint[])
RETURNS TABLE (entity_id bigint, min_hops integer, path_strength text, via_link_types text[])
LANGUAGE plpgsql
STABLE
ROWS 50
SET plan_cache_mode = force_generic_plan
AS $$
#variable_conflict use_column
BEGIN
    RETURN QUERY
    WITH seeds AS (
        SELECT e.id
        FROM entities e
        WHERE e.site_id = p_site_id
          AND e.id = ANY (p_seed_entity_ids)
    ),
    hop1 AS (
        SELECT s.id AS seed_id, n.entity_id, n.link_class, n.link_type
        FROM seeds s
        CROSS JOIN LATERAL (
            SELECT l.entity_b_id AS entity_id, l.link_class, l.link_type
            FROM entity_links l
            WHERE l.site_id = p_site_id AND l.entity_a_id = s.id AND l.revoked_at IS NULL
            UNION ALL
            SELECT l.entity_a_id AS entity_id, l.link_class, l.link_type
            FROM entity_links l
            WHERE l.site_id = p_site_id AND l.entity_b_id = s.id AND l.revoked_at IS NULL
        ) n
    ),
    hop2 AS (
        -- after a hard first hop any edge class may follow
        SELECT n.entity_id, (n.link_class = 'soft')::integer AS soft_edges,
               h.link_type AS first_type, n.link_type AS second_type
        FROM hop1 h
        CROSS JOIN LATERAL (
            SELECT l.entity_b_id AS entity_id, l.link_class, l.link_type
            FROM entity_links l
            WHERE l.site_id = p_site_id AND l.entity_a_id = h.entity_id AND l.revoked_at IS NULL
            UNION ALL
            SELECT l.entity_a_id AS entity_id, l.link_class, l.link_type
            FROM entity_links l
            WHERE l.site_id = p_site_id AND l.entity_b_id = h.entity_id AND l.revoked_at IS NULL
        ) n
        WHERE h.link_class = 'hard'
          AND n.entity_id <> h.seed_id
        UNION ALL
        -- after a soft first hop only hard edges are read: link_class is an
        -- index condition here, so a busy soft hub (shared subnet, common
        -- device) costs one index probe instead of a scan of all its edges
        SELECT n.entity_id, 1 AS soft_edges, h.link_type AS first_type, n.link_type AS second_type
        FROM hop1 h
        CROSS JOIN LATERAL (
            SELECT l.entity_b_id AS entity_id, l.link_type
            FROM entity_links l
            WHERE l.site_id = p_site_id AND l.entity_a_id = h.entity_id AND l.link_class = 'hard'
              AND l.revoked_at IS NULL
            UNION ALL
            SELECT l.entity_a_id AS entity_id, l.link_type
            FROM entity_links l
            WHERE l.site_id = p_site_id AND l.entity_b_id = h.entity_id AND l.link_class = 'hard'
              AND l.revoked_at IS NULL
        ) n
        WHERE h.link_class = 'soft'
          AND n.entity_id <> h.seed_id
    ),
    paths AS (
        SELECT s.id AS entity_id, 0 AS hops, 0 AS soft_edges, ARRAY[]::text[] AS via
        FROM seeds s
        UNION ALL
        SELECT h.entity_id, 1, (h.link_class = 'soft')::integer, ARRAY[h.link_type]
        FROM hop1 h
        UNION ALL
        SELECT h.entity_id, 2, h.soft_edges, ARRAY[h.first_type, h.second_type]
        FROM hop2 h
    )
    SELECT DISTINCT ON (p.entity_id)
           p.entity_id,
           min(p.hops) OVER w AS min_hops,
           CASE
               WHEN min(p.hops) OVER w = 0 THEN 'seed'
               WHEN min(p.soft_edges) OVER w = 0 THEN 'hard'
               ELSE 'soft'
           END AS path_strength,
           p.via AS via_link_types
    FROM paths p
    WINDOW w AS (PARTITION BY p.entity_id)
    ORDER BY p.entity_id, p.soft_edges, p.hops, p.via;
END;
$$;

-- ---------------------------------------------------------------------------
-- Durable incentive claims (no timer expiry)
-- ---------------------------------------------------------------------------

-- A claim is written at decision time and stays pending until the PSP reports
-- a terminal outcome: success settles it, terminal failure or order expiry
-- releases it. Nothing ever releases a claim by elapsed time alone, so slow
-- crypto invoices and lost webhooks cannot reopen a one-per-human incentive.
CREATE TABLE incentive_claims (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id           uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    -- e.g. 'trial_default', 'first_purchase_promo', 'promo:WELCOME20', 'free_ai_credits'
    incentive_scope   text NOT NULL,
    action            text NOT NULL
                      CHECK (action IN ('trial_claim', 'promo_apply', 'bonus_claim', 'credit_grant')),
    account_id        text NOT NULL,
    account_entity_id bigint NOT NULL,
    external_order_id text,
    decision_id       uuid,
    status            text NOT NULL DEFAULT 'pending_settlement'
                      CHECK (status IN ('pending_settlement', 'settled', 'released')),
    is_deferred_bonus boolean NOT NULL DEFAULT false,
    created_at        timestamptz NOT NULL DEFAULT now(),
    settled_at        timestamptz,
    released_at       timestamptz,
    release_reason    text,
    CONSTRAINT incentive_claims_account_entity_fkey
        FOREIGN KEY (site_id, account_entity_id) REFERENCES entities (site_id, id) ON DELETE CASCADE,
    -- Target of the composite foreign key that keeps the denormalised anchor
    -- columns identical to their claim.
    CONSTRAINT incentive_claims_anchor_target_uniq
        UNIQUE (id, site_id, incentive_scope, account_entity_id)
);

-- One live claim per account and scope; also serves the neighbour-claim lookup.
CREATE UNIQUE INDEX idx_incentive_claims_live_account_uniq
    ON incentive_claims (site_id, incentive_scope, account_entity_id)
    WHERE status <> 'released';

CREATE INDEX idx_incentive_claims_site_order
    ON incentive_claims (site_id, external_order_id)
    WHERE external_order_id IS NOT NULL;

CREATE TABLE incentive_claim_anchors (
    id                bigserial PRIMARY KEY,
    claim_id          uuid NOT NULL,
    site_id           uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    incentive_scope   text NOT NULL,
    account_entity_id bigint NOT NULL,
    -- Hard, low-cardinality anchors only. Shared IPs and carrier-grade NAT
    -- subnets are deliberately absent: they must never be locked or indexed here.
    anchor_type       text NOT NULL
                      CHECK (anchor_type IN ('account', 'cookie', 'canonical_email', 'psp_card_fp', 'corroborated_fp_hw')),
    anchor_key        text NOT NULL,
    active            boolean NOT NULL DEFAULT true,
    CONSTRAINT incentive_claim_anchors_claim_fkey
        FOREIGN KEY (claim_id, site_id, incentive_scope, account_entity_id)
        REFERENCES incentive_claims (id, site_id, incentive_scope, account_entity_id)
        ON DELETE CASCADE,
    CONSTRAINT incentive_claim_anchors_account_entity_fkey
        FOREIGN KEY (site_id, account_entity_id) REFERENCES entities (site_id, id) ON DELETE CASCADE
);

-- The one-per-human guarantee: an anchor backs at most one live claim per scope.
CREATE UNIQUE INDEX idx_incentive_claim_anchors_active_uniq
    ON incentive_claim_anchors (site_id, incentive_scope, anchor_type, anchor_key)
    WHERE active = true;

CREATE INDEX idx_incentive_claim_anchors_claim ON incentive_claim_anchors (claim_id);

-- 'released' is terminal: its anchors are already free, so reviving the claim
-- would let two claims share an anchor. Also stamps the transition timestamps.
CREATE FUNCTION incentive_claims_guard_status() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status = 'released' AND NEW.status <> 'released' THEN
        RAISE EXCEPTION 'incentive claim % is released and cannot return to %', OLD.id, NEW.status
            USING ERRCODE = 'check_violation',
                  TABLE = 'incentive_claims',
                  CONSTRAINT = 'incentive_claims_released_is_terminal';
    END IF;
    IF NEW.status = 'released' AND OLD.status <> 'released' THEN
        NEW.released_at := COALESCE(NEW.released_at, now());
    ELSIF NEW.status = 'settled' AND OLD.status <> 'settled' THEN
        NEW.settled_at := COALESCE(NEW.settled_at, now());
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_incentive_claims_guard_status
    BEFORE UPDATE OF status ON incentive_claims
    FOR EACH ROW EXECUTE FUNCTION incentive_claims_guard_status();

-- Releasing a claim frees every anchor it held, in the same transaction.
CREATE FUNCTION incentive_claims_release_anchors() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    UPDATE incentive_claim_anchors
    SET active = false
    WHERE claim_id = NEW.id
      AND active;
    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_incentive_claims_release_anchors
    AFTER UPDATE OF status ON incentive_claims
    FOR EACH ROW
    WHEN (NEW.status = 'released' AND OLD.status <> 'released')
    EXECUTE FUNCTION incentive_claims_release_anchors();
