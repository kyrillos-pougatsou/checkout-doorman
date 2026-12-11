-- 001_core_tenancy_and_auth.sql
-- Tenancy (workspaces -> sites), operator auth and merchant API keys.
--
-- Conventions shared by every migration in this directory:
--   * The runner wraps each file in a single transaction; files must not
--     contain their own BEGIN / COMMIT.
--   * Object names are intentionally unqualified so the whole schema follows
--     the connection's search_path (used for isolated test schemas).
--   * Applied files are immutable: the runner verifies their SHA-256 checksum.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Normally created by the migration runner before this file executes; repeated
-- here so that applying the files by hand yields the same schema.
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    text PRIMARY KEY,
    checksum   text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

-- ---------------------------------------------------------------------------
-- Workspaces and operators
-- ---------------------------------------------------------------------------

CREATE TABLE workspaces (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL,
    slug       text NOT NULL UNIQUE,
    plan_tier  text NOT NULL DEFAULT 'pro',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER trg_workspaces_set_updated_at
    BEFORE UPDATE ON workspaces
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE operator_users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id  uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    email         text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    role          text NOT NULL DEFAULT 'owner'
                  CHECK (role IN ('owner', 'admin', 'analyst', 'viewer')),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_operator_users_workspace ON operator_users (workspace_id);

-- ---------------------------------------------------------------------------
-- Sites
-- ---------------------------------------------------------------------------

CREATE TABLE sites (
    id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id           uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name                   text NOT NULL,
    domain                 text NOT NULL,
    -- Browser-visible key, format dm_pk_...
    public_site_key        text NOT NULL UNIQUE,
    collector_mode         text NOT NULL DEFAULT 'first_party_proxy'
                           CHECK (collector_mode IN ('first_party_proxy', 'cname')),
    -- HMAC secret for the signed forwarding headers of the first-party proxy.
    worker_signing_secret  text,
    webhook_url            text,
    webhook_secret         text,
    default_mode           text NOT NULL DEFAULT 'shadow'
                           CHECK (default_mode IN ('shadow', 'enforce')),
    rate_limit_collect_rps integer NOT NULL DEFAULT 150 CHECK (rate_limit_collect_rps > 0),
    rate_limit_decide_rps  integer NOT NULL DEFAULT 80 CHECK (rate_limit_decide_rps > 0),
    -- Inputs of the preemptive-refund expected-value model.
    dispute_fee_cents      integer NOT NULL DEFAULT 2100,
    ratio_penalty_cents    integer NOT NULL DEFAULT 7500,
    default_p_dispute      numeric(4,3) NOT NULL DEFAULT 0.200,
    auto_refund_max_cents  integer NOT NULL DEFAULT 5000,
    -- Per-action behaviour when no browser data is available or the service
    -- cannot be reached.
    fail_open_policy       jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- Per-action mode (shadow|enforce), holdout_pct (soft promo rules, always 0
    -- on poison), bucket_incentive_budget, protected regional-pricing tiers,
    -- account-sharing device/geo thresholds, paywall meter limits and SMS OTP
    -- velocity limits.
    rules_config           jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_sites_workspace ON sites (workspace_id);

CREATE TRIGGER trg_sites_set_updated_at
    BEFORE UPDATE ON sites
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------
-- Merchant server API keys (only the SHA-256 of the secret is stored)
-- ---------------------------------------------------------------------------

CREATE TABLE api_keys (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id      uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    name         text NOT NULL,
    -- Non-secret display prefix, e.g. dm_sk_live_a1b2c3d4
    key_prefix   text NOT NULL,
    key_sha256   bytea NOT NULL UNIQUE,
    scopes       text[] NOT NULL
                 DEFAULT ARRAY['decide', 'payments', 'feedback', 'events', 'import', 'ce3'],
    last_used_at timestamptz,
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_api_keys_site_active ON api_keys (site_id) WHERE revoked_at IS NULL;
