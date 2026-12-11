-- 002_collector_and_picasso.sql
-- Browser collector state: render-challenge pool, per-page session handles and
-- the partitioned raw telemetry log.

-- ---------------------------------------------------------------------------
-- Render challenges
-- ---------------------------------------------------------------------------

CREATE TABLE picasso_challenges (
    challenge_id   text PRIMARY KEY,
    shader_variant text NOT NULL
                   CHECK (shader_variant IN ('webgl2_fpu_curve', 'canvas2d_bezier_aa', 'webgl2_trig_mix')),
    seed           bigint NOT NULL,
    params         jsonb NOT NULL DEFAULT '{}'::jsonb,
    active         boolean NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- Accepted responses per gpu_class x challenge. A response only counts once it
-- has been promoted to trusted.
CREATE TABLE picasso_reference_hashes (
    gpu_class     text NOT NULL,
    challenge_id  text NOT NULL REFERENCES picasso_challenges(challenge_id) ON DELETE CASCADE,
    response_hash text NOT NULL,
    obs_count     bigint NOT NULL DEFAULT 1,
    trusted       boolean NOT NULL DEFAULT false,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (gpu_class, challenge_id, response_hash)
);

CREATE INDEX idx_picasso_reference_hashes_challenge ON picasso_reference_hashes (challenge_id);

-- Fixed starter pool so challenges can be issued right after migration.
INSERT INTO picasso_challenges (challenge_id, shader_variant, seed, params) VALUES
    ('pc_v1_01', 'webgl2_fpu_curve',   1103515245, '{"width": 256, "height": 128, "curve": "lissajous", "a": 3, "b": 4, "phase": 0.50, "precision": "highp"}'),
    ('pc_v1_02', 'canvas2d_bezier_aa', 1664525001, '{"width": 240, "height": 120, "curves": 6, "line_width": 1.35, "composite": "multiply"}'),
    ('pc_v1_03', 'webgl2_trig_mix',    2246822519, '{"width": 256, "height": 128, "octaves": 4, "freq": [3.1, 7.7, 13.3, 19.9], "precision": "highp"}'),
    ('pc_v1_04', 'webgl2_fpu_curve',   3266489917, '{"width": 256, "height": 128, "curve": "lissajous", "a": 5, "b": 6, "phase": 0.25, "precision": "highp"}'),
    ('pc_v1_05', 'canvas2d_bezier_aa',  668265263, '{"width": 240, "height": 120, "curves": 8, "line_width": 0.85, "composite": "screen"}'),
    ('pc_v1_06', 'webgl2_trig_mix',     374761393, '{"width": 256, "height": 128, "octaves": 5, "freq": [2.3, 5.9, 11.1, 17.3, 23.9], "precision": "highp"}'),
    ('pc_v1_07', 'webgl2_fpu_curve',   2654435761, '{"width": 320, "height": 160, "curve": "rose", "a": 7, "b": 4, "phase": 0.75, "precision": "highp"}'),
    ('pc_v1_08', 'canvas2d_bezier_aa', 1013904223, '{"width": 280, "height": 140, "curves": 5, "line_width": 1.75, "composite": "difference"}'),
    ('pc_v1_09', 'webgl2_trig_mix',    1540483477, '{"width": 320, "height": 160, "octaves": 3, "freq": [4.7, 9.1, 15.7], "precision": "mediump"}'),
    ('pc_v1_10', 'webgl2_fpu_curve',   4027552580, '{"width": 320, "height": 160, "curve": "rose", "a": 9, "b": 5, "phase": 0.10, "precision": "mediump"}'),
    ('pc_v1_11', 'canvas2d_bezier_aa', 2891336453, '{"width": 280, "height": 140, "curves": 7, "line_width": 1.15, "composite": "overlay"}'),
    ('pc_v1_12', 'webgl2_trig_mix',    3432918353, '{"width": 256, "height": 128, "octaves": 4, "freq": [1.9, 6.3, 12.7, 21.1], "precision": "highp"}'),
    ('pc_v1_13', 'webgl2_fpu_curve',    461845907, '{"width": 256, "height": 128, "curve": "hypotrochoid", "a": 11, "b": 7, "phase": 0.33, "precision": "highp"}'),
    ('pc_v1_14', 'canvas2d_bezier_aa', 3864292196, '{"width": 240, "height": 120, "curves": 9, "line_width": 0.65, "composite": "xor"}'),
    ('pc_v1_15', 'webgl2_trig_mix',    2869860233, '{"width": 320, "height": 160, "octaves": 5, "freq": [2.9, 5.3, 10.1, 16.9, 25.3], "precision": "highp"}'),
    ('pc_v1_16', 'webgl2_fpu_curve',   1779033703, '{"width": 320, "height": 160, "curve": "hypotrochoid", "a": 13, "b": 8, "phase": 0.66, "precision": "highp"}');

-- ---------------------------------------------------------------------------
-- Browser sessions (the ev_... handle issued at page start)
-- ---------------------------------------------------------------------------

CREATE TABLE browser_sessions (
    session_token             text PRIMARY KEY,
    site_id                   uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    -- Value of the __Host-dm_id cookie.
    cookie_id                 text,
    -- First account bound to this session. A second, different account using
    -- the same session yields a hard same_session edge (confidence 1.0).
    bound_account_id          text,
    actions_count             integer NOT NULL DEFAULT 0,
    max_actions               integer NOT NULL DEFAULT 15,
    challenge_id              text REFERENCES picasso_challenges(challenge_id),
    challenge_nonce           text NOT NULL,
    challenge_passed          boolean,
    completeness              text NOT NULL DEFAULT 'boot_only'
                              CHECK (completeness IN ('boot_only', 'complete', 'partial_downgrade')),
    collision_tier            text NOT NULL DEFAULT 'UNKNOWN'
                              CHECK (collision_tier IN ('TIER_HIGH_COLLISION', 'TIER_DEDICATED_DESKTOP', 'UNKNOWN')),
    privacy_browser_family    text NOT NULL DEFAULT 'standard'
                              CHECK (privacy_browser_family IN ('standard', 'brave', 'safari_afp', 'firefox_rfp')),
    fp_exact                  text,
    fp_stable_hw              text,
    gpu_vendor                text,
    gpu_renderer              text,
    gpu_class                 text,
    ja4                       text,
    h2_fp                     text,
    tcp_syn_os                text,
    user_agent                text,
    ua_os                     text,
    client_ip                 inet NOT NULL,
    ip_subnet                 cidr,
    ip_asn                    integer,
    ip_country                char(2),
    ip_flags                  integer NOT NULL DEFAULT 0,
    -- True only for subnets that are neither carrier-grade NAT nor hosting, i.e.
    -- usable as the second anchor of a high-collision device.
    ip_corroboration_eligible boolean NOT NULL DEFAULT false,
    intl_timezone             text,
    intl_locale               text,
    env_signals               jsonb NOT NULL DEFAULT '{}'::jsonb,
    behavior_signals          jsonb NOT NULL DEFAULT '{}'::jsonb,
    page_opened_at            timestamptz NOT NULL DEFAULT now(),
    telemetry_at              timestamptz,
    expires_at                timestamptz NOT NULL
);

CREATE INDEX idx_browser_sessions_site_cookie ON browser_sessions (site_id, cookie_id);
CREATE INDEX idx_browser_sessions_site_fp_stable_hw ON browser_sessions (site_id, fp_stable_hw)
    WHERE fp_stable_hw IS NOT NULL;
CREATE INDEX idx_browser_sessions_expires_at ON browser_sessions (expires_at);

-- ---------------------------------------------------------------------------
-- Raw telemetry / decision log (weekly range partitions; children are managed
-- by maintain_telemetry_partitions() from migration 005)
-- ---------------------------------------------------------------------------

-- Signals are duplicated into scalar columns so backtests filter on plain
-- columns behind the two indexes below and never have to scan the JSONB payload.
-- No foreign keys on purpose: this is a high-volume append-only log whose
-- lifetime is governed by partition retention.
CREATE TABLE telemetry_events (
    id                   bigserial,
    created_at           timestamptz NOT NULL DEFAULT now(),
    site_id              uuid NOT NULL,
    session_token        text,
    account_id           text,
    action               text NOT NULL,
    collision_tier       text,
    fp_stable_hw         text,
    cookie_id            text,
    client_ip            inet,
    ip_asn               integer,
    ip_country           char(2),
    ip_flags             integer,
    ja4                  text,
    env_triggered        boolean NOT NULL DEFAULT false,
    id_triggered         boolean NOT NULL DEFAULT false,
    pay_triggered        boolean NOT NULL DEFAULT false,
    graph_triggered      boolean NOT NULL DEFAULT false,
    behavior_triggered   boolean NOT NULL DEFAULT false,
    elapsed_to_action_ms integer,
    verdict              text,
    is_shadow            boolean NOT NULL DEFAULT true,
    payload              jsonb NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (created_at, id)
) PARTITION BY RANGE (created_at);

CREATE INDEX idx_telemetry_events_site_created ON telemetry_events (site_id, created_at DESC);
CREATE INDEX idx_telemetry_events_site_action_created ON telemetry_events (site_id, action, created_at DESC);
