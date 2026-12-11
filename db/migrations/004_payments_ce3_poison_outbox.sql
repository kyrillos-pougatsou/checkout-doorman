-- 004_payments_ce3_poison_outbox.sql
-- Payment instruments and attempts, the decision log, the 540-day compelling
-- evidence ledger, dispute feedback, poison, preemptive-refund candidates and
-- the transactional outbox.

-- ---------------------------------------------------------------------------
-- Payment instruments
-- ---------------------------------------------------------------------------

CREATE TABLE payment_instruments (
    id                        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id                   uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    rail                      text NOT NULL
                              CHECK (rail IN ('stripe', 'paddle', 'paypal', 'crypto', 'bank_transfer', 'other')),
    -- e.g. stripe:acct_123:fp_abc, paddle:visa:4242:2028-09, paypal:payer_id
    instrument_key            text NOT NULL,
    -- hard: PSP card fingerprint scoped to the merchant account;
    -- soft: brand:last4:exp tuple where no fingerprint exists;
    -- irreversible: crypto / bank transfer.
    anchor_class              text NOT NULL CHECK (anchor_class IN ('hard', 'soft', 'irreversible')),
    psp_account_id            text,
    psp_card_fingerprint      text,
    card_brand                text,
    card_last4                text,
    card_exp_ym               text,
    card_country              char(2),
    funding_type              text NOT NULL DEFAULT 'unknown'
                              CHECK (funding_type IN ('credit', 'debit', 'prepaid', 'virtual', 'unknown')),
    wallet_type               text NOT NULL DEFAULT 'none'
                              CHECK (wallet_type IN ('none', 'apple_pay', 'google_pay', 'paypal_wallet', 'other')),
    cardholder_norm_hash      text,
    verified_good_at          timestamptz,
    verified_good_reason      text,
    -- Card-reissue continuity: the instrument this one replaced.
    predecessor_instrument_id uuid REFERENCES payment_instruments(id),
    created_at                timestamptz NOT NULL DEFAULT now(),
    last_seen_at              timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, rail, instrument_key)
);

-- Reissue lookup: same holder, brand and country on an already trusted card.
CREATE INDEX idx_payment_instruments_reissue
    ON payment_instruments (site_id, cardholder_norm_hash, card_brand, card_country)
    WHERE verified_good_at IS NOT NULL;

CREATE INDEX idx_payment_instruments_predecessor
    ON payment_instruments (predecessor_instrument_id)
    WHERE predecessor_instrument_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Decisions
-- ---------------------------------------------------------------------------

CREATE TABLE decisions (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id          uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    idempotency_key  text,
    action           text NOT NULL
                     CHECK (action IN ('signup', 'login', 'sensitive_action', 'sms_otp_send', 'paywall_meter',
                                       'pricing_tier_check', 'session_heartbeat', 'trial_claim', 'credit_grant',
                                       'promo_apply', 'bonus_claim', 'card_save', 'atu_enable', 'checkout',
                                       'atu_charge', 'refund_request')),
    account_id       text,
    session_token    text,
    rail             text,
    amount_cents     bigint,
    currency         char(3),
    -- What enforce mode would have answered.
    computed_verdict text NOT NULL
                     CHECK (computed_verdict IN ('ALLOW', 'DENY_INCENTIVE', 'STEP_UP_VERIFY', 'DEGRADED_TRIAL',
                                                 'STEP_UP_3DS', 'STEP_UP_MFA', 'NON_CARD_RAIL_ONLY',
                                                 'UPSELL_TEAM_SEATS', 'STANDARD_PRICE_ONLY', 'HOLD_MANUAL_REVIEW',
                                                 'BLOCK')),
    -- What the merchant actually received.
    returned_verdict text NOT NULL
                     CHECK (returned_verdict IN ('ALLOW', 'DENY_INCENTIVE', 'STEP_UP_VERIFY', 'DEGRADED_TRIAL',
                                                 'STEP_UP_3DS', 'STEP_UP_MFA', 'NON_CARD_RAIL_ONLY',
                                                 'UPSELL_TEAM_SEATS', 'STANDARD_PRICE_ONLY', 'HOLD_MANUAL_REVIEW',
                                                 'BLOCK')),
    is_shadow        boolean NOT NULL DEFAULT false,
    is_holdout       boolean NOT NULL DEFAULT false,
    signal_families  text[] NOT NULL DEFAULT '{}'
                     CHECK (signal_families <@ ARRAY['ENV', 'ID', 'PAY', 'GRAPH', 'BEHAVIOR', 'POISON']),
    reason_codes     text[] NOT NULL DEFAULT '{}',
    risk_score       integer NOT NULL DEFAULT 0,
    latency_us       integer NOT NULL DEFAULT 0,
    context_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at       timestamptz NOT NULL DEFAULT now(),
    -- Shadow and holdout traffic is never enforced.
    CONSTRAINT decisions_shadow_or_holdout_returns_allow
        CHECK (NOT (is_shadow OR is_holdout) OR returned_verdict = 'ALLOW')
);

CREATE UNIQUE INDEX idx_decisions_idempotency
    ON decisions (site_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX idx_decisions_site_account_created ON decisions (site_id, account_id, created_at DESC);
CREATE INDEX idx_decisions_site_action_created ON decisions (site_id, action, created_at DESC);

-- ---------------------------------------------------------------------------
-- Payment attempts
-- ---------------------------------------------------------------------------

CREATE TABLE payment_attempts (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id              uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    idempotency_key      text NOT NULL,
    external_payment_id  text,
    external_order_id    text,
    account_id           text NOT NULL,
    decision_id          uuid REFERENCES decisions(id),
    instrument_id        uuid REFERENCES payment_instruments(id),
    rail                 text NOT NULL,
    amount_cents         bigint NOT NULL,
    fee_loss_cents       bigint NOT NULL DEFAULT 0,
    currency             char(3) NOT NULL DEFAULT 'USD',
    status               text NOT NULL
                         CHECK (status IN ('pending', 'succeeded', 'failed', 'canceled', 'refunded', 'disputed')),
    decline_code         text,
    three_ds_status      text NOT NULL DEFAULT 'none'
                         CHECK (three_ds_status IN ('authenticated', 'attempted', 'not_supported', 'failed', 'none')),
    liability_shift      boolean NOT NULL DEFAULT false,
    cardholder_norm_hash text,
    card_country         char(2),
    client_ip            inet,
    cookie_id            text,
    fp_stable_hw         text,
    is_atu               boolean NOT NULL DEFAULT false,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, idempotency_key)
);

CREATE UNIQUE INDEX idx_payment_attempts_external_payment
    ON payment_attempts (site_id, rail, external_payment_id)
    WHERE external_payment_id IS NOT NULL;
CREATE INDEX idx_payment_attempts_site_account_created ON payment_attempts (site_id, account_id, created_at DESC);
CREATE INDEX idx_payment_attempts_site_instrument_created ON payment_attempts (site_id, instrument_id, created_at DESC);
CREATE INDEX idx_payment_attempts_decision ON payment_attempts (decision_id) WHERE decision_id IS NOT NULL;

CREATE TRIGGER trg_payment_attempts_set_updated_at
    BEFORE UPDATE ON payment_attempts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------
-- Compelling evidence ledger (Visa CE 3.0)
-- ---------------------------------------------------------------------------

-- One narrow row per successful payment, kept 540 days (365-day lookback +
-- 120-day dispute window + response time) so that prior undisputed payments
-- sharing a device id, IP or account can be produced when a later payment is
-- disputed. retain_until defaults to insertion time + 540 days; back-filled
-- history should set it from succeeded_at instead.
CREATE TABLE payment_evidence (
    site_id              uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    external_payment_id  text NOT NULL,
    rail                 text NOT NULL,
    account_id           text NOT NULL,
    amount_cents         bigint NOT NULL,
    currency             char(3) NOT NULL DEFAULT 'USD',
    succeeded_at         timestamptz NOT NULL,
    client_ip            inet,
    -- Primary device identifier for the evidence bundle.
    cookie_id            text,
    fp_stable_hw         text,
    canonical_email      text,
    cardholder_norm_hash text,
    psp_card_fingerprint text,
    three_ds_status      text,
    disputed             boolean NOT NULL DEFAULT false,
    refunded             boolean NOT NULL DEFAULT false,
    retain_until         timestamptz NOT NULL DEFAULT (now() + interval '540 days'),
    PRIMARY KEY (site_id, external_payment_id)
);

CREATE INDEX idx_payment_evidence_account_clean
    ON payment_evidence (site_id, account_id, succeeded_at DESC)
    WHERE disputed = false AND refunded = false;
CREATE INDEX idx_payment_evidence_retain_until ON payment_evidence (retain_until);

-- ---------------------------------------------------------------------------
-- Feedback (disputes, early fraud alerts, refunds, operator actions)
-- ---------------------------------------------------------------------------

CREATE TABLE feedback_events (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id             uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    idempotency_key     text NOT NULL,
    feedback_type       text NOT NULL
                        CHECK (feedback_type IN ('dispute_opened', 'dispute_won', 'dispute_lost', 'early_fraud_alert',
                                                 'fraud_refund', 'service_refund', 'manual_poison', 'manual_unpoison',
                                                 'manual_verify_whale')),
    alert_source        text NOT NULL DEFAULT 'psp'
                        CHECK (alert_source IN ('psp', 'tc40', 'ethoca', 'cdrn', 'rdr', 'operator')),
    external_payment_id text,
    account_id          text,
    psp_reason_code     text,
    -- false for service disputes (not received, not as described ...), which
    -- must never poison.
    is_fraud_reason     boolean NOT NULL DEFAULT true,
    amount_cents        bigint,
    currency            char(3),
    payload             jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, idempotency_key)
);

CREATE INDEX idx_feedback_events_site_payment
    ON feedback_events (site_id, external_payment_id)
    WHERE external_payment_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Poison
-- ---------------------------------------------------------------------------

-- Poison strength is capped by anchor strength: 'soft' poison may deny
-- incentives and force 3DS on a new card but must never blindly block a
-- verified-good account.
CREATE TABLE poison_records (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id            uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    entity_id          bigint NOT NULL,
    anchor_strength    text NOT NULL CHECK (anchor_strength IN ('hard', 'soft')),
    reason_category    text NOT NULL
                       CHECK (reason_category IN ('chargeback_fraud', 'early_fraud_alert', 'card_testing',
                                                  'account_takeover', 'manual')),
    psp_reason_code    text,
    source_feedback_id uuid REFERENCES feedback_events(id),
    source_payment_id  text,
    active             boolean NOT NULL DEFAULT true,
    expires_at         timestamptz,
    lifted_at          timestamptz,
    lifted_reason      text,
    lifted_by          text,
    created_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT poison_records_entity_fkey
        FOREIGN KEY (site_id, entity_id) REFERENCES entities (site_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_poison_records_active ON poison_records (site_id, entity_id) WHERE active = true;
CREATE INDEX idx_poison_records_source_feedback
    ON poison_records (source_feedback_id)
    WHERE source_feedback_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Preemptive refund candidates
-- ---------------------------------------------------------------------------

-- Undisputed sibling payments of a confirmed fraud ring. Refund when
--     amount + fee_loss < p_dispute * (amount + dispute_fee + ratio_penalty)
-- The inputs are snapshotted per row so a recommendation stays explainable
-- after site settings change.
CREATE TABLE preemptive_refund_candidates (
    id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id                  uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    trigger_feedback_id      uuid REFERENCES feedback_events(id),
    sibling_account_id       text NOT NULL,
    external_payment_id      text NOT NULL,
    rail                     text NOT NULL,
    amount_cents             bigint NOT NULL,
    fee_loss_cents           bigint NOT NULL DEFAULT 0,
    p_dispute                numeric(4,3) NOT NULL,
    dispute_fee_cents        integer NOT NULL,
    ratio_penalty_cents      integer NOT NULL,
    keep_expected_loss_cents bigint NOT NULL,
    refund_cost_cents        bigint NOT NULL,
    link_strength            text NOT NULL CHECK (link_strength IN ('hard', 'soft')),
    cardholder_mismatch      boolean NOT NULL DEFAULT false,
    recommendation           text NOT NULL
                             CHECK (recommendation IN ('AUTO_PREEMPTIVE_REFUND', 'REVIEW_PREEMPTIVE_REFUND')),
    status                   text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'executed', 'dismissed')),
    created_at               timestamptz NOT NULL DEFAULT now(),
    resolved_at              timestamptz,
    UNIQUE (site_id, external_payment_id)
);

CREATE INDEX idx_preemptive_refund_candidates_open
    ON preemptive_refund_candidates (site_id, created_at DESC)
    WHERE status = 'open';
CREATE INDEX idx_preemptive_refund_candidates_trigger
    ON preemptive_refund_candidates (trigger_feedback_id)
    WHERE trigger_feedback_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Transactional outbox + pull cursor
-- ---------------------------------------------------------------------------

-- Rows are written in the same transaction as the state change they announce.
-- cursor_id is the monotonic pull cursor of GET /v1/events; the webhook_*
-- columns drive signed push delivery with retries. A sequence value is taken
-- before commit, so a reader can observe a higher cursor_id while a lower one
-- is still uncommitted: pull readers must not advance past in-flight rows.
CREATE TABLE events_outbox (
    cursor_id       bigserial PRIMARY KEY,
    event_id        uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    site_id         uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    event_type      text NOT NULL
                    CHECK (event_type IN ('ring.poisoned', 'poison.lifted', 'link.revoked',
                                          'preemptive_refund.recommended', 'account.cards_frozen')),
    dedupe_key      text,
    payload         jsonb NOT NULL,
    webhook_status  text NOT NULL DEFAULT 'pending'
                    CHECK (webhook_status IN ('pending', 'delivered', 'failed_permanent', 'skipped_no_url')),
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    delivered_at    timestamptz,
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_events_outbox_site_cursor ON events_outbox (site_id, cursor_id ASC);
CREATE INDEX idx_events_outbox_webhook_due
    ON events_outbox (webhook_status, next_attempt_at ASC)
    WHERE webhook_status = 'pending';
