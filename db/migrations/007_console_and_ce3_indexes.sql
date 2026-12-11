-- 007_console_and_ce3_indexes.sql
-- Supporting partial indexes for Visa CE 3.0 historical device/IP lookups,
-- frozen-card account queues, and revoked-edge history in the operator console.

CREATE INDEX idx_payment_evidence_cookie_clean
    ON payment_evidence (site_id, cookie_id, succeeded_at DESC)
    WHERE disputed = false AND refunded = false AND cookie_id IS NOT NULL;

CREATE INDEX idx_payment_evidence_ip_clean
    ON payment_evidence (site_id, client_ip, succeeded_at DESC)
    WHERE disputed = false AND refunded = false AND client_ip IS NOT NULL;

CREATE INDEX idx_entities_frozen_cards
    ON entities (site_id, last_seen_at DESC)
    WHERE auto_top_up_frozen = true OR saved_cards_frozen = true;

CREATE INDEX idx_entity_links_revoked_a
    ON entity_links (site_id, entity_a_id, revoked_at DESC)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX idx_entity_links_revoked_b
    ON entity_links (site_id, entity_b_id, revoked_at DESC)
    WHERE revoked_at IS NOT NULL;
