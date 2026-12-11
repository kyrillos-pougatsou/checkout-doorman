-- 006_hub_quarantine_and_mcp_keys.sql
-- Double-blind synthesis upgrades:
--   1. Support Impersonation & Hub Transit Quarantine on `entities`: cuts hop-2
--      graph transit across suspected staff/ATO hubs (>=5 divergent accounts on
--      one device/cookie) without granting self-immunity to the hub device itself.
--   2. Explicit `binding_source` ('server_signed' | 'client_unverified') on edges.
--   3. Wave-1 precomputed evaluation slot on `browser_sessions` for sub-2ms `/v1/decide`.
--   4. Bounded per-hop fan-out guard (LIMIT 256 per lateral direction) + hub transit
--      cut inside `traverse_entity_neighborhood`.

ALTER TABLE entities
    ADD COLUMN quarantine_hub          boolean NOT NULL DEFAULT false,
    ADD COLUMN quarantine_reason       text,
    ADD COLUMN quarantined_at          timestamptz,
    ADD COLUMN staff_allowlisted_at    timestamptz,
    ADD COLUMN staff_allowlisted_until timestamptz,
    ADD COLUMN staff_allowlisted_by    text;

CREATE INDEX idx_entities_quarantined_hubs
    ON entities (site_id, last_seen_at DESC)
    INCLUDE (entity_type, entity_key)
    WHERE quarantine_hub = true;

ALTER TABLE entity_links
    ADD COLUMN binding_source text NOT NULL DEFAULT 'server_signed'
    CHECK (binding_source IN ('server_signed', 'client_unverified'));

ALTER TABLE browser_sessions
    ADD COLUMN precomputed_eval    jsonb,
    ADD COLUMN sealed_token_issued boolean NOT NULL DEFAULT false;

-- Replace neighbourhood traversal to:
--   (a) cut hop-2 transit whenever the intermediate hop-1 entity has
--       `quarantine_hub = true` (protecting support-visited customers and ATO
--       victims from cross-poisoning each other while keeping 1-hop visibility
--       on the hub device itself), and
--   (b) cap worst-case lateral fan-out at 256 edges per direction so a
--       pathological hub never degrades p99 latency.
CREATE OR REPLACE FUNCTION traverse_entity_neighborhood(p_site_id uuid, p_seed_entity_ids bigint[])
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
        SELECT s.id AS seed_id, n.entity_id, n.link_class, n.link_type, mid.quarantine_hub
        FROM seeds s
        CROSS JOIN LATERAL (
            (
                SELECT l.entity_b_id AS entity_id, l.link_class, l.link_type
                FROM entity_links l
                WHERE l.site_id = p_site_id AND l.entity_a_id = s.id AND l.revoked_at IS NULL
                LIMIT 256
            )
            UNION ALL
            (
                SELECT l.entity_a_id AS entity_id, l.link_class, l.link_type
                FROM entity_links l
                WHERE l.site_id = p_site_id AND l.entity_b_id = s.id AND l.revoked_at IS NULL
                LIMIT 256
            )
        ) n
        JOIN entities mid ON mid.site_id = p_site_id AND mid.id = n.entity_id
    ),
    hop2 AS (
        -- after a non-quarantined hard first hop any edge class may follow
        SELECT n.entity_id, (n.link_class = 'soft')::integer AS soft_edges,
               h.link_type AS first_type, n.link_type AS second_type
        FROM hop1 h
        CROSS JOIN LATERAL (
            (
                SELECT l.entity_b_id AS entity_id, l.link_class, l.link_type
                FROM entity_links l
                WHERE l.site_id = p_site_id AND l.entity_a_id = h.entity_id AND l.revoked_at IS NULL
                LIMIT 256
            )
            UNION ALL
            (
                SELECT l.entity_a_id AS entity_id, l.link_class, l.link_type
                FROM entity_links l
                WHERE l.site_id = p_site_id AND l.entity_b_id = h.entity_id AND l.revoked_at IS NULL
                LIMIT 256
            )
        ) n
        WHERE h.link_class = 'hard'
          AND NOT h.quarantine_hub
          AND n.entity_id <> h.seed_id
        UNION ALL
        -- after a non-quarantined soft first hop only hard edges are read
        SELECT n.entity_id, 1 AS soft_edges, h.link_type AS first_type, n.link_type AS second_type
        FROM hop1 h
        CROSS JOIN LATERAL (
            (
                SELECT l.entity_b_id AS entity_id, l.link_type
                FROM entity_links l
                WHERE l.site_id = p_site_id AND l.entity_a_id = h.entity_id AND l.link_class = 'hard'
                  AND l.revoked_at IS NULL
                LIMIT 256
            )
            UNION ALL
            (
                SELECT l.entity_a_id AS entity_id, l.link_type
                FROM entity_links l
                WHERE l.site_id = p_site_id AND l.entity_b_id = h.entity_id AND l.link_class = 'hard'
                  AND l.revoked_at IS NULL
                LIMIT 256
            )
        ) n
        WHERE h.link_class = 'soft'
          AND NOT h.quarantine_hub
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
