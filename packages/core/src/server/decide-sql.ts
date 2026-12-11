/**
 * SQL of the `/v1/decide` request path.
 *
 * The cost of a statement on this path is dominated by how many relations and
 * indexes its plan touches, executed or not. The context statement is
 * therefore assembled per request *shape* (which fragments the action needs)
 * and each shape is prepared once per connection under its own name, instead
 * of one statement that carries every fragment behind run-time flags.
 */

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/** Every value a context statement may bind, with its SQL type. */
const PARAM_TYPES = {
  site: 'uuid',
  account: 'text',
  anchorTypes: 'text[]',
  anchorKeys: 'text[]',
  anchorLinks: 'text[]',
  idemKey: 'text',
  rail: 'text',
  instrumentKey: 'text',
  cardholderHash: 'text',
  bumpTypes: 'text[]',
  bumpKeys: 'text[]',
  bumpWindows: 'timestamptz[]',
  peekTypes: 'text[]',
  peekKeys: 'text[]',
  peekWindows: 'timestamptz[]',
  ckDeviceKey: 'text',
  fpDeviceKey: 'text',
  stuffingKeys: 'text[]',
  ipCountry: 'text',
  ipAsn: 'integer',
  sessionToken: 'text',
} as const;

export type ContextParamKey = keyof typeof PARAM_TYPES;
export type ContextParams = Partial<Record<ContextParamKey, unknown>>;

/** Which fragments a context statement contains. */
export interface ContextShape {
  /** Look up an earlier decision with the same idempotency key. */
  idem: boolean;
  /** An account id is present. */
  acct: boolean;
  /** The request presents anchors (cookie, device, e-mail, card). */
  anchors: boolean;
  /** Decline counters of the account. */
  pay: boolean;
  /** Instrument maturity, familiarity and cardholder consistency. */
  inst: boolean;
  /** The account's device and geography history. */
  dev: boolean;
  /** Distinct accounts recently seen on this device. */
  stuffing: boolean;
  /** Parallel checkout sessions of the account. */
  parallel: boolean;
  /** Quota counters to increment. */
  bump: boolean;
  /** Quota counters to read. */
  peek: boolean;
}

const SHAPE_FLAGS: readonly (keyof ContextShape)[] = [
  'idem', 'acct', 'anchors', 'pay', 'inst', 'dev', 'stuffing', 'parallel', 'bump', 'peek',
];

export interface ContextStatement {
  name: string;
  text: string;
  /** Parameter keys in positional order. */
  slots: readonly ContextParamKey[];
}

class ParamList {
  readonly slots: ContextParamKey[] = [];

  /** `$n::type` of a parameter, allocating its position on first use. */
  ref(key: ContextParamKey): string {
    let index = this.slots.indexOf(key);
    if (index === -1) index = this.slots.push(key) - 1;
    return `$${index + 1}::${PARAM_TYPES[key]}`;
  }
}

// ---------------------------------------------------------------------------
// Context statement
// ---------------------------------------------------------------------------
//
// Read-only unless a quota counter has to be bumped, so in the common case it
// takes no transaction id and its commit costs no WAL flush.
//
// The neighbourhood follows the same typed rules as
// `traverse_entity_neighborhood` — at most two hops, never soft -> soft, no
// transit through a quarantined hub, 256 edges per direction — but is written
// inline as fenced index probes (`OFFSET 0` / `LIMIT`): on this path the
// PL/pgSQL call, its window functions and its result materialisation would
// cost more than the rest of the statement together. Two things differ on
// purpose:
//   * anchors presented by this request (cookie, e-mail, device, card) count
//     as first hops even before their link is stored, so the first request of
//     an account sees the same neighbourhood as the second;
//   * every admissible path is returned and the strongest one per entity is
//     picked in the application, which also needs the individual paths.

const SOFT_LINK_TYPES = `('fp_stable_hw', 'weak_card_tuple')`;

function edgesOf(site: string, idExpr: string): string {
  return `(
        (SELECT l.entity_b_id AS entity_id, l.link_class, l.link_type
         FROM entity_links l
         WHERE l.site_id = ${site} AND l.entity_a_id = ${idExpr} AND l.revoked_at IS NULL
         LIMIT 256)
        UNION ALL
        (SELECT l.entity_a_id AS entity_id, l.link_class, l.link_type
         FROM entity_links l
         WHERE l.site_id = ${site} AND l.entity_b_id = ${idExpr} AND l.revoked_at IS NULL
         LIMIT 256)
    )`;
}

function buildContextStatement(shape: ContextShape, name: string): ContextStatement {
  const p = new ParamList();
  const site = p.ref('site');
  const ctes: string[] = [];
  const joins: string[] = [];

  if (shape.idem) {
    ctes.push(`idem AS MATERIALIZED (
    SELECT d.id FROM decisions d WHERE d.site_id = ${site} AND d.idempotency_key = ${p.ref('idemKey')}
)`);
  }

  if (shape.acct) {
    ctes.push(`acct AS MATERIALIZED (
    SELECT e.id,
           (e.verified_good_at IS NOT NULL) AS verified_good,
           e.manual_vip,
           (e.auto_top_up_frozen OR e.saved_cards_frozen) AS frozen,
           (e.clean_authenticated_ltv_cents + e.clean_irreversible_ltv_cents) AS ltv,
           e.first_seen_at
    FROM entities e
    WHERE e.site_id = ${site} AND e.entity_type = 'account' AND e.entity_key = ${p.ref('account')}
)`);
    joins.push('LEFT JOIN acct ON true');
  }
  const acctId = shape.acct ? '(SELECT id FROM acct)' : 'NULL::bigint';

  if (shape.anchors) {
    const link = shape.acct
      ? `LEFT JOIN LATERAL (
        SELECT (l.last_seen_at > now() - interval '1 hour') AS fresh
        FROM entity_links l
        WHERE t.link_type <> ''
          AND l.site_id = ${site}
          AND l.entity_a_id = LEAST(${acctId}, e.id)
          AND l.entity_b_id = GREATEST(${acctId}, e.id)
          AND l.link_type = t.link_type AND l.revoked_at IS NULL
        OFFSET 0
    ) lk ON true`
      : 'LEFT JOIN LATERAL (SELECT NULL::boolean AS fresh) lk ON true';
    ctes.push(`anch AS MATERIALIZED (
    SELECT e.id, t.entity_type, t.entity_key, t.link_type, e.quarantine_hub, e.allowlisted,
           (lk.fresh IS NOT NULL) AS link_present,
           COALESCE(lk.fresh, false) AS link_fresh
    FROM unnest(${p.ref('anchorTypes')}, ${p.ref('anchorKeys')}, ${p.ref('anchorLinks')})
         AS t(entity_type, entity_key, link_type)
    CROSS JOIN LATERAL (
        SELECT x.id, x.quarantine_hub,
               (x.staff_allowlisted_at IS NOT NULL
                AND (x.staff_allowlisted_until IS NULL OR x.staff_allowlisted_until > now())) AS allowlisted
        FROM entities x
        WHERE x.site_id = ${site} AND x.entity_type = t.entity_type AND x.entity_key = t.entity_key
        OFFSET 0
    ) e
    ${link}
)`);
  }

  const hasHood = shape.acct || shape.anchors;
  if (hasHood) {
    const firstHops: string[] = [];
    if (shape.acct) {
      firstHops.push(`SELECT n.entity_id, n.link_class, n.link_type, m.quarantine_hub, m.entity_type, m.entity_key
    FROM acct
    CROSS JOIN LATERAL ${edgesOf(site, 'acct.id')} n
    CROSS JOIN LATERAL (
        SELECT x.quarantine_hub, x.entity_type, x.entity_key FROM entities x WHERE x.id = n.entity_id OFFSET 0
    ) m`);
    }
    if (shape.anchors) {
      firstHops.push(`SELECT a.id AS entity_id,
           CASE WHEN a.link_type IN ${SOFT_LINK_TYPES} THEN 'soft' ELSE 'hard' END AS link_class,
           a.link_type, a.quarantine_hub, a.entity_type, a.entity_key
    FROM anch a
    WHERE a.link_type <> '' AND NOT a.link_present`);
    }
    ctes.push(`hop1 AS MATERIALIZED (
    ${firstHops.join('\n    UNION ALL\n    ')}
)`);
    const seed = shape.acct
      ? `SELECT acct.id AS entity_id, 0 AS hops, 'seed' AS strength, ARRAY[]::text[] AS via,
           'account' AS entity_type, ${p.ref('account')} AS entity_key
    FROM acct
    UNION ALL
    `
      : '';
    ctes.push(`paths AS (
    ${seed}SELECT h.entity_id, 1 AS hops, h.link_class AS strength, ARRAY[h.link_type] AS via, h.entity_type, h.entity_key
    FROM hop1 h
    UNION ALL
    SELECT n.entity_id, 2,
           CASE WHEN h.link_class = 'soft' OR n.link_class = 'soft' THEN 'soft' ELSE 'hard' END,
           ARRAY[h.link_type, n.link_type], m.entity_type, m.entity_key
    FROM hop1 h
    CROSS JOIN LATERAL ${edgesOf(site, 'h.entity_id')} n
    CROSS JOIN LATERAL (SELECT x.entity_type, x.entity_key FROM entities x WHERE x.id = n.entity_id OFFSET 0) m
    WHERE NOT h.quarantine_hub
      AND NOT (h.link_class = 'soft' AND n.link_class = 'soft')
      AND n.entity_id IS DISTINCT FROM ${acctId}
)`);
    ctes.push(`hood_rows AS (
    SELECT q.hops, q.strength, q.via, q.entity_type, q.entity_key, x.anchor_strength, x.reason_category
    FROM paths q
    LEFT JOIN LATERAL (
        SELECT r.anchor_strength, r.reason_category
        FROM poison_records r
        WHERE r.site_id = ${site} AND r.entity_id = q.entity_id AND r.active
          AND (r.expires_at IS NULL OR r.expires_at > now())
        ORDER BY (r.anchor_strength = 'hard') DESC
        LIMIT 1
    ) x ON true
    ORDER BY (x.anchor_strength IS NULL), q.hops, q.entity_id, q.via
    LIMIT 200
)`);
  }

  const withAccount = shape.acct ? p.ref('account') : 'NULL::text';

  if (shape.pay && shape.acct) {
    ctes.push(`decl AS (
    SELECT count(*)::integer AS declines, count(DISTINCT pa.cardholder_norm_hash)::integer AS names
    FROM payment_attempts pa
    WHERE pa.site_id = ${site} AND pa.account_id = ${withAccount} AND pa.status = 'failed'
      AND pa.created_at > now() - interval '24 hours'
)`);
    joins.push('LEFT JOIN decl ON true');
  }

  if (shape.inst) {
    ctes.push(`inst AS MATERIALIZED (
    SELECT i.id, (i.verified_good_at IS NOT NULL) AS verified_good
    FROM payment_instruments i
    WHERE i.site_id = ${site} AND i.rail = ${p.ref('rail')} AND i.instrument_key = ${p.ref('instrumentKey')}
)`);
    joins.push('LEFT JOIN inst ON true');
  }

  if (shape.dev && shape.acct) {
    ctes.push(`obs AS (
    SELECT count(*)::integer AS total,
           (count(*) FILTER (WHERE o.device_key LIKE 'fp:%' AND o.last_seen_at > now() - interval '7 days'))::integer AS fp7,
           (count(*) FILTER (WHERE o.device_key LIKE 'ck:%' AND o.last_seen_at > now() - interval '7 days'))::integer AS ck7,
           array_agg(DISTINCT o.country::text) FILTER (
               WHERE o.last_seen_at > now() - interval '7 days' AND NOT o.is_vpn_or_proxy
                 AND o.country IS NOT NULL AND o.country <> 'XX') AS geos7,
           bool_or(o.device_key = ${p.ref('ckDeviceKey')}) AS ck_known,
           bool_or(o.device_key = ${p.ref('fpDeviceKey')}) AS fp_known,
           bool_or(o.device_key = ${p.ref('ckDeviceKey')} AND o.last_seen_at > now() - interval '7 days') AS ck_recent,
           bool_or(o.device_key = ${p.ref('fpDeviceKey')} AND o.last_seen_at > now() - interval '7 days') AS fp_recent,
           bool_or(o.country = ${p.ref('ipCountry')}) AS country_known,
           bool_or(o.asn = ${p.ref('ipAsn')}) AS asn_known,
           mode() WITHIN GROUP (ORDER BY o.country::text) FILTER (
               WHERE NOT o.is_vpn_or_proxy AND o.country IS NOT NULL AND o.country <> 'XX') AS primary_country
    FROM account_device_observations o
    WHERE o.site_id = ${site} AND o.account_id = ${withAccount}
)`);
    joins.push('LEFT JOIN obs ON true');
  }

  if (shape.bump) {
    ctes.push(`bump AS (
    INSERT INTO rate_and_quota_counters (site_id, bucket_type, bucket_key, window_start)
    SELECT ${site}, t.bucket_type, t.bucket_key, t.window_start
    FROM unnest(${p.ref('bumpTypes')}, ${p.ref('bumpKeys')}, ${p.ref('bumpWindows')})
         AS t(bucket_type, bucket_key, window_start)
    ${shape.idem ? 'WHERE NOT EXISTS (SELECT 1 FROM idem)' : ''}
    ON CONFLICT (site_id, bucket_type, bucket_key, window_start)
    DO UPDATE SET count = rate_and_quota_counters.count + 1, updated_at = now()
    RETURNING bucket_type, count
)`);
  }

  // -- the context row: a fixed column list, NULL where a fragment is absent ------
  const cols: string[] = [];
  cols.push(shape.idem ? '(SELECT id FROM idem) AS idem_id' : 'NULL::uuid AS idem_id');
  cols.push(
    shape.acct
      ? `acct.id AS acct_id, acct.verified_good AS acct_verified_good, acct.manual_vip AS acct_manual_vip,
       acct.frozen AS acct_frozen, acct.ltv AS acct_ltv, acct.first_seen_at AS acct_first_seen_at`
      : `NULL::bigint AS acct_id, NULL::boolean AS acct_verified_good, NULL::boolean AS acct_manual_vip,
       NULL::boolean AS acct_frozen, NULL::bigint AS acct_ltv, NULL::timestamptz AS acct_first_seen_at`,
  );
  cols.push(
    shape.anchors
      ? `(SELECT jsonb_agg(jsonb_build_array(a.entity_type, a.entity_key, a.quarantine_hub, a.allowlisted,
                                           a.link_present, a.link_fresh))
        FROM anch a) AS anchors`
      : 'NULL::jsonb AS anchors',
  );
  cols.push(
    hasHood
      ? `(SELECT jsonb_agg(jsonb_build_array(r.hops, r.strength, r.via, r.entity_type, r.entity_key,
                                           r.anchor_strength, r.reason_category))
        FROM hood_rows r) AS hood`
      : 'NULL::jsonb AS hood',
  );
  cols.push(
    shape.pay && shape.acct
      ? 'decl.declines, decl.names AS declined_names'
      : 'NULL::integer AS declines, NULL::integer AS declined_names',
  );
  if (shape.inst) {
    cols.push('inst.id AS inst_id, inst.verified_good AS inst_verified_good');
    cols.push(
      shape.acct
        ? `CASE WHEN inst.id IS NOT NULL THEN EXISTS (
           SELECT 1 FROM payment_attempts pa
           WHERE pa.site_id = ${site} AND pa.instrument_id = inst.id AND pa.account_id = ${withAccount}
             AND pa.status = 'succeeded'
       ) END AS inst_known`
        : 'NULL::boolean AS inst_known',
    );
    cols.push(`CASE WHEN inst.id IS NOT NULL AND ${p.ref('cardholderHash')} IS NOT NULL THEN EXISTS (
           SELECT 1 FROM payment_attempts pa
           WHERE pa.site_id = ${site} AND pa.instrument_id = inst.id AND pa.account_id IS DISTINCT FROM ${withAccount}
             AND pa.cardholder_norm_hash IS NOT NULL AND pa.cardholder_norm_hash <> ${p.ref('cardholderHash')}
       ) END AS cardholder_mismatch`);
  } else {
    cols.push(`NULL::uuid AS inst_id, NULL::boolean AS inst_verified_good, NULL::boolean AS inst_known,
       NULL::boolean AS cardholder_mismatch`);
  }
  cols.push(
    shape.dev && shape.acct
      ? `obs.total AS obs_total, obs.fp7, obs.ck7, obs.geos7, obs.ck_known, obs.fp_known, obs.ck_recent,
       obs.fp_recent, obs.country_known, obs.asn_known, obs.primary_country`
      : `NULL::integer AS obs_total, NULL::integer AS fp7, NULL::integer AS ck7, NULL::text[] AS geos7,
       NULL::boolean AS ck_known, NULL::boolean AS fp_known, NULL::boolean AS ck_recent, NULL::boolean AS fp_recent,
       NULL::boolean AS country_known, NULL::boolean AS asn_known, NULL::text AS primary_country`,
  );
  cols.push(
    shape.stuffing
      ? `(SELECT count(DISTINCT o.account_id)::integer
        FROM account_device_observations o
        WHERE o.site_id = ${site} AND o.device_key = ANY (${p.ref('stuffingKeys')})
          AND o.last_seen_at > now() - interval '1 hour' AND o.account_id IS DISTINCT FROM ${withAccount})
           AS other_accounts_1h`
      : 'NULL::integer AS other_accounts_1h',
  );
  cols.push(
    shape.parallel && shape.acct
      ? `(SELECT count(DISTINCT d.session_token)::integer
        FROM decisions d
        WHERE d.site_id = ${site} AND d.account_id = ${withAccount} AND d.action IN ('checkout', 'card_save')
          AND d.created_at > now() - interval '60 seconds'
          AND d.session_token IS NOT NULL AND d.session_token IS DISTINCT FROM ${p.ref('sessionToken')})
           AS parallel_sessions`
      : 'NULL::integer AS parallel_sessions',
  );
  cols.push(
    shape.bump ? '(SELECT jsonb_object_agg(b.bucket_type, b.count) FROM bump b) AS bumped' : 'NULL::jsonb AS bumped',
  );
  cols.push(
    shape.peek
      ? `(SELECT jsonb_object_agg(k.bucket_type, k.count)
        FROM unnest(${p.ref('peekTypes')}, ${p.ref('peekKeys')}, ${p.ref('peekWindows')})
             AS t(bucket_type, bucket_key, window_start)
        CROSS JOIN LATERAL (
            SELECT c.bucket_type, c.count
            FROM rate_and_quota_counters c
            WHERE c.site_id = ${site} AND c.bucket_type = t.bucket_type AND c.bucket_key = t.bucket_key
              AND c.window_start = t.window_start
            OFFSET 0
        ) k) AS peeked`
      : 'NULL::jsonb AS peeked',
  );

  const text = `${ctes.length > 0 ? `WITH ${ctes.join(',\n')}\n` : ''}SELECT ${cols.join(',\n       ')}
FROM (SELECT 1) one
${joins.join('\n')}`;
  return { name, text, slots: p.slots };
}

const statementCache = new Map<number, ContextStatement>();

/** The context statement of a request shape; built once and reused. */
export function contextStatement(shape: ContextShape): ContextStatement {
  let bits = 0;
  for (let i = 0; i < SHAPE_FLAGS.length; i += 1) {
    if (shape[SHAPE_FLAGS[i]!]) bits |= 1 << i;
  }
  let statement = statementCache.get(bits);
  if (statement === undefined) {
    statement = buildContextStatement(shape, `dm_ctx_${bits.toString(36)}`);
    statementCache.set(bits, statement);
  }
  return statement;
}

/** True when a shape reads nothing, i.e. the request needs no context statement at all. */
export function isEmptyShape(shape: ContextShape): boolean {
  for (const flag of SHAPE_FLAGS) {
    if (shape[flag]) return false;
  }
  return true;
}

/** The context row of a request that reads nothing. */
export const EMPTY_CONTEXT_ROW: ContextRow = {
  idem_id: null,
  acct_id: null,
  acct_verified_good: null,
  acct_manual_vip: null,
  acct_frozen: null,
  acct_ltv: null,
  acct_first_seen_at: null,
  anchors: null,
  hood: null,
  declines: null,
  declined_names: null,
  inst_id: null,
  inst_verified_good: null,
  inst_known: null,
  cardholder_mismatch: null,
  obs_total: null,
  fp7: null,
  ck7: null,
  geos7: null,
  ck_known: null,
  fp_known: null,
  ck_recent: null,
  fp_recent: null,
  country_known: null,
  asn_known: null,
  primary_country: null,
  other_accounts_1h: null,
  parallel_sessions: null,
  bumped: null,
  peeked: null,
};

export function contextValues(statement: ContextStatement, params: ContextParams): unknown[] {
  const slots = statement.slots;
  const values = new Array<unknown>(slots.length);
  for (let i = 0; i < slots.length; i += 1) {
    const value = params[slots[i]!];
    values[i] = value === undefined ? null : value;
  }
  return values;
}

export type AnchorRow = [
  entityType: string,
  entityKey: string,
  quarantineHub: boolean,
  allowlisted: boolean,
  linkPresent: boolean,
  linkFresh: boolean,
];

export type HoodRow = [
  hops: number,
  strength: 'seed' | 'hard' | 'soft',
  via: string[],
  entityType: string,
  entityKey: string,
  poisonStrength: 'hard' | 'soft' | null,
  poisonCategory: string | null,
];

export interface ContextRow {
  idem_id: string | null;
  acct_id: string | null;
  acct_verified_good: boolean | null;
  acct_manual_vip: boolean | null;
  acct_frozen: boolean | null;
  acct_ltv: string | null;
  acct_first_seen_at: Date | null;
  anchors: AnchorRow[] | null;
  hood: HoodRow[] | null;
  declines: number | null;
  declined_names: number | null;
  inst_id: string | null;
  inst_verified_good: boolean | null;
  inst_known: boolean | null;
  cardholder_mismatch: boolean | null;
  /** Filled by the follow-up reissue lookup, only for a verified account presenting an unverified card. */
  reissue_match?: boolean | null;
  obs_total: number | null;
  fp7: number | null;
  ck7: number | null;
  geos7: string[] | null;
  ck_known: boolean | null;
  fp_known: boolean | null;
  ck_recent: boolean | null;
  fp_recent: boolean | null;
  country_known: boolean | null;
  asn_known: boolean | null;
  primary_country: string | null;
  other_accounts_1h: number | null;
  parallel_sessions: number | null;
  bumped: Record<string, number> | null;
  peeked: Record<string, number> | null;
}

// ---------------------------------------------------------------------------
// Commit statements
// ---------------------------------------------------------------------------

const DECISION_COLUMNS = `(id, site_id, idempotency_key, action, account_id, session_token, rail, amount_cents, currency,
     computed_verdict, returned_verdict, is_shadow, is_holdout, signal_families, reason_codes, risk_score,
     latency_us, context_snapshot)`;

const DECISION_VALUES = `($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::text[], $15::text[], $16, $17,
        $18::jsonb)`;

/** The decision row alone: the whole commit of a request that has no graph writes. */
export const DECISION_INSERT_SQL = `
INSERT INTO decisions
    ${DECISION_COLUMNS}
VALUES ${DECISION_VALUES}
ON CONFLICT (site_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
RETURNING id`;

/** Graph and session writes of a request; parameters $19 to $35. */
const WRITE_CTES = `
WITH want AS MATERIALIZED (
    SELECT t.entity_type, t.entity_key, t.tier
    FROM unnest($19::text[], $20::text[], $21::text[]) AS t(entity_type, entity_key, tier)
),
ins_e AS (
    INSERT INTO entities (site_id, entity_type, entity_key, collision_tier)
    SELECT $2::uuid, w.entity_type, w.entity_key, w.tier FROM want w
    ON CONFLICT (site_id, entity_type, entity_key) DO NOTHING
    RETURNING id, entity_type, entity_key
),
ents AS MATERIALIZED (
    SELECT id, entity_type, entity_key FROM ins_e
    UNION ALL
    SELECT e.id, e.entity_type, e.entity_key
    FROM want w
    JOIN entities e ON e.site_id = $2::uuid AND e.entity_type = w.entity_type AND e.entity_key = w.entity_key
),
ins_l AS (
    INSERT INTO entity_links
        (site_id, entity_a_id, entity_b_id, link_class, link_type, confidence, corroborated_by, provenance,
         binding_source)
    SELECT $2::uuid, LEAST(a.id, b.id), GREATEST(a.id, b.id),
           CASE WHEN t.link_type IN ('fp_stable_hw', 'weak_card_tuple', 'checkout_ip') THEN 'soft' ELSE 'hard' END,
           t.link_type, t.confidence, t.corroborated_by,
           jsonb_build_object('source', 'decide', 'decision_id', $1::uuid::text, 'session_token', $6::text),
           'server_signed'
    FROM unnest($22::text[], $23::text[], $24::text[], $25::text[], $26::text[], $27::numeric[], $28::text[])
         AS t(a_type, a_key, b_type, b_key, link_type, confidence, corroborated_by)
    JOIN ents a ON a.entity_type = t.a_type AND a.entity_key = t.a_key
    JOIN ents b ON b.entity_type = t.b_type AND b.entity_key = t.b_key
    WHERE a.id <> b.id
    ON CONFLICT (site_id, entity_a_id, entity_b_id, link_type) WHERE revoked_at IS NULL
    DO UPDATE SET last_seen_at = now(),
                  obs_count = entity_links.obs_count + 1,
                  confidence = GREATEST(entity_links.confidence, EXCLUDED.confidence),
                  corroborated_by = COALESCE(entity_links.corroborated_by, EXCLUDED.corroborated_by)
    RETURNING id
),
bind AS (
    UPDATE browser_sessions s
    SET bound_account_id = COALESCE(s.bound_account_id, $29),
        actions_count = GREATEST(s.actions_count, COALESCE($30::integer, 0))
    WHERE $6::text IS NOT NULL AND s.session_token = $6::text AND s.site_id = $2::uuid
      AND ($29::text IS NOT NULL OR $30::integer IS NOT NULL)
    RETURNING 1
),
seen AS (
    INSERT INTO account_device_observations
        (site_id, account_id, device_key, country, asn, ip_subnet, is_vpn_or_proxy)
    SELECT $2::uuid, $5::text, k.device_key, $32::text, $33::integer, $34::cidr, $35::boolean
    FROM unnest($31::text[]) AS k(device_key)
    WHERE $5::text IS NOT NULL
    ON CONFLICT (site_id, account_id, device_key) DO UPDATE SET
        country = EXCLUDED.country, asn = EXCLUDED.asn, ip_subnet = EXCLUDED.ip_subnet,
        is_vpn_or_proxy = EXCLUDED.is_vpn_or_proxy, last_seen_at = now(),
        hit_count = account_device_observations.hit_count + 1
    RETURNING 1
)`;

/** The decision row together with every graph and session write of the request: one statement, one commit. */
export const DECISION_COMMIT_SQL = `${WRITE_CTES}
INSERT INTO decisions
    ${DECISION_COLUMNS}
VALUES ($1::uuid, $2::uuid, $3, $4, $5::text, $6::text, $7, $8, $9, $10, $11, $12, $13, $14::text[], $15::text[],
        $16, $17, $18::jsonb)
ON CONFLICT (site_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
RETURNING id`;

/**
 * Session and device bookkeeping alone, written off the request path when a
 * request has no graph writes of its own.
 *   $1 site, $2 session token, $3 account to bind, $4 action count to persist,
 *   $5 account id, $6 device keys, $7 country, $8 ASN, $9 subnet, $10 via VPN / proxy
 */
export const SESSION_BOOKKEEPING_SQL = `
WITH bind AS (
    UPDATE browser_sessions s
    SET bound_account_id = COALESCE(s.bound_account_id, $3),
        actions_count = GREATEST(s.actions_count, COALESCE($4::integer, 0))
    WHERE s.session_token = $2::text AND s.site_id = $1::uuid
      AND ($3::text IS NOT NULL OR $4::integer IS NOT NULL)
    RETURNING 1
),
seen AS (
    INSERT INTO account_device_observations
        (site_id, account_id, device_key, country, asn, ip_subnet, is_vpn_or_proxy)
    SELECT $1::uuid, $5::text, k.device_key, $7::text, $8::integer, $9::cidr, $10::boolean
    FROM unnest($6::text[]) AS k(device_key)
    WHERE $5::text IS NOT NULL
    ON CONFLICT (site_id, account_id, device_key) DO UPDATE SET
        country = EXCLUDED.country, asn = EXCLUDED.asn, ip_subnet = EXCLUDED.ip_subnet,
        is_vpn_or_proxy = EXCLUDED.is_vpn_or_proxy, last_seen_at = now(),
        hit_count = account_device_observations.hit_count + 1
    RETURNING 1
)
SELECT (SELECT count(*) FROM bind) + (SELECT count(*) FROM seen) AS written`;

/**
 * Card-reissue continuity, asked only for a verified account that presents a
 * card which is not verified itself: is there a trusted card of the same
 * holder, brand and country that this account has paid with, and has the
 * account paid before from the device it is using now?
 *   $1 site, $2 cardholder hash, $3 brand, $4 country, $5 rail, $6 instrument key,
 *   $7 account id, $8 cookie id, $9 fp_stable_hw
 */
export const REISSUE_MATCH_SQL = `
SELECT (
    EXISTS (
        SELECT 1 FROM payment_instruments i2
        WHERE i2.site_id = $1::uuid AND i2.cardholder_norm_hash = $2::text AND i2.card_brand = $3::text
          AND i2.card_country = $4::text AND i2.verified_good_at IS NOT NULL
          AND NOT (i2.rail = $5::text AND i2.instrument_key = $6::text)
          AND EXISTS (SELECT 1 FROM payment_attempts pa
                      WHERE pa.site_id = $1::uuid AND pa.instrument_id = i2.id AND pa.account_id = $7::text
                        AND pa.status = 'succeeded'))
    AND EXISTS (
        SELECT 1 FROM payment_evidence pe
        WHERE pe.site_id = $1::uuid AND pe.account_id = $7::text AND NOT pe.disputed AND NOT pe.refunded
          AND (pe.cookie_id = $8::text OR pe.fp_stable_hw = $9::text))
) AS reissue_match`;

/**
 * Hub quarantine: flags the given device nodes (cookie / fingerprint) that are
 * now linked to at least $4 accounts which existed for a day or longer before
 * the device first touched them. Run after a new device link was committed.
 *   $1 site, $2 entity types, $3 entity keys, $4 threshold
 */
export const HUB_QUARANTINE_SQL = `
UPDATE entities e
SET quarantine_hub = true, quarantine_reason = 'auto_5_accounts_hub', quarantined_at = now()
FROM unnest($2::text[], $3::text[]) AS t(entity_type, entity_key)
WHERE e.site_id = $1::uuid AND e.entity_type = t.entity_type AND e.entity_key = t.entity_key
  AND NOT e.quarantine_hub
  AND NOT (e.staff_allowlisted_at IS NOT NULL
           AND (e.staff_allowlisted_until IS NULL OR e.staff_allowlisted_until > now()))
  AND (
      SELECT count(*)
      FROM (
          (SELECT l.entity_b_id AS other_id, l.first_seen_at
           FROM entity_links l
           WHERE l.site_id = $1::uuid AND l.entity_a_id = e.id AND l.revoked_at IS NULL
           LIMIT 256)
          UNION ALL
          (SELECT l.entity_a_id AS other_id, l.first_seen_at
           FROM entity_links l
           WHERE l.site_id = $1::uuid AND l.entity_b_id = e.id AND l.revoked_at IS NULL
           LIMIT 256)
      ) n
      JOIN entities o ON o.id = n.other_id
      WHERE o.entity_type = 'account' AND o.first_seen_at < n.first_seen_at - interval '24 hours'
  ) >= $4::integer
RETURNING e.entity_type, e.entity_key`;
