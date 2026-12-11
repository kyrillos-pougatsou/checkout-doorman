import type { Pool } from 'pg';
import { withReadOnlyQuery } from './db.ts';
import type { ReadOnlyClient } from './db.ts';
import { untrusted } from './sanitize.ts';

/**
 * The six read-only MCP tools.
 *
 * Rules every tool follows:
 *   * the site comes from the authenticated key and nowhere else: no tool
 *     accepts a site parameter and every statement filters on `site_id = $1`;
 *   * all database access goes through `withReadOnlyQuery`;
 *   * values an end user can influence are returned only inside an
 *     `untrusted_fields` object, after sanitisation;
 *   * no tool reads `api_keys`, `picasso_reference_hashes`, or the secret
 *     columns of `sites` (`worker_signing_secret`, `webhook_secret`,
 *     `rules_config`).
 */

export interface ToolContext {
  pool: Pool;
  /** Site of the authenticated key. */
  siteId: string;
}

/** Thrown for arguments that do not match a tool's input schema. */
export class ToolInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ToolInputError';
  }
}

type JsonSchema = Record<string, unknown>;

export interface ToolDefinition {
  name: string;
  title: string;
  description: string;
  inputSchema: JsonSchema;
  run(ctx: ToolContext, args: Record<string, unknown>): Promise<Record<string, unknown>>;
}

// ---------------------------------------------------------------------------
// Argument validation
// ---------------------------------------------------------------------------

function checkKeys(args: Record<string, unknown>, allowed: readonly string[]): void {
  for (const key of Object.keys(args)) {
    if (allowed.includes(key)) continue;
    if (key === 'site_id' || key === 'site' || key === 'workspace_id') {
      throw new ToolInputError('the site is fixed by the API key and cannot be passed as an argument');
    }
    throw new ToolInputError(`unknown argument; allowed arguments: ${allowed.join(', ')}`);
  }
}

function stringArg(args: Record<string, unknown>, name: string, maxLen: number): string {
  const value = args[name];
  if (typeof value !== 'string' || value.length === 0) throw new ToolInputError(`${name} must be a non-empty string`);
  if (value.length > maxLen) throw new ToolInputError(`${name} must be at most ${maxLen} characters`);
  if (value.includes('\u0000')) throw new ToolInputError(`${name} must not contain NUL characters`);
  return value;
}

function intArg(args: Record<string, unknown>, name: string, min: number, max: number, fallback: number): number {
  const value = args[name];
  if (value === undefined || value === null) return fallback;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new ToolInputError(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function boolArg(args: Record<string, unknown>, name: string, fallback: boolean): boolean {
  const value = args[name];
  if (value === undefined || value === null) return fallback;
  if (typeof value !== 'boolean') throw new ToolInputError(`${name} must be true or false`);
  return value;
}

function enumArg<T extends string>(args: Record<string, unknown>, name: string, allowed: readonly T[]): T {
  const value = args[name];
  if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
    throw new ToolInputError(`${name} must be one of: ${allowed.join(', ')}`);
  }
  return value as T;
}

// ---------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Live poison only: active and not past its expiry. */
const POISON_IS_LIVE = `r.active AND (r.expires_at IS NULL OR r.expires_at > now())`;

/** Live staff allowlisting of a hub entity aliased `e`. */
const ALLOWLIST_IS_LIVE = `(e.staff_allowlisted_at IS NOT NULL
        AND (e.staff_allowlisted_until IS NULL OR e.staff_allowlisted_until > now()))`;

interface PoisonColumns {
  poison_active: number | null;
  poison_has_hard: boolean | null;
  poison_categories: string[] | null;
  poison_latest_at: Date | null;
}

/** LATERAL sub-select summarising the live poison of the entity whose id is `idExpr`. */
function poisonLateral(idExpr: string): string {
  return `LEFT JOIN LATERAL (
        SELECT count(*)::integer AS poison_active,
               bool_or(r.anchor_strength = 'hard') AS poison_has_hard,
               array_agg(DISTINCT r.reason_category) AS poison_categories,
               max(r.created_at) AS poison_latest_at
        FROM poison_records r
        WHERE r.site_id = $1 AND r.entity_id = ${idExpr} AND ${POISON_IS_LIVE}
    ) p ON true`;
}

function poisonSummary(row: PoisonColumns): Record<string, unknown> {
  const active = row.poison_active ?? 0;
  return {
    active_records: active,
    strongest_anchor: active === 0 ? null : row.poison_has_hard ? 'hard' : 'soft',
    reason_categories: row.poison_categories ?? [],
    latest_at: row.poison_latest_at,
  };
}

function toNumber(value: string | number | null): number | null {
  if (value === null) return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function ratio(part: number, total: number): number | null {
  return total > 0 ? Math.round((part / total) * 10_000) / 10_000 : null;
}

// ---------------------------------------------------------------------------
// 1. get_linked_accounts
// ---------------------------------------------------------------------------

interface AccountRow extends PoisonColumns {
  id: string;
  entity_key: string;
  verified_good: boolean;
  verified_good_reason: string | null;
  manual_vip: boolean;
  auto_top_up_frozen: boolean;
  saved_cards_frozen: boolean;
  first_seen_at: Date;
  last_seen_at: Date;
}

interface LinkedRow extends AccountRow {
  min_hops: number;
  path_strength: 'hard' | 'soft';
  via_link_types: string[];
  signed_path: boolean | null;
  via_entity_types: string[] | null;
}

interface HubRow {
  id: string;
  entity_type: string;
  entity_key: string;
  quarantine_reason: string | null;
  quarantined_at: Date | null;
  staff_allowlisted: boolean;
  link_type: string;
}

interface NeighborhoodPoisonRow {
  entity_type: string;
  anchor_strength: string;
  reason_category: string;
  records: number;
  entities: number;
  nearest_hops: number;
  latest_at: Date;
}

const ACCOUNT_COLUMNS = `e.id, e.entity_key,
       (e.verified_good_at IS NOT NULL) AS verified_good, e.verified_good_reason, e.manual_vip,
       e.auto_top_up_frozen, e.saved_cards_frozen, e.first_seen_at, e.last_seen_at`;

/**
 * Live edges of the seed account ($2), with the same per-direction fan-out
 * cap as `traverse_entity_neighborhood`.
 */
const SEED_EDGES_CTE = `seed_edges AS MATERIALIZED (
    (SELECT l.entity_b_id AS mid_id, l.link_class, l.link_type, l.binding_source
     FROM entity_links l
     WHERE l.site_id = $1 AND l.entity_a_id = $2::bigint AND l.revoked_at IS NULL
     LIMIT 256)
    UNION ALL
    (SELECT l.entity_a_id AS mid_id, l.link_class, l.link_type, l.binding_source
     FROM entity_links l
     WHERE l.site_id = $1 AND l.entity_b_id = $2::bigint AND l.revoked_at IS NULL
     LIMIT 256)
)`;

const HOOD_CTE = `hood AS MATERIALIZED (
    SELECT n.entity_id, n.min_hops, n.path_strength, n.via_link_types
    FROM traverse_entity_neighborhood($1::uuid, ARRAY[$2::bigint]) n
    WHERE n.min_hops > 0
)`;

/**
 * Accounts in the typed neighbourhood of the seed. The traversal function
 * decides reachability (and never transits a quarantined hub); the lateral
 * below only re-reads the edges of the representative path to report how
 * they were bound and through which kind of entity they run.
 */
const LINKED_ACCOUNTS_SQL = `
WITH ${HOOD_CTE},
${SEED_EDGES_CTE},
linked AS (
    SELECT ${ACCOUNT_COLUMNS}, h.min_hops, h.path_strength, h.via_link_types
    FROM hood h
    JOIN entities e ON e.site_id = $1 AND e.id = h.entity_id
    WHERE e.entity_type = 'account' AND NOT e.quarantine_hub
    ORDER BY (h.path_strength = 'hard') DESC, h.min_hops, e.last_seen_at DESC, e.id
    LIMIT $3
)
SELECT k.*, b.signed_path, b.via_entity_types,
       p.poison_active, p.poison_has_hard, p.poison_categories, p.poison_latest_at
FROM linked k
LEFT JOIN LATERAL (
    SELECT bool_or(x.signed) AS signed_path,
           array_agg(DISTINCT x.via_entity_type) FILTER (WHERE x.via_entity_type IS NOT NULL) AS via_entity_types
    FROM (
        SELECT (se.binding_source = 'server_signed') AS signed, NULL::text AS via_entity_type
        FROM seed_edges se
        WHERE cardinality(k.via_link_types) = 1
          AND se.mid_id = k.id AND se.link_type = k.via_link_types[1]
        UNION ALL
        SELECT (se.binding_source = 'server_signed' AND l2.binding_source = 'server_signed'), m.entity_type
        FROM seed_edges se
        JOIN entities m ON m.site_id = $1 AND m.id = se.mid_id AND NOT m.quarantine_hub
        JOIN entity_links l2
          ON l2.site_id = $1 AND l2.revoked_at IS NULL
         AND l2.entity_a_id = LEAST(se.mid_id, k.id) AND l2.entity_b_id = GREATEST(se.mid_id, k.id)
         AND l2.link_type = k.via_link_types[2]
        WHERE cardinality(k.via_link_types) = 2
          AND se.link_type = k.via_link_types[1] AND se.mid_id <> k.id
    ) x
) b ON true
${poisonLateral('k.id')}
ORDER BY (k.path_strength = 'hard') DESC, k.min_hops, k.last_seen_at DESC, k.id`;

/**
 * Accounts that are connected to the seed only across a quarantined hub,
 * i.e. exactly the paths the traversal refuses to follow. Read on request
 * only, and always labelled as such.
 */
const HUB_TRANSIT_ACCOUNTS_SQL = `
WITH ${HOOD_CTE},
${SEED_EDGES_CTE},
behind AS (
    SELECT DISTINCT ON (e.id)
           ${ACCOUNT_COLUMNS},
           CASE WHEN se.link_class = 'soft' OR n.link_class = 'soft' THEN 'soft' ELSE 'hard' END AS path_strength,
           ARRAY[se.link_type, n.link_type] AS via_link_types,
           (se.binding_source = 'server_signed' AND n.binding_source = 'server_signed') AS signed_path,
           ARRAY[m.entity_type] AS via_entity_types
    FROM seed_edges se
    JOIN entities m ON m.site_id = $1 AND m.id = se.mid_id AND m.quarantine_hub
    CROSS JOIN LATERAL (
        (SELECT l.entity_b_id AS entity_id, l.link_class, l.link_type, l.binding_source
         FROM entity_links l
         WHERE l.site_id = $1 AND l.entity_a_id = m.id AND l.revoked_at IS NULL
         LIMIT 256)
        UNION ALL
        (SELECT l.entity_a_id AS entity_id, l.link_class, l.link_type, l.binding_source
         FROM entity_links l
         WHERE l.site_id = $1 AND l.entity_b_id = m.id AND l.revoked_at IS NULL
         LIMIT 256)
    ) n
    JOIN entities e ON e.site_id = $1 AND e.id = n.entity_id
    WHERE e.entity_type = 'account'
      AND e.id <> $2::bigint
      AND NOT (se.link_class = 'soft' AND n.link_class = 'soft')
      AND NOT EXISTS (SELECT 1 FROM hood h WHERE h.entity_id = e.id)
    ORDER BY e.id, (se.link_class = 'hard' AND n.link_class = 'hard') DESC
)
SELECT k.*, 2 AS min_hops, p.poison_active, p.poison_has_hard, p.poison_categories, p.poison_latest_at
FROM behind k
${poisonLateral('k.id')}
ORDER BY (k.path_strength = 'hard') DESC, k.last_seen_at DESC, k.id
LIMIT $3`;

const ADJACENT_HUBS_SQL = `
WITH ${SEED_EDGES_CTE}
SELECT DISTINCT ON (e.id)
       e.id, e.entity_type, e.entity_key, e.quarantine_reason, e.quarantined_at,
       ${ALLOWLIST_IS_LIVE} AS staff_allowlisted, se.link_type
FROM seed_edges se
JOIN entities e ON e.site_id = $1 AND e.id = se.mid_id AND e.quarantine_hub
ORDER BY e.id
LIMIT 50`;

const NEIGHBORHOOD_POISON_SQL = `
SELECT e.entity_type, r.anchor_strength, r.reason_category,
       count(*)::integer AS records,
       count(DISTINCT r.entity_id)::integer AS entities,
       min(n.min_hops)::integer AS nearest_hops,
       max(r.created_at) AS latest_at
FROM traverse_entity_neighborhood($1::uuid, ARRAY[$2::bigint]) n
JOIN poison_records r ON r.site_id = $1 AND r.entity_id = n.entity_id AND ${POISON_IS_LIVE}
JOIN entities e ON e.site_id = $1 AND e.id = n.entity_id
GROUP BY e.entity_type, r.anchor_strength, r.reason_category
ORDER BY (r.anchor_strength = 'hard') DESC, min(n.min_hops), count(*) DESC, e.entity_type, r.reason_category
LIMIT 50`;

function accountSummary(row: AccountRow): Record<string, unknown> {
  return {
    ...untrusted({ account_id: row.entity_key }),
    verified_good: row.verified_good,
    verified_good_reason: row.verified_good_reason,
    manual_vip: row.manual_vip,
    cards_frozen: row.auto_top_up_frozen || row.saved_cards_frozen,
    auto_top_up_frozen: row.auto_top_up_frozen,
    saved_cards_frozen: row.saved_cards_frozen,
    first_seen_at: row.first_seen_at,
    last_seen_at: row.last_seen_at,
    poison: poisonSummary(row),
  };
}

function linkedAccount(row: LinkedRow, viaQuarantinedHub: boolean): Record<string, unknown> {
  return {
    ...accountSummary(row),
    min_hops: row.min_hops,
    path_strength: row.path_strength,
    via_link_types: row.via_link_types,
    via_entity_types: row.via_entity_types ?? [],
    // Weakest binding on the best path: client_unverified when no path of the
    // reported link types consists of server-signed edges only.
    binding_source: row.signed_path === null ? null : row.signed_path ? 'server_signed' : 'client_unverified',
    via_quarantined_hub: viaQuarantinedHub,
  };
}

async function getLinkedAccounts(ctx: ToolContext, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  checkKeys(args, ['account_id', 'include_quarantined_hubs', 'limit']);
  const accountId = stringArg(args, 'account_id', 256);
  const includeHubs = boolArg(args, 'include_quarantined_hubs', false);
  const limit = intArg(args, 'limit', 1, 100, 25);

  return withReadOnlyQuery(ctx.pool, async (db) => {
    const seedRows = await db.query<AccountRow>(
      `SELECT ${ACCOUNT_COLUMNS}, p.poison_active, p.poison_has_hard, p.poison_categories, p.poison_latest_at
       FROM entities e
       ${poisonLateral('e.id')}
       WHERE e.site_id = $1 AND e.entity_type = 'account' AND e.entity_key = $2`,
      [ctx.siteId, accountId],
    );
    const seed = seedRows.rows[0];
    if (seed === undefined) {
      return {
        found: false,
        account: untrusted({ account_id: accountId }),
        linked_accounts: [],
        note: 'no account with this id is known for the site of this API key',
      };
    }

    const params = [ctx.siteId, seed.id];
    const linkedRows = (await db.query<LinkedRow>(LINKED_ACCOUNTS_SQL, [...params, limit + 1])).rows;
    const hubs = (await db.query<HubRow>(ADJACENT_HUBS_SQL, params)).rows;
    const poison = (await db.query<NeighborhoodPoisonRow>(NEIGHBORHOOD_POISON_SQL, params)).rows;

    let truncated = linkedRows.length > limit;
    const linked = linkedRows.slice(0, limit).map((row) => linkedAccount(row, false));
    if (includeHubs && hubs.length > 0) {
      // Also asked when the page is already full, to know whether more exist.
      const room = limit - linked.length;
      const behind = (await db.query<LinkedRow>(HUB_TRANSIT_ACCOUNTS_SQL, [...params, room + 1])).rows;
      truncated = truncated || behind.length > room;
      linked.push(...behind.slice(0, room).map((row) => linkedAccount(row, true)));
    }

    return {
      found: true,
      account: accountSummary(seed),
      linked_accounts: linked,
      linked_accounts_returned: linked.length,
      truncated,
      quarantined_hubs_included: includeHubs,
      // Hubs directly attached to the account. Accounts that are reachable
      // only across one of them are left out unless include_quarantined_hubs is set.
      adjacent_quarantined_hubs: hubs.map((hub) => ({
        entity_id: hub.id,
        entity_type: hub.entity_type,
        ...untrusted({ entity_key: hub.entity_key, quarantine_reason: hub.quarantine_reason }),
        quarantined_at: hub.quarantined_at,
        staff_allowlisted: hub.staff_allowlisted,
        link_type: hub.link_type,
      })),
      neighborhood_poison: poison.map((row) => ({
        entity_type: row.entity_type,
        anchor_strength: row.anchor_strength,
        reason_category: row.reason_category,
        active_records: row.records,
        entities: row.entities,
        nearest_hops: row.nearest_hops,
        latest_at: row.latest_at,
      })),
      traversal: 'up to 2 hops over live edges, at most one soft edge per path, no transit across quarantined hubs',
    };
  });
}

// ---------------------------------------------------------------------------
// 2. get_account_devices
// ---------------------------------------------------------------------------

interface DeviceRow {
  device_key: string;
  country: string | null;
  asn: number | null;
  ip_subnet: string | null;
  is_vpn_or_proxy: boolean;
  first_seen_at: Date;
  last_seen_at: Date;
  hit_count: string;
  other_accounts: number;
}

interface DispersionRow {
  observations: number;
  cookie_devices: number;
  hardware_devices: number;
  countries: number;
  asns: number;
  subnets: number;
  vpn_or_proxy: number;
  observations_7d: number;
  cookie_devices_7d: number;
  hardware_devices_7d: number;
  countries_7d: number;
  new_devices_7d: number;
  hits: string | null;
  first_seen_at: Date | null;
  last_seen_at: Date | null;
  country_list: string[] | null;
}

const DEVICE_ROWS_MAX = 200;
const OTHER_ACCOUNTS_CAP = 50;

async function getAccountDevices(ctx: ToolContext, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  checkKeys(args, ['account_id', 'days']);
  const accountId = stringArg(args, 'account_id', 256);
  const days = intArg(args, 'days', 1, 90, 30);

  return withReadOnlyQuery(ctx.pool, async (db) => {
    const params = [ctx.siteId, accountId, days];
    const devices = (
      await db.query<DeviceRow>(
        `SELECT o.device_key, o.country, o.asn, o.ip_subnet::text AS ip_subnet, o.is_vpn_or_proxy,
                o.first_seen_at, o.last_seen_at, o.hit_count,
                (SELECT count(*)::integer FROM (
                     SELECT 1
                     FROM account_device_observations x
                     WHERE x.site_id = $1 AND x.device_key = o.device_key AND x.account_id <> $2
                     LIMIT ${OTHER_ACCOUNTS_CAP}
                 ) s) AS other_accounts
         FROM account_device_observations o
         WHERE o.site_id = $1 AND o.account_id = $2
           AND o.last_seen_at > now() - make_interval(days => $3::integer)
         ORDER BY o.last_seen_at DESC, o.device_key
         LIMIT ${DEVICE_ROWS_MAX + 1}`,
        params,
      )
    ).rows;
    const d = (
      await db.query<DispersionRow>(
        `SELECT count(*)::integer AS observations,
                (count(*) FILTER (WHERE o.device_key LIKE 'ck:%'))::integer AS cookie_devices,
                (count(*) FILTER (WHERE o.device_key LIKE 'fp:%'))::integer AS hardware_devices,
                count(DISTINCT o.country)::integer AS countries,
                count(DISTINCT o.asn)::integer AS asns,
                count(DISTINCT o.ip_subnet)::integer AS subnets,
                (count(*) FILTER (WHERE o.is_vpn_or_proxy))::integer AS vpn_or_proxy,
                (count(*) FILTER (WHERE o.last_seen_at > now() - interval '7 days'))::integer AS observations_7d,
                (count(*) FILTER (WHERE o.device_key LIKE 'ck:%'
                                    AND o.last_seen_at > now() - interval '7 days'))::integer AS cookie_devices_7d,
                (count(*) FILTER (WHERE o.device_key LIKE 'fp:%'
                                    AND o.last_seen_at > now() - interval '7 days'))::integer AS hardware_devices_7d,
                (count(DISTINCT o.country) FILTER (WHERE o.last_seen_at > now() - interval '7 days'))::integer
                    AS countries_7d,
                (count(*) FILTER (WHERE o.first_seen_at > now() - interval '7 days'))::integer AS new_devices_7d,
                sum(o.hit_count) AS hits,
                min(o.first_seen_at) AS first_seen_at,
                max(o.last_seen_at) AS last_seen_at,
                (array_agg(DISTINCT o.country) FILTER (WHERE o.country IS NOT NULL))[1:20] AS country_list
         FROM account_device_observations o
         WHERE o.site_id = $1 AND o.account_id = $2
           AND o.last_seen_at > now() - make_interval(days => $3::integer)`,
        params,
      )
    ).rows[0]!;

    const shown = devices.slice(0, DEVICE_ROWS_MAX);
    return {
      account: untrusted({ account_id: accountId }),
      window_days: days,
      found: d.observations > 0,
      devices: shown.map((row) => ({
        ...untrusted({ device_key: row.device_key }),
        device_kind: row.device_key.startsWith('ck:') ? 'cookie' : row.device_key.startsWith('fp:') ? 'hardware' : 'other',
        country: row.country,
        asn: row.asn,
        ip_subnet: row.ip_subnet,
        is_vpn_or_proxy: row.is_vpn_or_proxy,
        first_seen_at: row.first_seen_at,
        last_seen_at: row.last_seen_at,
        hit_count: toNumber(row.hit_count),
        // Other accounts of this site seen on the same device key (capped).
        other_accounts_on_device: row.other_accounts,
        other_accounts_capped: row.other_accounts >= OTHER_ACCOUNTS_CAP,
      })),
      devices_returned: shown.length,
      truncated: devices.length > DEVICE_ROWS_MAX,
      // One browser normally yields two device keys: its cookie (ck:) and,
      // on distinguishable hardware, its hardware fingerprint (fp:).
      dispersion: {
        observations: d.observations,
        distinct_cookie_devices: d.cookie_devices,
        distinct_hardware_devices: d.hardware_devices,
        distinct_countries: d.countries,
        distinct_asns: d.asns,
        distinct_ip_subnets: d.subnets,
        vpn_or_proxy_observations: d.vpn_or_proxy,
        vpn_or_proxy_rate: ratio(d.vpn_or_proxy, d.observations),
        total_hits: toNumber(d.hits),
        countries: d.country_list ?? [],
        first_seen_at: d.first_seen_at,
        last_seen_at: d.last_seen_at,
        last_7_days: {
          observations: d.observations_7d,
          distinct_cookie_devices: d.cookie_devices_7d,
          distinct_hardware_devices: d.hardware_devices_7d,
          distinct_countries: d.countries_7d,
          devices_first_seen: d.new_devices_7d,
        },
      },
    };
  });
}

// ---------------------------------------------------------------------------
// 3. list_at_risk_siblings
// ---------------------------------------------------------------------------

const SIBLING_CATEGORIES = ['preemptive_refunds', 'poisoned_accounts', 'quarantined_hubs'] as const;
type SiblingCategory = (typeof SIBLING_CATEGORIES)[number];

const CURSOR_OFFSET_MAX = 100_000;

/** How many of the newest outbox events are searched for card-freeze notices. */
const FREEZE_EVENT_LOOKBACK = 5000;

interface RefundCandidateRow {
  id: string;
  sibling_account_id: string;
  external_payment_id: string;
  rail: string;
  amount_cents: string;
  fee_loss_cents: string;
  p_dispute: string;
  dispute_fee_cents: number;
  ratio_penalty_cents: number;
  keep_expected_loss_cents: string;
  refund_cost_cents: string;
  link_strength: string;
  cardholder_mismatch: boolean;
  recommendation: string;
  created_at: Date;
}

interface PoisonedAccountRow extends AccountRow {
  frozen_at: Date | null;
  flagged_at: Date | null;
}

interface QuarantinedHubRow {
  id: string;
  entity_type: string;
  entity_key: string;
  collision_tier: string | null;
  quarantine_reason: string | null;
  quarantined_at: Date | null;
  last_seen_at: Date;
  staff_allowlisted: boolean;
  staff_allowlisted_at: Date | null;
  staff_allowlisted_until: Date | null;
  linked_accounts: number;
}

async function listPreemptiveRefunds(
  db: ReadOnlyClient,
  siteId: string,
  limit: number,
  offset: number,
): Promise<Record<string, unknown>[]> {
  const { rows } = await db.query<RefundCandidateRow>(
    `SELECT c.id, c.sibling_account_id, c.external_payment_id, c.rail, c.amount_cents, c.fee_loss_cents,
            c.p_dispute, c.dispute_fee_cents, c.ratio_penalty_cents, c.keep_expected_loss_cents,
            c.refund_cost_cents, c.link_strength, c.cardholder_mismatch, c.recommendation, c.created_at
     FROM preemptive_refund_candidates c
     WHERE c.site_id = $1 AND c.status = 'open'
     ORDER BY c.created_at DESC, c.id
     LIMIT $2 OFFSET $3`,
    [siteId, limit + 1, offset],
  );
  return rows.map((row) => {
    const keep = toNumber(row.keep_expected_loss_cents) ?? 0;
    const refund = toNumber(row.refund_cost_cents) ?? 0;
    return {
      candidate_id: row.id,
      ...untrusted({
        sibling_account_id: row.sibling_account_id,
        payment_id: row.external_payment_id,
        rail: row.rail,
      }),
      recommendation: row.recommendation,
      link_strength: row.link_strength,
      cardholder_mismatch: row.cardholder_mismatch,
      created_at: row.created_at,
      ev_math: {
        amount_cents: toNumber(row.amount_cents),
        fee_loss_cents: toNumber(row.fee_loss_cents),
        p_dispute: toNumber(row.p_dispute),
        dispute_fee_cents: row.dispute_fee_cents,
        ratio_penalty_cents: row.ratio_penalty_cents,
        // amount + fee_loss
        refund_cost_cents: refund,
        // p_dispute * (amount + dispute_fee + ratio_penalty)
        keep_expected_loss_cents: keep,
        expected_saving_cents: keep - refund,
        refund_is_cheaper: refund < keep,
      },
    };
  });
}

async function listPoisonedAccounts(
  db: ReadOnlyClient,
  siteId: string,
  limit: number,
  offset: number,
): Promise<Record<string, unknown>[]> {
  const { rows } = await db.query<PoisonedAccountRow>(
    `WITH poisoned AS (
         SELECT r.entity_id,
                count(*)::integer AS poison_active,
                bool_or(r.anchor_strength = 'hard') AS poison_has_hard,
                array_agg(DISTINCT r.reason_category) AS poison_categories,
                max(r.created_at) AS poison_latest_at
         FROM poison_records r
         WHERE r.site_id = $1 AND ${POISON_IS_LIVE}
         GROUP BY r.entity_id
     ),
     freezes AS (
         SELECT o.payload->>'account_id' AS account_id, max(o.created_at) AS frozen_at
         FROM (
             SELECT x.event_type, x.payload, x.created_at
             FROM events_outbox x
             WHERE x.site_id = $1
             ORDER BY x.cursor_id DESC
             LIMIT ${FREEZE_EVENT_LOOKBACK}
         ) o
         WHERE o.event_type = 'account.cards_frozen' AND o.payload->>'account_id' IS NOT NULL
         GROUP BY 1
     ),
     flagged AS (
         SELECT e.id
         FROM poisoned p
         JOIN entities e ON e.site_id = $1 AND e.id = p.entity_id
         WHERE e.entity_type = 'account'
         UNION
         SELECT e.id
         FROM freezes f
         JOIN entities e ON e.site_id = $1 AND e.entity_type = 'account' AND e.entity_key = f.account_id
         WHERE e.auto_top_up_frozen OR e.saved_cards_frozen
     )
     SELECT ${ACCOUNT_COLUMNS},
            p.poison_active, p.poison_has_hard, p.poison_categories, p.poison_latest_at,
            f.frozen_at, GREATEST(p.poison_latest_at, f.frozen_at) AS flagged_at
     FROM flagged g
     JOIN entities e ON e.site_id = $1 AND e.id = g.id
     LEFT JOIN poisoned p ON p.entity_id = e.id
     LEFT JOIN freezes f ON f.account_id = e.entity_key
     ORDER BY GREATEST(p.poison_latest_at, f.frozen_at) DESC NULLS LAST, e.id
     LIMIT $2 OFFSET $3`,
    [siteId, limit + 1, offset],
  );
  return rows.map((row) => ({
    ...accountSummary(row),
    cards_frozen_at: row.frozen_at,
    flagged_at: row.flagged_at,
  }));
}

async function listQuarantinedHubs(
  db: ReadOnlyClient,
  siteId: string,
  limit: number,
  offset: number,
): Promise<Record<string, unknown>[]> {
  const { rows } = await db.query<QuarantinedHubRow>(
    `SELECT e.id, e.entity_type, e.entity_key, e.collision_tier, e.quarantine_reason, e.quarantined_at,
            e.last_seen_at, ${ALLOWLIST_IS_LIVE} AS staff_allowlisted,
            e.staff_allowlisted_at, e.staff_allowlisted_until,
            (SELECT count(*)::integer FROM (
                 (SELECT 1
                  FROM entity_links l
                  JOIN entities a ON a.site_id = $1 AND a.id = l.entity_b_id AND a.entity_type = 'account'
                  WHERE l.site_id = $1 AND l.entity_a_id = e.id AND l.revoked_at IS NULL
                  LIMIT 256)
                 UNION ALL
                 (SELECT 1
                  FROM entity_links l
                  JOIN entities a ON a.site_id = $1 AND a.id = l.entity_a_id AND a.entity_type = 'account'
                  WHERE l.site_id = $1 AND l.entity_b_id = e.id AND l.revoked_at IS NULL
                  LIMIT 256)
             ) s) AS linked_accounts
     FROM entities e
     WHERE e.site_id = $1 AND e.quarantine_hub
     ORDER BY ${ALLOWLIST_IS_LIVE}, e.last_seen_at DESC, e.id
     LIMIT $2 OFFSET $3`,
    [siteId, limit + 1, offset],
  );
  return rows.map((row) => ({
    entity_id: row.id,
    entity_type: row.entity_type,
    ...untrusted({ entity_key: row.entity_key, quarantine_reason: row.quarantine_reason }),
    collision_tier: row.collision_tier,
    quarantined_at: row.quarantined_at,
    last_seen_at: row.last_seen_at,
    linked_accounts: row.linked_accounts,
    linked_accounts_capped: row.linked_accounts >= 512,
    staff_allowlisted: row.staff_allowlisted,
    staff_allowlisted_at: row.staff_allowlisted_at,
    staff_allowlisted_until: row.staff_allowlisted_until,
    needs_allowlist_review: !row.staff_allowlisted,
  }));
}

const SIBLING_NOTES: Record<SiblingCategory, string> = {
  preemptive_refunds:
    'open candidates, newest first; refunding is recommended when refund_cost_cents is below keep_expected_loss_cents',
  poisoned_accounts:
    'accounts with live poison, plus accounts whose cards are still frozen according to the newest ' +
    `${FREEZE_EVENT_LOOKBACK} outbox events of the site; most recently flagged first`,
  quarantined_hubs:
    'devices and cookies shared by many unrelated accounts; hubs without a live staff allowlisting come first',
};

async function listAtRiskSiblings(ctx: ToolContext, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  checkKeys(args, ['category', 'limit', 'cursor_offset']);
  const category = enumArg(args, 'category', SIBLING_CATEGORIES);
  const limit = intArg(args, 'limit', 1, 100, 25);
  const offset = intArg(args, 'cursor_offset', 0, CURSOR_OFFSET_MAX, 0);

  const rows = await withReadOnlyQuery<Record<string, unknown>[]>(ctx.pool, (db) => {
    if (category === 'preemptive_refunds') return listPreemptiveRefunds(db, ctx.siteId, limit, offset);
    if (category === 'poisoned_accounts') return listPoisonedAccounts(db, ctx.siteId, limit, offset);
    return listQuarantinedHubs(db, ctx.siteId, limit, offset);
  });
  const hasMore = rows.length > limit;
  const items = rows.slice(0, limit);
  return {
    category,
    items,
    items_returned: items.length,
    cursor_offset: offset,
    has_more: hasMore,
    next_cursor_offset: hasMore ? offset + limit : null,
    note: SIBLING_NOTES[category],
  };
}

// ---------------------------------------------------------------------------
// 4. inspect_decision
// ---------------------------------------------------------------------------

interface DecisionRow {
  id: string;
  action: string;
  account_id: string | null;
  rail: string | null;
  amount_cents: string | null;
  currency: string | null;
  computed_verdict: string;
  returned_verdict: string;
  is_shadow: boolean;
  is_holdout: boolean;
  signal_families: string[];
  reason_codes: string[];
  risk_score: number;
  latency_us: number;
  created_at: Date;
  session_completeness: string | null;
  diagnostics: unknown;
  edge_reasons: unknown;
}

const DIAGNOSTICS_MAX = 25;
const EDGE_REASONS_MAX = 20;
const REASON_CODES_MAX = 40;
const REASON_CODE = /^[A-Za-z0-9_.-]{1,80}$/;

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function sanitizedDiagnostics(raw: unknown): Record<string, unknown>[] {
  if (!Array.isArray(raw)) return [];
  const out: Record<string, unknown>[] = [];
  for (const item of raw.slice(0, DIAGNOSTICS_MAX)) {
    const entry = asRecord(item);
    if (entry === null) continue;
    out.push({
      severity: entry.severity === 'suspicious' ? 'suspicious' : 'info',
      // The probe compares a server expectation with what the browser
      // reported; both sides can embed browser-supplied text.
      ...untrusted({ probe: entry.probe, expected: entry.expected, received: entry.received }),
    });
  }
  return out;
}

function sanitizedEdgeReasons(raw: unknown): Record<string, unknown>[] {
  if (!Array.isArray(raw)) return [];
  const out: Record<string, unknown>[] = [];
  for (const item of raw.slice(0, EDGE_REASONS_MAX)) {
    const entry = asRecord(item);
    if (entry === null) continue;
    out.push({
      ...untrusted({
        target_account_id: entry.target_account_id,
        entity_key_preview: entry.entity_key_preview,
      }),
      entity_type: typeof entry.entity_type === 'string' ? entry.entity_type : null,
      min_hops: typeof entry.min_hops === 'number' ? entry.min_hops : null,
      path_strength: entry.path_strength === 'hard' ? 'hard' : entry.path_strength === 'soft' ? 'soft' : null,
      via_link_types: Array.isArray(entry.via_link_types)
        ? entry.via_link_types.filter((type): type is string => typeof type === 'string').slice(0, 2)
        : [],
      binding_source: typeof entry.binding_source === 'string' ? entry.binding_source : null,
      has_poison: entry.has_poison === true,
      poison_strength: typeof entry.poison_strength === 'string' ? entry.poison_strength : null,
      poison_category: typeof entry.poison_category === 'string' ? entry.poison_category : null,
      has_prior_incentive_claim: entry.has_prior_incentive_claim === true,
    });
  }
  return out;
}

async function inspectDecision(ctx: ToolContext, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  checkKeys(args, ['decision_id']);
  const decisionId = stringArg(args, 'decision_id', 64).trim();
  if (!UUID.test(decisionId)) throw new ToolInputError('decision_id must be a UUID as returned by /v1/decide');

  return withReadOnlyQuery(ctx.pool, async (db) => {
    // Only the response part of the stored snapshot is read. The evaluation
    // context next to it holds rule inputs and is deliberately not selected.
    const { rows } = await db.query<DecisionRow>(
      `SELECT d.id, d.action, d.account_id, d.rail, d.amount_cents, d.currency,
              d.computed_verdict, d.returned_verdict, d.is_shadow, d.is_holdout,
              d.signal_families, d.reason_codes, d.risk_score, d.latency_us, d.created_at,
              d.context_snapshot #>> '{out,session_completeness}' AS session_completeness,
              d.context_snapshot #> '{out,diagnostics}' AS diagnostics,
              d.context_snapshot #> '{out,edge_reasons}' AS edge_reasons
       FROM decisions d
       WHERE d.site_id = $1 AND d.id = $2::uuid`,
      [ctx.siteId, decisionId],
    );
    const row = rows[0];
    if (row === undefined) {
      return {
        found: false,
        decision_id: decisionId.toLowerCase(),
        note: 'no decision with this id exists for the site of this API key',
      };
    }
    const diagnosticsTotal = Array.isArray(row.diagnostics) ? row.diagnostics.length : 0;
    return {
      found: true,
      decision_id: row.id,
      action: row.action,
      computed_verdict: row.computed_verdict,
      returned_verdict: row.returned_verdict,
      enforced: !row.is_shadow && !row.is_holdout,
      is_shadow: row.is_shadow,
      is_holdout: row.is_holdout,
      signal_families: row.signal_families,
      risk_score: row.risk_score,
      latency_us: row.latency_us,
      created_at: row.created_at,
      amount_cents: toNumber(row.amount_cents),
      session_completeness: row.session_completeness,
      // Codes are produced by the decision engine; anything that does not look
      // like a code is dropped rather than shown.
      reason_codes: row.reason_codes.filter((code) => REASON_CODE.test(code)).slice(0, REASON_CODES_MAX),
      ...untrusted({ account_id: row.account_id, rail: row.rail, currency: row.currency }),
      diagnostics: sanitizedDiagnostics(row.diagnostics),
      diagnostics_truncated: diagnosticsTotal > DIAGNOSTICS_MAX,
      edge_reasons: sanitizedEdgeReasons(row.edge_reasons),
    };
  });
}

// ---------------------------------------------------------------------------
// 5. get_ce3_bundle
// ---------------------------------------------------------------------------

/** Visa Compelling Evidence 3.0 window, relative to the disputed payment. Mirrors the Core API. */
export const CE3_MIN_AGE_DAYS = 120;
export const CE3_MAX_AGE_DAYS = 365;
export const CE3_REQUIRED_PRIOR_TRANSACTIONS = 2;

const CE3_PRIOR_ROWS_MAX = 50;

interface EvidenceRow {
  external_payment_id: string;
  rail: string;
  account_id: string;
  amount_cents: string;
  currency: string;
  succeeded_at: Date;
  client_ip: string | null;
  cookie_id: string | null;
  fp_stable_hw: string | null;
  psp_card_fingerprint: string | null;
  three_ds_status: string | null;
  disputed: boolean;
  refunded: boolean;
}

// The card fingerprint is selected only to compute `same_card`; it is never returned.
const EVIDENCE_COLUMNS = `pe.external_payment_id, pe.rail, pe.account_id, pe.amount_cents, pe.currency,
       pe.succeeded_at, host(pe.client_ip) AS client_ip, pe.cookie_id, pe.fp_stable_hw,
       pe.psp_card_fingerprint, pe.three_ds_status, pe.disputed, pe.refunded`;

function describeEvidence(row: EvidenceRow): Record<string, unknown> {
  return {
    ...untrusted({
      payment_id: row.external_payment_id,
      account_id: row.account_id,
      rail: row.rail,
      cookie_id: row.cookie_id,
      fp_stable_hw: row.fp_stable_hw,
      currency: row.currency,
      three_ds_status: row.three_ds_status,
    }),
    amount_cents: toNumber(row.amount_cents),
    succeeded_at: row.succeeded_at,
    // Typed inet in the database, rendered by PostgreSQL.
    client_ip: row.client_ip,
  };
}

async function getCe3Bundle(ctx: ToolContext, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  checkKeys(args, ['payment_id']);
  const paymentId = stringArg(args, 'payment_id', 200);

  return withReadOnlyQuery(ctx.pool, async (db) => {
    const target = (
      await db.query<EvidenceRow>(
        `SELECT ${EVIDENCE_COLUMNS} FROM payment_evidence pe WHERE pe.site_id = $1 AND pe.external_payment_id = $2`,
        [ctx.siteId, paymentId],
      )
    ).rows[0];
    const requirements = {
      prior_transactions: CE3_REQUIRED_PRIOR_TRANSACTIONS,
      age_window_days: [CE3_MIN_AGE_DAYS, CE3_MAX_AGE_DAYS],
      undisputed_and_unrefunded: true,
      core_elements: 'two of account id, IP address, device id; at least one of them IP address or device id',
    };
    if (target === undefined) {
      return {
        found: false,
        payment: untrusted({ payment_id: paymentId }),
        ce3_qualified: false,
        requirements,
        note: 'no evidence is on record for this payment id on the site of this API key',
      };
    }

    // Prior undisputed, unrefunded payments made 120..365 days before the
    // disputed one from the same device id or the same IP address.
    const priorRows =
      target.cookie_id === null && target.client_ip === null
        ? []
        : (
            await db.query<EvidenceRow>(
              `SELECT ${EVIDENCE_COLUMNS}
               FROM payment_evidence pe
               WHERE pe.site_id = $1 AND pe.external_payment_id <> $2
                 AND NOT pe.disputed AND NOT pe.refunded
                 AND pe.succeeded_at >= $3::timestamptz - make_interval(days => $6::integer)
                 AND pe.succeeded_at <= $3::timestamptz - make_interval(days => $7::integer)
                 AND (($4::text IS NOT NULL AND pe.cookie_id = $4)
                      OR ($5::inet IS NOT NULL AND pe.client_ip = $5::inet))
               ORDER BY pe.succeeded_at DESC
               LIMIT ${CE3_PRIOR_ROWS_MAX}`,
              [
                ctx.siteId,
                paymentId,
                target.succeeded_at.toISOString(),
                target.cookie_id,
                target.client_ip,
                CE3_MAX_AGE_DAYS,
                CE3_MIN_AGE_DAYS,
              ],
            )
          ).rows;

    const prior = priorRows.map((row) => {
      const matched: string[] = [];
      if (target.cookie_id !== null && row.cookie_id === target.cookie_id) matched.push('device_id');
      if (target.client_ip !== null && row.client_ip === target.client_ip) matched.push('ip_address');
      if (row.account_id === target.account_id) matched.push('account_id');
      if (target.fp_stable_hw !== null && row.fp_stable_hw === target.fp_stable_hw) matched.push('device_fingerprint');
      // Cookie and hardware fingerprint both describe the device: one core element.
      const deviceMatch = matched.includes('device_id') || matched.includes('device_fingerprint');
      const ipMatch = matched.includes('ip_address');
      const coreElements = (deviceMatch ? 1 : 0) + (ipMatch ? 1 : 0) + (matched.includes('account_id') ? 1 : 0);
      const sameCard =
        row.psp_card_fingerprint !== null && target.psp_card_fingerprint !== null
          ? row.psp_card_fingerprint === target.psp_card_fingerprint
          : null;
      return {
        ...describeEvidence(row),
        days_before_disputed: Math.floor((target.succeeded_at.getTime() - row.succeeded_at.getTime()) / 86_400_000),
        matched_elements: matched,
        same_card: sameCard,
        // Two core elements, one of them the device or the IP, on the same card.
        qualifies: coreElements >= 2 && (deviceMatch || ipMatch) && sameCard !== false,
      };
    });
    const qualifying = prior.filter((row) => row.qualifies).length;

    return {
      found: true,
      ce3_qualified: qualifying >= CE3_REQUIRED_PRIOR_TRANSACTIONS,
      qualifying_transactions: qualifying,
      requirements,
      disputed_payment: { ...describeEvidence(target), disputed: target.disputed, refunded: target.refunded },
      prior_transactions: prior,
      prior_transactions_truncated: priorRows.length >= CE3_PRIOR_ROWS_MAX,
      note: 'read-only match check; the submittable bundle is produced by GET /v1/ce3-bundle',
    };
  });
}

// ---------------------------------------------------------------------------
// 6. verify_site_integration
// ---------------------------------------------------------------------------

interface SiteRow {
  domain: string;
  collector_mode: string;
  default_mode: string;
  webhook_configured: boolean;
  proxy_signing_secret_configured: boolean;
}

interface SessionStatsRow {
  total: number;
  complete: number;
  boot_only: number;
  partial_downgrade: number;
  with_cookie: number;
  ip_eligible: number;
  with_ja4: number;
  with_h2: number;
  with_tcp_os: number;
  challenge_passed: number;
  challenge_failed: number;
  first_at: Date | null;
  last_at: Date | null;
}

interface BacklogRow {
  pending: number;
  due_now: number;
  oldest_pending_at: Date | null;
  max_attempts: number | null;
}

interface RecentOutboxRow {
  failed_permanent: number;
  delivered: number;
  events: number;
}

interface Finding {
  code: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
}

/** How many of the newest outbox events are examined for delivery failures. */
const OUTBOX_RECENT_LOOKBACK = 5000;

function integrationFindings(s: SessionStatsRow, site: SiteRow, backlog: BacklogRow, recent: RecentOutboxRow): Finding[] {
  const findings: Finding[] = [];
  if (s.total === 0) {
    findings.push({
      code: 'NO_SESSIONS',
      status: 'fail',
      detail: 'no browser session was opened in the window: the SDK is not installed, blocked, or not reaching the collector',
    });
    return findings;
  }
  const completeRate = s.complete / s.total;
  findings.push({
    code: 'TELEMETRY_COMPLETENESS',
    status: completeRate >= 0.7 ? 'pass' : completeRate >= 0.4 ? 'warn' : 'fail',
    detail:
      `${s.complete} of ${s.total} sessions delivered full telemetry; ${s.boot_only} stopped after boot ` +
      `and ${s.partial_downgrade} were downgraded to partial`,
  });
  const cookieRate = s.with_cookie / s.total;
  findings.push({
    code: 'COOKIE_PRESENCE',
    status: cookieRate >= 0.9 ? 'pass' : cookieRate >= 0.6 ? 'warn' : 'fail',
    detail:
      cookieRate >= 0.9
        ? 'the first-party cookie is present on nearly all sessions'
        : 'many sessions carry no first-party cookie: check that the proxy passes Set-Cookie through unchanged over HTTPS',
  });
  findings.push({
    code: 'NETWORK_FINGERPRINTS',
    status: s.with_ja4 > 0 || s.with_h2 > 0 ? 'pass' : 'warn',
    detail:
      s.with_ja4 > 0 || s.with_h2 > 0
        ? 'TLS and HTTP/2 fingerprints are being collected'
        : 'no TLS or HTTP/2 fingerprint was collected: the collector is reached through a TLS-terminating proxy',
  });
  if (backlog.pending > 0 || recent.failed_permanent > 0) {
    findings.push({
      code: 'WEBHOOK_DELIVERY',
      status: recent.failed_permanent > 0 || (backlog.max_attempts ?? 0) >= 3 ? 'warn' : 'pass',
      detail:
        `${backlog.pending} outbox events await webhook delivery (${backlog.due_now} due now) and ` +
        `${recent.failed_permanent} recent events failed permanently`,
    });
  } else {
    findings.push({
      code: 'WEBHOOK_DELIVERY',
      status: site.webhook_configured ? 'pass' : 'warn',
      detail: site.webhook_configured
        ? 'no webhook backlog'
        : 'no webhook URL is configured: events are available through the pull cursor only',
    });
  }
  return findings;
}

async function verifySiteIntegration(ctx: ToolContext, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  checkKeys(args, ['window_hours']);
  const windowHours = intArg(args, 'window_hours', 1, 168, 24);

  return withReadOnlyQuery(ctx.pool, async (db) => {
    // Secrets are reduced to "configured or not" inside the database.
    const site = (
      await db.query<SiteRow>(
        `SELECT s.domain, s.collector_mode, s.default_mode,
                (s.webhook_url IS NOT NULL) AS webhook_configured,
                (s.worker_signing_secret IS NOT NULL) AS proxy_signing_secret_configured
         FROM sites s
         WHERE s.id = $1`,
        [ctx.siteId],
      )
    ).rows[0];
    if (site === undefined) return { found: false, note: 'the site of this API key no longer exists' };

    const s = (
      await db.query<SessionStatsRow>(
        `SELECT count(*)::integer AS total,
                (count(*) FILTER (WHERE b.completeness = 'complete'))::integer AS complete,
                (count(*) FILTER (WHERE b.completeness = 'boot_only'))::integer AS boot_only,
                (count(*) FILTER (WHERE b.completeness = 'partial_downgrade'))::integer AS partial_downgrade,
                (count(*) FILTER (WHERE b.cookie_id IS NOT NULL))::integer AS with_cookie,
                (count(*) FILTER (WHERE b.ip_corroboration_eligible))::integer AS ip_eligible,
                (count(*) FILTER (WHERE b.ja4 IS NOT NULL))::integer AS with_ja4,
                (count(*) FILTER (WHERE b.h2_fp IS NOT NULL))::integer AS with_h2,
                (count(*) FILTER (WHERE b.tcp_syn_os IS NOT NULL))::integer AS with_tcp_os,
                (count(*) FILTER (WHERE b.challenge_passed))::integer AS challenge_passed,
                (count(*) FILTER (WHERE b.challenge_passed = false))::integer AS challenge_failed,
                min(b.page_opened_at) AS first_at,
                max(b.page_opened_at) AS last_at
         FROM browser_sessions b
         WHERE b.site_id = $1 AND b.page_opened_at > now() - make_interval(hours => $2::integer)`,
        [ctx.siteId, windowHours],
      )
    ).rows[0]!;

    const backlog = (
      await db.query<BacklogRow>(
        `SELECT count(*)::integer AS pending,
                (count(*) FILTER (WHERE o.next_attempt_at <= now()))::integer AS due_now,
                min(o.created_at) AS oldest_pending_at,
                max(o.attempts)::integer AS max_attempts
         FROM events_outbox o
         WHERE o.webhook_status = 'pending' AND o.site_id = $1`,
        [ctx.siteId],
      )
    ).rows[0]!;

    const recent = (
      await db.query<RecentOutboxRow>(
        `SELECT (count(*) FILTER (WHERE o.webhook_status = 'failed_permanent'))::integer AS failed_permanent,
                (count(*) FILTER (WHERE o.webhook_status = 'delivered'))::integer AS delivered,
                count(*)::integer AS events
         FROM (
             SELECT x.webhook_status, x.created_at
             FROM events_outbox x
             WHERE x.site_id = $1
             ORDER BY x.cursor_id DESC
             LIMIT ${OUTBOX_RECENT_LOOKBACK}
         ) o
         WHERE o.created_at > now() - make_interval(hours => $2::integer)`,
        [ctx.siteId, windowHours],
      )
    ).rows[0]!;

    const findings = integrationFindings(s, site, backlog, recent);
    return {
      found: true,
      window_hours: windowHours,
      healthy: !findings.some((finding) => finding.status === 'fail'),
      site: {
        ...untrusted({ domain: site.domain }),
        collector_mode: site.collector_mode,
        default_mode: site.default_mode,
        webhook_configured: site.webhook_configured,
        proxy_signing_secret_configured: site.proxy_signing_secret_configured,
      },
      sessions: {
        total: s.total,
        by_completeness: {
          complete: s.complete,
          boot_only: s.boot_only,
          partial_downgrade: s.partial_downgrade,
        },
        complete_rate: ratio(s.complete, s.total),
        cookie_presence_rate: ratio(s.with_cookie, s.total),
        ip_corroboration_eligible_rate: ratio(s.ip_eligible, s.total),
        ja4_presence_rate: ratio(s.with_ja4, s.total),
        h2_presence_rate: ratio(s.with_h2, s.total),
        tcp_syn_os_presence_rate: ratio(s.with_tcp_os, s.total),
        render_challenge: {
          passed: s.challenge_passed,
          failed: s.challenge_failed,
          pending_or_learning: s.total - s.challenge_passed - s.challenge_failed,
        },
        first_session_at: s.first_at,
        last_session_at: s.last_at,
      },
      webhook_outbox: {
        backlog: backlog.pending,
        due_now: backlog.due_now,
        oldest_pending_at: backlog.oldest_pending_at,
        max_attempts_on_pending: backlog.max_attempts ?? 0,
        failed_permanent_in_window: recent.failed_permanent,
        delivered_in_window: recent.delivered,
        events_in_window: recent.events,
        events_in_window_capped: recent.events >= OUTBOX_RECENT_LOOKBACK,
      },
      findings,
    };
  });
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

const ACCOUNT_ID_SCHEMA = {
  type: 'string',
  minLength: 1,
  maxLength: 256,
  description: "The merchant's own account id, exactly as sent to /v1/decide.",
};

export const TOOLS: readonly ToolDefinition[] = [
  {
    name: 'get_linked_accounts',
    title: 'Linked accounts of an account',
    description:
      'Accounts connected to one account through shared cookies, sessions, e-mail, cards, devices or checkout IPs ' +
      '(up to 2 hops, at most one soft link per path). Returns min_hops, path_strength, via_link_types, ' +
      'binding_source, verified_good, cards_frozen and live poison for each, plus a poison summary of the whole ' +
      'neighbourhood. Accounts reachable only across a quarantined hub (a device shared by many unrelated accounts, ' +
      'such as a support workstation) are left out unless include_quarantined_hubs is true.',
    inputSchema: {
      type: 'object',
      properties: {
        account_id: ACCOUNT_ID_SCHEMA,
        include_quarantined_hubs: {
          type: 'boolean',
          default: false,
          description: 'Also list accounts that are connected only across a quarantined hub.',
        },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 25 },
      },
      required: ['account_id'],
      additionalProperties: false,
    },
    run: getLinkedAccounts,
  },
  {
    name: 'get_account_devices',
    title: 'Devices and networks of an account',
    description:
      'Devices observed on one account in the last N days (device_key, country, asn, ip_subnet, is_vpn_or_proxy, ' +
      'first_seen_at, last_seen_at, hit_count, other accounts on the same device) with a device and geography ' +
      'dispersion summary, for account-takeover and account-sharing analysis.',
    inputSchema: {
      type: 'object',
      properties: {
        account_id: ACCOUNT_ID_SCHEMA,
        days: { type: 'integer', minimum: 1, maximum: 90, default: 30 },
      },
      required: ['account_id'],
      additionalProperties: false,
    },
    run: getAccountDevices,
  },
  {
    name: 'list_at_risk_siblings',
    title: 'At-risk queues',
    description:
      'Paginated work queues of the site. preemptive_refunds: open refund candidates on undisputed payments of a ' +
      'fraud ring, with the expected-value figures. poisoned_accounts: recently poisoned accounts and accounts with ' +
      'frozen cards. quarantined_hubs: shared devices and cookies awaiting staff allowlist review. ' +
      'Page with cursor_offset = next_cursor_offset.',
    inputSchema: {
      type: 'object',
      properties: {
        category: { type: 'string', enum: [...SIBLING_CATEGORIES] },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 25 },
        cursor_offset: { type: 'integer', minimum: 0, maximum: CURSOR_OFFSET_MAX, default: 0 },
      },
      required: ['category'],
      additionalProperties: false,
    },
    run: listAtRiskSiblings,
  },
  {
    name: 'inspect_decision',
    title: 'Inspect one decision',
    description:
      'Metadata of one /v1/decide decision: action, computed_verdict (what enforcement would answer), ' +
      'returned_verdict (what the merchant received), is_shadow, is_holdout, signal_families, reason_codes, ' +
      'latency_us, created_at, the expected-versus-received diagnostics and the graph links that contributed.',
    inputSchema: {
      type: 'object',
      properties: {
        decision_id: { type: 'string', description: 'The decision_id (UUID) returned by /v1/decide.' },
      },
      required: ['decision_id'],
      additionalProperties: false,
    },
    run: inspectDecision,
  },
  {
    name: 'get_ce3_bundle',
    title: 'Visa CE 3.0 match check',
    description:
      'Read-only Visa Compelling Evidence 3.0 check for one payment: prior undisputed, unrefunded payments made ' +
      '120 to 365 days earlier from the same device id (cookie) or IP address, which elements match, and whether ' +
      'the two-transaction requirement is met.',
    inputSchema: {
      type: 'object',
      properties: {
        payment_id: {
          type: 'string',
          minLength: 1,
          maxLength: 200,
          description: 'The PSP payment id as sent to /v1/payment-attempt.',
        },
      },
      required: ['payment_id'],
      additionalProperties: false,
    },
    run: getCe3Bundle,
  },
  {
    name: 'verify_site_integration',
    title: 'Collector and webhook health',
    description:
      'Health of the integration of the site this API key belongs to: browser sessions by completeness (complete, ' +
      'boot_only, partial_downgrade), cookie presence rate, IP corroboration eligibility rate, JA4 and HTTP/2 ' +
      'fingerprint presence, and the webhook outbox backlog.',
    inputSchema: {
      type: 'object',
      properties: {
        window_hours: { type: 'integer', minimum: 1, maximum: 168, default: 24 },
      },
      additionalProperties: false,
    },
    run: verifySiteIntegration,
  },
];

const TOOLS_BY_NAME: ReadonlyMap<string, ToolDefinition> = new Map(TOOLS.map((tool) => [tool.name, tool]));

export function findTool(name: unknown): ToolDefinition | undefined {
  return typeof name === 'string' ? TOOLS_BY_NAME.get(name) : undefined;
}
