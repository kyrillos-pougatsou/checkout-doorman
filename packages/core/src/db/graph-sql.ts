import { createHash } from 'node:crypto';
import type { Pool, QueryResult, QueryResultRow } from 'pg';
import type { AdvisoryLockKey, SerializableRetryOptions } from './pool.js';

// Sources run directly under Node's type stripping, which resolves only real
// `.ts` specifiers, while compiled output needs `.js`; the project tsconfig
// accepts just the latter in static imports. Resolving the sibling at runtime
// keeps this module loadable both ways with full types.
const moduleExt = import.meta.url.endsWith('.ts') ? '.ts' : '.js';
const { SQLSTATE, isSerializationFailure, pgErrorCode, pgErrorConstraint, withSerializableRetry } = (await import(
  `./pool${moduleExt}`
)) as typeof import('./pool.js');

// ---------------------------------------------------------------------------
// Shared types
// ---------------------------------------------------------------------------

/** Anything that can run a query: a pool, or a client inside a transaction. */
export interface Queryable {
  query<R extends QueryResultRow = QueryResultRow>(text: string, values?: unknown[]): Promise<QueryResult<R>>;
}

/** `bigint` primary key carried as a decimal string (the `pg` default). */
export type EntityId = string;

export type EntityType =
  | 'account'
  | 'cookie'
  | 'canonical_email'
  | 'psp_card_fp'
  | 'fp_stable_hw'
  | 'weak_card_tuple'
  | 'ip_subnet'
  | 'phone_hash';

export type CollisionTier = 'TIER_HIGH_COLLISION' | 'TIER_DEDICATED_DESKTOP' | 'UNKNOWN';

export type LinkClass = 'hard' | 'soft';
export type HardLinkType = 'cookie' | 'same_session' | 'canonical_email' | 'psp_card_fingerprint';
export type SoftLinkType = 'fp_stable_hw' | 'weak_card_tuple' | 'checkout_ip';
export type LinkType = HardLinkType | SoftLinkType;

/** Second anchor that confirms a fingerprint link. */
export type Corroboration = 'cookie' | 'eligible_ip_subnet' | 'payment_instrument' | 'canonical_email';

const HARD_LINK_TYPES: ReadonlySet<string> = new Set<HardLinkType>([
  'cookie',
  'same_session',
  'canonical_email',
  'psp_card_fingerprint',
]);

/** The edge class is a function of the edge type; callers never pick it. */
export function linkClassOf(linkType: LinkType): LinkClass {
  return HARD_LINK_TYPES.has(linkType) ? 'hard' : 'soft';
}

/**
 * Thrown when an `fp_stable_hw` link would merge a high-collision device on
 * its fingerprint alone. Raised by the in-process guard and, as a backstop,
 * by the database trigger that checks the stored tier of both endpoints.
 */
export class UncorroboratedHighCollisionLinkError extends Error {
  constructor(entityAId: EntityId, entityBId: EntityId) {
    super(
      `fp_stable_hw link between entities ${entityAId} and ${entityBId} involves a TIER_HIGH_COLLISION ` +
        'device and needs a corroborating second anchor',
    );
    this.name = 'UncorroboratedHighCollisionLinkError';
  }
}

function requireText(value: string, name: string): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`${name} must be a non-empty string`);
  }
  return value;
}

function toIso(value: Date | null): string | null {
  return value === null ? null : value.toISOString();
}

// ---------------------------------------------------------------------------
// Entities
// ---------------------------------------------------------------------------

export interface Entity {
  id: EntityId;
  siteId: string;
  entityType: EntityType;
  entityKey: string;
  collisionTier: CollisionTier | null;
  verifiedGoodAt: string | null;
  verifiedGoodReason: string | null;
  manualVip: boolean;
  firstSeenAt: string;
  lastSeenAt: string;
  /** True when this call inserted the row, false when it already existed. */
  created: boolean;
}

export interface UpsertEntityInput {
  siteId: string;
  entityType: EntityType;
  entityKey: string;
  collisionTier?: CollisionTier;
  /** Shallow-merged into the stored metadata. */
  metadata?: Record<string, unknown>;
}

interface EntityRow {
  id: string;
  site_id: string;
  entity_type: EntityType;
  entity_key: string;
  collision_tier: CollisionTier | null;
  verified_good_at: Date | null;
  verified_good_reason: string | null;
  manual_vip: boolean;
  first_seen_at: Date;
  last_seen_at: Date;
  created: boolean;
}

/**
 * Inserts the node or refreshes `last_seen_at` on an existing one.
 *
 * The collision tier only ever moves towards caution: once an entity has been
 * classified `TIER_HIGH_COLLISION` it stays so, and `UNKNOWN` never overwrites
 * a known tier.
 */
export async function upsertEntity(db: Queryable, input: UpsertEntityInput): Promise<Entity> {
  requireText(input.entityKey, 'entityKey');
  const { rows } = await db.query<EntityRow>(
    `INSERT INTO entities (site_id, entity_type, entity_key, collision_tier, metadata)
     VALUES ($1, $2, $3, $4, $5::jsonb)
     ON CONFLICT (site_id, entity_type, entity_key) DO UPDATE SET
         last_seen_at = now(),
         collision_tier = CASE
             WHEN 'TIER_HIGH_COLLISION' IN (entities.collision_tier, EXCLUDED.collision_tier)
                 THEN 'TIER_HIGH_COLLISION'
             WHEN EXCLUDED.collision_tier IS NULL OR EXCLUDED.collision_tier = 'UNKNOWN'
                 THEN COALESCE(entities.collision_tier, EXCLUDED.collision_tier)
             ELSE EXCLUDED.collision_tier
         END,
         metadata = entities.metadata || EXCLUDED.metadata
     RETURNING id, site_id, entity_type, entity_key, collision_tier, verified_good_at,
               verified_good_reason, manual_vip, first_seen_at, last_seen_at, (xmax = 0) AS created`,
    [
      input.siteId,
      input.entityType,
      input.entityKey,
      input.collisionTier ?? null,
      JSON.stringify(input.metadata ?? {}),
    ],
  );
  const row = rows[0]!;
  return {
    id: String(row.id),
    siteId: row.site_id,
    entityType: row.entity_type,
    entityKey: row.entity_key,
    collisionTier: row.collision_tier,
    verifiedGoodAt: toIso(row.verified_good_at),
    verifiedGoodReason: row.verified_good_reason,
    manualVip: row.manual_vip,
    firstSeenAt: row.first_seen_at.toISOString(),
    lastSeenAt: row.last_seen_at.toISOString(),
    created: row.created,
  };
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

export interface EntityLink {
  id: string;
  siteId: string;
  /** Canonical order: `entityAId` is always the numerically smaller id. */
  entityAId: EntityId;
  entityBId: EntityId;
  linkClass: LinkClass;
  linkType: LinkType;
  confidence: number;
  corroboratedBy: string | null;
  obsCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  /** True when this call inserted the edge, false when it refreshed a live one. */
  created: boolean;
}

export interface UpsertEntityLinkInput {
  siteId: string;
  /** The two endpoints, in any order. */
  entityAId: EntityId;
  entityBId: EntityId;
  linkType: LinkType;
  /** 0..1 */
  confidence: number;
  /** Collision tier of the device observed in the current request. */
  collisionTier?: CollisionTier;
  corroboratedBy?: Corroboration;
  /** Shallow-merged into the stored provenance. */
  provenance?: Record<string, unknown>;
}

interface EntityLinkRow {
  id: string;
  site_id: string;
  entity_a_id: string;
  entity_b_id: string;
  link_class: LinkClass;
  link_type: LinkType;
  confidence: string;
  corroborated_by: string | null;
  obs_count: number;
  first_seen_at: Date;
  last_seen_at: Date;
  created: boolean;
}

const HIGH_COLLISION_CONSTRAINT = 'entity_links_high_collision_corroboration';

/**
 * Records an observation of an undirected edge. The pair is stored in
 * canonical `(min, max)` order and the edge class is derived from its type.
 * Observing a live edge again bumps `obs_count` and `last_seen_at`, keeps the
 * highest confidence and the first corroboration; a revoked edge is left as
 * history and a fresh live row is created.
 *
 * @throws UncorroboratedHighCollisionLinkError for an `fp_stable_hw` link
 *   without `corroboratedBy` when `collisionTier` is `TIER_HIGH_COLLISION`,
 *   or when either stored endpoint carries that tier.
 */
export async function upsertEntityLink(db: Queryable, input: UpsertEntityLinkInput): Promise<EntityLink> {
  const first = BigInt(input.entityAId);
  const second = BigInt(input.entityBId);
  if (first === second) {
    throw new RangeError(`an entity cannot be linked to itself (entity ${input.entityAId})`);
  }
  if (!(input.confidence >= 0 && input.confidence <= 1)) {
    throw new RangeError(`confidence must be within 0..1, got ${input.confidence}`);
  }
  const entityAId = (first < second ? first : second).toString();
  const entityBId = (first < second ? second : first).toString();

  if (
    input.linkType === 'fp_stable_hw' &&
    input.collisionTier === 'TIER_HIGH_COLLISION' &&
    input.corroboratedBy === undefined
  ) {
    throw new UncorroboratedHighCollisionLinkError(entityAId, entityBId);
  }

  let rows: EntityLinkRow[];
  try {
    ({ rows } = await db.query<EntityLinkRow>(
      `INSERT INTO entity_links
           (site_id, entity_a_id, entity_b_id, link_class, link_type, confidence, corroborated_by, provenance)
       VALUES ($1, $2::bigint, $3::bigint, $4, $5, $6::numeric, $7, $8::jsonb)
       ON CONFLICT (site_id, entity_a_id, entity_b_id, link_type) WHERE revoked_at IS NULL
       DO UPDATE SET
           last_seen_at = now(),
           obs_count = entity_links.obs_count + 1,
           confidence = GREATEST(entity_links.confidence, EXCLUDED.confidence),
           corroborated_by = COALESCE(entity_links.corroborated_by, EXCLUDED.corroborated_by),
           provenance = entity_links.provenance || EXCLUDED.provenance
       RETURNING id, site_id, entity_a_id, entity_b_id, link_class, link_type, confidence,
                 corroborated_by, obs_count, first_seen_at, last_seen_at, (xmax = 0) AS created`,
      [
        input.siteId,
        entityAId,
        entityBId,
        linkClassOf(input.linkType),
        input.linkType,
        input.confidence,
        input.corroboratedBy ?? null,
        JSON.stringify(input.provenance ?? {}),
      ],
    ));
  } catch (err) {
    if (pgErrorCode(err) === SQLSTATE.CHECK_VIOLATION && pgErrorConstraint(err) === HIGH_COLLISION_CONSTRAINT) {
      throw new UncorroboratedHighCollisionLinkError(entityAId, entityBId);
    }
    throw err;
  }
  const row = rows[0]!;
  return {
    id: String(row.id),
    siteId: row.site_id,
    entityAId: String(row.entity_a_id),
    entityBId: String(row.entity_b_id),
    linkClass: row.link_class,
    linkType: row.link_type,
    confidence: Number(row.confidence),
    corroboratedBy: row.corroborated_by,
    obsCount: row.obs_count,
    firstSeenAt: row.first_seen_at.toISOString(),
    lastSeenAt: row.last_seen_at.toISOString(),
    created: row.created,
  };
}

export interface RevokeEntityLinkInput {
  siteId: string;
  linkId: string;
  /** Operator id or system actor, e.g. `operator:<id>` or `system:dispute_won`. */
  revokedBy: string;
  reason: string;
}

export interface RevokedEntityLink {
  linkId: string;
  siteId: string;
  entityAId: EntityId;
  entityBId: EntityId;
  linkClass: LinkClass;
  linkType: LinkType;
  revokedAt: string;
  /** Pull cursor and id of the `link.revoked` outbox event. */
  outboxCursorId: string;
  outboxEventId: string;
}

interface RevokedLinkRow {
  id: string;
  site_id: string;
  entity_a_id: string;
  entity_b_id: string;
  link_class: LinkClass;
  link_type: LinkType;
  revoked_at: Date;
  cursor_id: string | null;
  event_id: string | null;
}

/**
 * Un-merge: revokes a live edge and enqueues the `link.revoked` outbox event.
 * Both writes are one SQL statement, so they commit or roll back together —
 * on a pool as its own transaction, on a client as part of the caller's.
 * Traversals stop following the edge as soon as this commits.
 *
 * Returns `null` when the link does not exist in the site or is already
 * revoked, which makes repeated calls harmless (no second event).
 */
export async function revokeEntityLink(db: Queryable, input: RevokeEntityLinkInput): Promise<RevokedEntityLink | null> {
  requireText(input.revokedBy, 'revokedBy');
  requireText(input.reason, 'reason');
  const { rows } = await db.query<RevokedLinkRow>(
    `WITH revoked AS (
         UPDATE entity_links l
         SET revoked_at = now(), revoked_by = $3, revoked_reason = $4
         WHERE l.site_id = $1 AND l.id = $2::bigint AND l.revoked_at IS NULL
         RETURNING l.id, l.site_id, l.entity_a_id, l.entity_b_id, l.link_class, l.link_type,
                   l.revoked_at, l.revoked_by, l.revoked_reason
     ),
     outbox AS (
         INSERT INTO events_outbox (site_id, event_type, dedupe_key, payload)
         SELECT r.site_id,
                'link.revoked',
                'link.revoked:' || r.id,
                jsonb_build_object(
                    'link_id', r.id::text,
                    'link_type', r.link_type,
                    'link_class', r.link_class,
                    'entity_a', jsonb_build_object('id', a.id::text, 'type', a.entity_type, 'key', a.entity_key),
                    'entity_b', jsonb_build_object('id', b.id::text, 'type', b.entity_type, 'key', b.entity_key),
                    'revoked_at', r.revoked_at,
                    'revoked_by', r.revoked_by,
                    'reason', r.revoked_reason)
         FROM revoked r
         JOIN entities a ON a.id = r.entity_a_id
         JOIN entities b ON b.id = r.entity_b_id
         RETURNING cursor_id, event_id
     )
     SELECT r.id, r.site_id, r.entity_a_id, r.entity_b_id, r.link_class, r.link_type, r.revoked_at,
            o.cursor_id, o.event_id
     FROM revoked r
     LEFT JOIN outbox o ON true`,
    [input.siteId, input.linkId, input.revokedBy, input.reason],
  );
  const row = rows[0];
  if (row === undefined) return null;
  if (row.cursor_id === null || row.event_id === null) {
    // Unreachable while the endpoint foreign keys hold; failing here aborts the
    // caller's transaction rather than revoking without telling the merchant.
    throw new Error(`link ${input.linkId} was revoked without a link.revoked outbox event`);
  }
  return {
    linkId: String(row.id),
    siteId: row.site_id,
    entityAId: String(row.entity_a_id),
    entityBId: String(row.entity_b_id),
    linkClass: row.link_class,
    linkType: row.link_type,
    revokedAt: row.revoked_at.toISOString(),
    outboxCursorId: String(row.cursor_id),
    outboxEventId: row.event_id,
  };
}

// ---------------------------------------------------------------------------
// Traversal
// ---------------------------------------------------------------------------

export type PathStrength = 'seed' | 'hard' | 'soft';

export interface NeighborhoodNode {
  entityId: EntityId;
  /** 0 for seeds, otherwise 1 or 2. */
  minHops: number;
  /** `hard` when some admissible path uses hard edges only. */
  pathStrength: PathStrength;
  /** Link types of the strongest, then shortest, path in seed-to-entity order. */
  viaLinkTypes: LinkType[];
}

interface NeighborhoodRow {
  entity_id: string;
  min_hops: number;
  path_strength: PathStrength;
  via_link_types: LinkType[];
}

/**
 * Typed neighbourhood of the seeds over live edges: up to two hops with at
 * most one soft edge on the path (`soft -> soft` is never followed). Seeds are
 * included with `minHops = 0`. See `traverse_entity_neighborhood` in SQL.
 */
export async function traverseNeighborhood(
  db: Queryable,
  siteId: string,
  seedEntityIds: readonly EntityId[],
): Promise<NeighborhoodNode[]> {
  if (seedEntityIds.length === 0) return [];
  const { rows } = await db.query<NeighborhoodRow>(
    `SELECT entity_id, min_hops, path_strength, via_link_types
     FROM traverse_entity_neighborhood($1, $2::bigint[])
     ORDER BY min_hops, entity_id`,
    [requireText(siteId, 'siteId'), [...seedEntityIds]],
  );
  return rows.map((row) => ({
    entityId: String(row.entity_id),
    minHops: row.min_hops,
    pathStrength: row.path_strength,
    viaLinkTypes: row.via_link_types,
  }));
}

// ---------------------------------------------------------------------------
// Durable incentive claims
// ---------------------------------------------------------------------------

export type IncentiveAction = 'trial_claim' | 'promo_apply' | 'bonus_claim' | 'credit_grant';
export type IncentiveClaimStatus = 'pending_settlement' | 'settled' | 'released';

/**
 * Anchors a caller may attach to a claim. The account anchor is always added
 * automatically. Shared IPs and subnets are deliberately not claim anchors.
 */
export type ClaimAnchorType = 'cookie' | 'canonical_email' | 'psp_card_fp' | 'corroborated_fp_hw';

export interface ClaimAnchor {
  type: ClaimAnchorType;
  key: string;
}

export interface IncentiveClaim {
  id: string;
  siteId: string;
  incentiveScope: string;
  action: IncentiveAction;
  accountId: string;
  accountEntityId: EntityId;
  externalOrderId: string | null;
  decisionId: string | null;
  status: IncentiveClaimStatus;
  isDeferredBonus: boolean;
  createdAt: string;
  settledAt: string | null;
  releasedAt: string | null;
  releaseReason: string | null;
}

export interface AcquireIncentiveClaimInput {
  siteId: string;
  /** e.g. `trial_default`, `first_purchase_promo`, `promo:WELCOME20`. */
  incentiveScope: string;
  action: IncentiveAction;
  /** Merchant-side account id. */
  accountId: string;
  /** Hard anchors seen with this request (cookie, e-mail, card, confirmed device). */
  anchors?: readonly ClaimAnchor[];
  externalOrderId?: string;
  decisionId?: string;
  isDeferredBonus?: boolean;
  /**
   * When true (default) a live claim held by a neighbour that is reachable
   * only through a soft edge also rejects; hard-path neighbours always do.
   */
  rejectOnSoftNeighbor?: boolean;
}

/** The other party's live claim that blocks this one. */
export interface ClaimConflict {
  claimId: string;
  accountId: string;
  status: IncentiveClaimStatus;
  /** Set for `anchor_collision`: the anchor both claims present. */
  anchor: { type: 'account' | ClaimAnchorType; key: string } | null;
  /** 0 for an exact anchor collision, otherwise distance to the holder. */
  minHops: number;
  pathStrength: 'hard' | 'soft';
  viaLinkTypes: LinkType[];
}

export type AcquireIncentiveClaimResult =
  /** A new pending claim now holds the account and all presented anchors. */
  | { outcome: 'acquired'; claim: IncentiveClaim }
  /** The account already holds a pending claim in this scope (retry, second tab, later checkout step). */
  | { outcome: 'reused'; claim: IncentiveClaim }
  /**
   * Another account holds the incentive: on the very same anchor
   * (`anchor_collision`) or as a 1–2 hop graph neighbour (`neighbor_claim`).
   * `ownClaim` is set when this account's pending claim met the conflict
   * while presenting a new anchor.
   */
  | {
      outcome: 'rejected';
      reason: 'anchor_collision' | 'neighbor_claim';
      conflict: ClaimConflict;
      ownClaim: IncentiveClaim | null;
    }
  /** This account has already consumed the incentive. */
  | { outcome: 'rejected'; reason: 'already_settled'; ownClaim: IncentiveClaim }
  /**
   * The claim could not be decided within the lock timeout / retry budget
   * because others were claiming the same anchors. Nothing was written; the
   * caller should answer conservatively or try again.
   */
  | { outcome: 'rejected'; reason: 'contention' };

interface ClaimRow {
  id: string;
  site_id: string;
  incentive_scope: string;
  action: IncentiveAction;
  account_id: string;
  account_entity_id: string;
  external_order_id: string | null;
  decision_id: string | null;
  status: IncentiveClaimStatus;
  is_deferred_bonus: boolean;
  created_at: Date;
  settled_at: Date | null;
  released_at: Date | null;
  release_reason: string | null;
}

const CLAIM_COLUMN_NAMES = [
  'id',
  'site_id',
  'incentive_scope',
  'action',
  'account_id',
  'account_entity_id',
  'external_order_id',
  'decision_id',
  'status',
  'is_deferred_bonus',
  'created_at',
  'settled_at',
  'released_at',
  'release_reason',
] as const satisfies readonly (keyof ClaimRow)[];
const CLAIM_COLUMNS = CLAIM_COLUMN_NAMES.join(', ');

function toClaim(row: ClaimRow): IncentiveClaim {
  return {
    id: row.id,
    siteId: row.site_id,
    incentiveScope: row.incentive_scope,
    action: row.action,
    accountId: row.account_id,
    accountEntityId: String(row.account_entity_id),
    externalOrderId: row.external_order_id,
    decisionId: row.decision_id,
    status: row.status,
    isDeferredBonus: row.is_deferred_bonus,
    createdAt: row.created_at.toISOString(),
    settledAt: toIso(row.settled_at),
    releasedAt: toIso(row.released_at),
    releaseReason: row.release_reason,
  };
}

/** Account node plus the claim columns, all null when the account holds no live claim. */
type ClaimStateRow = { isolation: string; resolved_account_entity_id: string | null } & {
  [K in keyof ClaimRow]: ClaimRow[K] | null;
};

interface ConflictRow {
  kind: 'anchor_collision' | 'neighbor_claim';
  claim_id: string;
  account_id: string;
  status: IncentiveClaimStatus;
  anchor_type: 'account' | ClaimAnchorType | null;
  anchor_key: string | null;
  min_hops: number;
  path_strength: 'hard' | 'soft';
  via_link_types: LinkType[];
}

/**
 * Live claims of other accounts in one scope that conflict with a request.
 *   $1 site, $2 scope, $3 own account entity, $4/$5 presented anchor types/keys,
 *   $6 whether to search the graph neighbourhood as well.
 * `exact`      : another account's active anchor equals a presented anchor.
 * `by_account` : an account 1–2 hops away holds a live claim.
 * `by_anchor`  : an entity 1–2 hops away is an active anchor of a live claim.
 * Seeds are the account plus the presented anchors that exist as entities.
 *
 * The driving sets (presented anchors, neighbourhood) are always small, so
 * every lookup is written as a fenced LATERAL probe (`OFFSET 0`): the plan is
 * index nested loops regardless of table statistics, which keeps both the
 * latency and the serializable read footprint narrow — including on freshly
 * created tables that have not been analysed yet.
 */
const FIND_CLAIM_CONFLICTS_SQL = `
WITH req AS MATERIALIZED (
    SELECT t.anchor_type, t.anchor_key,
           CASE t.anchor_type WHEN 'corroborated_fp_hw' THEN 'fp_stable_hw' ELSE t.anchor_type END AS entity_type
    FROM unnest($4::text[], $5::text[]) AS t(anchor_type, anchor_key)
),
exact AS (
    SELECT a.claim_id, r.anchor_type, r.anchor_key
    FROM req r
    CROSS JOIN LATERAL (
        SELECT x.claim_id
        FROM incentive_claim_anchors x
        WHERE x.site_id = $1 AND x.incentive_scope = $2
          AND x.anchor_type = r.anchor_type AND x.anchor_key = r.anchor_key
          AND x.active
          AND x.account_entity_id <> $3::bigint
        OFFSET 0
    ) a
),
seeds AS (
    SELECT $3::bigint AS id
    UNION
    SELECT e.id
    FROM req r
    CROSS JOIN LATERAL (
        SELECT x.id
        FROM entities x
        WHERE x.site_id = $1 AND x.entity_type = r.entity_type AND x.entity_key = r.anchor_key
        OFFSET 0
    ) e
),
hood AS MATERIALIZED (
    SELECT n.entity_id, n.min_hops, n.path_strength, n.via_link_types
    FROM traverse_entity_neighborhood($1, ARRAY(SELECT s.id FROM seeds s WHERE $6::boolean)) n
    WHERE n.min_hops > 0
),
by_account AS (
    SELECT c.claim_id, h.min_hops, h.path_strength, h.via_link_types
    FROM hood h
    CROSS JOIN LATERAL (
        SELECT x.id AS claim_id
        FROM incentive_claims x
        WHERE x.site_id = $1 AND x.incentive_scope = $2
          AND x.account_entity_id = h.entity_id
          AND x.status <> 'released'
        OFFSET 0
    ) c
),
by_anchor AS (
    SELECT a.claim_id, h.min_hops, h.path_strength, h.via_link_types
    FROM hood h
    CROSS JOIN LATERAL (
        SELECT x.claim_id
        FROM entities e
        JOIN incentive_claim_anchors x
          ON x.site_id = $1 AND x.incentive_scope = $2
         AND x.anchor_type = CASE e.entity_type WHEN 'fp_stable_hw' THEN 'corroborated_fp_hw' ELSE e.entity_type END
         AND x.anchor_key = e.entity_key
         AND x.active
        WHERE e.id = h.entity_id
          AND x.account_entity_id <> $3::bigint
        OFFSET 0
    ) a
),
found AS (
    SELECT 'anchor_collision' AS kind, x.claim_id, x.anchor_type, x.anchor_key,
           0 AS min_hops, 'hard' AS path_strength, ARRAY[]::text[] AS via_link_types
    FROM exact x
    UNION ALL
    SELECT 'neighbor_claim', b.claim_id, NULL, NULL, b.min_hops, b.path_strength, b.via_link_types
    FROM by_account b
    UNION ALL
    SELECT 'neighbor_claim', b.claim_id, NULL, NULL, b.min_hops, b.path_strength, b.via_link_types
    FROM by_anchor b
)
SELECT f.kind, f.claim_id, c.account_id, c.status, f.anchor_type, f.anchor_key,
       f.min_hops, f.path_strength, f.via_link_types
FROM found f
CROSS JOIN LATERAL (
    SELECT x.account_id, x.status FROM incentive_claims x WHERE x.id = f.claim_id OFFSET 0
) c
ORDER BY (f.kind = 'anchor_collision') DESC, (f.path_strength = 'hard') DESC, f.min_hops, f.claim_id`;

function normalizeAnchors(anchors: readonly ClaimAnchor[]): ClaimAnchor[] {
  const unique = new Map<string, ClaimAnchor>();
  for (const anchor of anchors) {
    requireText(anchor.key, `anchor key (${anchor.type})`);
    unique.set(`${anchor.type}\u0000${anchor.key}`, { type: anchor.type, key: anchor.key });
  }
  return [...unique.values()];
}

/**
 * Decides one incentive claim inside the caller's `SERIALIZABLE` transaction
 * (e.g. together with the decision row). The caller owns commit, rollback and
 * retry; {@link acquireDurableIncentiveClaim} is the self-contained variant.
 *
 * Two layers make the one-per-human guarantee hold under concurrency:
 *  - the partial unique index on active anchors stops two claims on the very
 *    same hard anchor (the loser sees a unique violation or a serialization
 *    failure and, re-run, finds the winner's claim);
 *  - serializable isolation stops the write skew of two graph neighbours with
 *    disjoint anchors each reading "no claim yet": one of the two commits
 *    fails with 40001.
 * A rejection is therefore only final once the transaction has committed.
 *
 * Unrelated claims decided at the same moment also abort each other under
 * serializable isolation; run the surrounding transaction through
 * `withSerializableRetry` with {@link incentiveClaimQueueKey} to avoid that.
 */
export async function acquireDurableIncentiveClaimInTransaction(
  client: Queryable,
  input: AcquireIncentiveClaimInput,
): Promise<AcquireIncentiveClaimResult> {
  requireText(input.siteId, 'siteId');
  requireText(input.incentiveScope, 'incentiveScope');
  requireText(input.accountId, 'accountId');
  const anchors = normalizeAnchors(input.anchors ?? []);
  const anchorTypes = anchors.map((anchor) => anchor.type);
  const anchorKeys = anchors.map((anchor) => anchor.key);

  // One round trip resolves the account node (created on first sight, never
  // touched afterwards, so claims of one account do not conflict on that row)
  // and the account's live claim in this scope, if any.
  const { rows: stateRows } = await client.query<ClaimStateRow>(
    `WITH ins AS (
         INSERT INTO entities (site_id, entity_type, entity_key)
         VALUES ($1, 'account', $2)
         ON CONFLICT (site_id, entity_type, entity_key) DO NOTHING
         RETURNING id
     ),
     acct AS (
         SELECT COALESCE(
                    (SELECT id FROM ins),
                    (SELECT id FROM entities WHERE site_id = $1 AND entity_type = 'account' AND entity_key = $2)
                ) AS id
     )
     SELECT current_setting('transaction_isolation') AS isolation,
            acct.id AS resolved_account_entity_id,
            ${CLAIM_COLUMN_NAMES.map((name) => `c.${name}`).join(', ')}
     FROM acct
     LEFT JOIN incentive_claims c
       ON c.site_id = $1 AND c.incentive_scope = $3 AND c.account_entity_id = acct.id AND c.status <> 'released'`,
    [input.siteId, input.accountId, input.incentiveScope],
  );
  const state = stateRows[0]!;
  if (state.isolation !== 'serializable') {
    throw new Error(`incentive claims must be acquired in a SERIALIZABLE transaction, got "${state.isolation}"`);
  }
  if (state.resolved_account_entity_id === null) {
    throw new Error(`could not resolve the account entity for account ${input.accountId}`);
  }
  const accountEntityId = String(state.resolved_account_entity_id);
  const ownRow = state.id === null ? undefined : (state as ClaimRow);
  if (ownRow !== undefined && ownRow.status === 'settled') {
    return { outcome: 'rejected', reason: 'already_settled', ownClaim: toClaim(ownRow) };
  }

  // A pending claim was already cleared against the graph when it was created;
  // on reuse only anchors presented now (e.g. the card at checkout) are checked.
  const searchNeighborhood = ownRow === undefined;
  const conflicts = await client.query<ConflictRow>(FIND_CLAIM_CONFLICTS_SQL, [
    input.siteId,
    input.incentiveScope,
    accountEntityId,
    anchorTypes,
    anchorKeys,
    searchNeighborhood,
  ]);
  const rejectOnSoftNeighbor = input.rejectOnSoftNeighbor ?? true;
  const blocking = conflicts.rows.find(
    (row) => row.kind === 'anchor_collision' || row.path_strength === 'hard' || rejectOnSoftNeighbor,
  );
  if (blocking !== undefined) {
    return {
      outcome: 'rejected',
      reason: blocking.kind,
      conflict: {
        claimId: blocking.claim_id,
        accountId: blocking.account_id,
        status: blocking.status,
        anchor:
          blocking.anchor_type !== null && blocking.anchor_key !== null
            ? { type: blocking.anchor_type, key: blocking.anchor_key }
            : null,
        minHops: blocking.min_hops,
        pathStrength: blocking.path_strength,
        viaLinkTypes: blocking.via_link_types,
      },
      ownClaim: ownRow === undefined ? null : toClaim(ownRow),
    };
  }

  if (ownRow !== undefined) {
    const followsNewOrder =
      input.externalOrderId !== undefined && input.externalOrderId !== ownRow.external_order_id;
    if (anchors.length === 0 && !followsNewOrder) {
      return { outcome: 'reused', claim: toClaim(ownRow) };
    }
    // The claim follows the latest order so that the expiry of an abandoned
    // earlier order cannot release it; anchors it already holds are skipped.
    const reused = await client.query<ClaimRow>(
      `WITH claim AS (
           UPDATE incentive_claims
           SET external_order_id = COALESCE($2, external_order_id)
           WHERE id = $1::uuid
           RETURNING ${CLAIM_COLUMNS}
       ),
       added AS (
           INSERT INTO incentive_claim_anchors
               (claim_id, site_id, incentive_scope, account_entity_id, anchor_type, anchor_key)
           SELECT c.id, c.site_id, c.incentive_scope, c.account_entity_id, t.anchor_type, t.anchor_key
           FROM claim c
           CROSS JOIN unnest($3::text[], $4::text[]) AS t(anchor_type, anchor_key)
           ON CONFLICT (site_id, incentive_scope, anchor_type, anchor_key) WHERE active = true DO NOTHING
       )
       SELECT ${CLAIM_COLUMNS} FROM claim`,
      [ownRow.id, input.externalOrderId ?? null, anchorTypes, anchorKeys],
    );
    return { outcome: 'reused', claim: toClaim(reused.rows[0]!) };
  }

  const created = await client.query<ClaimRow>(
    `WITH claim AS (
         INSERT INTO incentive_claims
             (site_id, incentive_scope, action, account_id, account_entity_id,
              external_order_id, decision_id, is_deferred_bonus)
         VALUES ($1, $2, $3, $4, $5::bigint, $6, $7::uuid, $8)
         RETURNING ${CLAIM_COLUMNS}
     ),
     held AS (
         INSERT INTO incentive_claim_anchors
             (claim_id, site_id, incentive_scope, account_entity_id, anchor_type, anchor_key)
         SELECT c.id, c.site_id, c.incentive_scope, c.account_entity_id, t.anchor_type, t.anchor_key
         FROM claim c
         CROSS JOIN unnest($9::text[], $10::text[]) AS t(anchor_type, anchor_key)
     )
     SELECT ${CLAIM_COLUMNS} FROM claim`,
    [
      input.siteId,
      input.incentiveScope,
      input.action,
      input.accountId,
      accountEntityId,
      input.externalOrderId ?? null,
      input.decisionId ?? null,
      input.isDeferredBonus ?? false,
      ['account', ...anchorTypes],
      [input.accountId, ...anchorKeys],
    ],
  );
  return { outcome: 'acquired', claim: toClaim(created.rows[0]!) };
}

/** Unique indexes whose violation means "someone else claimed concurrently". */
const CLAIM_RACE_INDEXES: ReadonlySet<string> = new Set([
  'idx_incentive_claim_anchors_active_uniq',
  'idx_incentive_claims_live_account_uniq',
  'entities_site_id_entity_type_entity_key_key',
]);

/** Advisory-lock namespace of the per-site claim queues (arbitrary constant). */
const CLAIM_QUEUE_CLASS = 0x444d434c;

/**
 * Key of the queue shared by all claim decisions of one site; pass it as
 * `queueKey` to `withSerializableRetry` when composing
 * {@link acquireDurableIncentiveClaimInTransaction} into a larger transaction.
 *
 * Per site rather than per scope because claims of different scopes still
 * read and insert neighbouring index entries (the same new account, adjacent
 * small scopes) and would abort each other. A hash collision between two
 * sites only makes them share a queue.
 */
export function incentiveClaimQueueKey(siteId: string): AdvisoryLockKey {
  return [CLAIM_QUEUE_CLASS, createHash('sha256').update(siteId).digest().readInt32BE(0)];
}

function isClaimRace(err: unknown): boolean {
  if (pgErrorCode(err) !== SQLSTATE.UNIQUE_VIOLATION) return false;
  const constraint = pgErrorConstraint(err);
  return constraint !== undefined && CLAIM_RACE_INDEXES.has(constraint);
}

/**
 * Acquires (or reuses) the durable one-per-human claim of an account for an
 * incentive scope, in its own `SERIALIZABLE` transaction with a short
 * `lock_timeout` and automatic retry.
 *
 * - same account, pending claim            -> `reused`
 * - another account on the same anchor     -> `rejected / anchor_collision`
 * - another account 1–2 graph hops away    -> `rejected / neighbor_claim`
 * - account already consumed the incentive -> `rejected / already_settled`
 * - queue or retry budget exhausted        -> `rejected / contention`
 *
 * Claim decisions of one site wait in a short queue (see `queueKey` of
 * {@link SerializableRetryOptions}) so that unrelated accounts claiming at the
 * same moment do not abort each other under serializable isolation. A decision
 * takes a few milliseconds, so the queue only overflows — answered with
 * `contention` once the wait exceeds `lockTimeoutMs` — when well over a dozen
 * claims of one site arrive at the same instant. Sites never wait on each other.
 *
 * The claim has no timer: it stays pending until {@link settleIncentiveClaim}
 * or {@link releaseIncentiveClaim} is called with the PSP's terminal outcome.
 * `attempts` reports how many transactions were needed.
 */
export async function acquireDurableIncentiveClaim(
  pool: Pool,
  input: AcquireIncentiveClaimInput,
  options: Pick<SerializableRetryOptions, 'maxRetries' | 'lockTimeoutMs'> = {},
): Promise<AcquireIncentiveClaimResult & { attempts: number }> {
  let attempts = 0;
  try {
    const result = await withSerializableRetry(
      pool,
      (client, attempt) => {
        attempts = attempt + 1;
        return acquireDurableIncentiveClaimInTransaction(client, input);
      },
      {
        ...options,
        isRetryable: isClaimRace,
        queueKey: incentiveClaimQueueKey(input.siteId),
      },
    );
    return { ...result, attempts };
  } catch (err) {
    if (isSerializationFailure(err) || isClaimRace(err) || pgErrorCode(err) === SQLSTATE.LOCK_NOT_AVAILABLE) {
      return { outcome: 'rejected', reason: 'contention', attempts };
    }
    throw err;
  }
}

/** Identifies claims by id, or all pending claims riding on one merchant order. */
export type IncentiveClaimSelector = { claimId: string } | { externalOrderId: string };

async function transitionPendingClaims(
  db: Queryable,
  siteId: string,
  selector: IncentiveClaimSelector,
  status: 'settled' | 'released',
  releaseReason: string | null,
): Promise<IncentiveClaim[]> {
  const byId = 'claimId' in selector;
  const { rows } = await db.query<ClaimRow>(
    `UPDATE incentive_claims
     SET status = $3, release_reason = $4
     WHERE site_id = $1
       AND status = 'pending_settlement'
       AND ${byId ? 'id = $2::uuid' : 'external_order_id = $2'}
     RETURNING ${CLAIM_COLUMNS}`,
    [siteId, byId ? selector.claimId : selector.externalOrderId, status, releaseReason],
  );
  return rows.map(toClaim);
}

/**
 * Terminal PSP failure or order expiry: releases the pending claim(s) and, via
 * trigger in the same statement, frees their anchors so a later clean attempt
 * can claim again. Settled claims are never released. Returns what changed.
 */
export async function releaseIncentiveClaim(
  db: Queryable,
  input: { siteId: string; reason: string } & IncentiveClaimSelector,
): Promise<IncentiveClaim[]> {
  requireText(input.reason, 'reason');
  return transitionPendingClaims(db, input.siteId, input, 'released', input.reason);
}

/** Successful payment: the incentive is consumed and the claim becomes permanent. */
export async function settleIncentiveClaim(
  db: Queryable,
  input: { siteId: string } & IncentiveClaimSelector,
): Promise<IncentiveClaim[]> {
  return transitionPendingClaims(db, input.siteId, input, 'settled', null);
}
