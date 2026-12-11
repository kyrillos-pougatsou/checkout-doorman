import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import { acquireDurableIncentiveClaim } from '../db/graph-sql.ts';
import type { ClaimAnchor, IncentiveAction } from '../db/graph-sql.ts';
import { analyzeEmail, decideAction } from '../engine/index.ts';
import type {
  CanonicalEmailResult,
  DecisionContext,
  DecisionEvaluationResult,
  DoormanAction,
  ExpectedVsReceivedDiagnostic,
  GraphEdgeExplanation,
  PaymentRail,
  RailExecutionInstruction,
  SessionCompleteness,
} from '../engine/index.ts';
import { DecisionContextCache, resolveHoldoutPct, resolveMode } from './caches.ts';
import type { CachedBrowserSession, CachedSite } from './caches.ts';
import { loadSession, requireApiKey, subnetKeyToCidr } from './context.ts';
import type { ServerDeps } from './context.ts';
import {
  DECISION_COMMIT_SQL,
  DECISION_INSERT_SQL,
  EMPTY_CONTEXT_ROW,
  HUB_QUARANTINE_SQL,
  REISSUE_MATCH_SQL,
  SESSION_BOOKKEEPING_SQL,
  contextStatement,
  contextValues,
  isEmptyShape,
} from './decide-sql.ts';
import type { ContextParams, ContextRow, ContextShape, HoodRow } from './decide-sql.ts';
import { RAILS, cardSchema, deriveInstrument } from './instruments.ts';
import type { CardInput, DerivedInstrument } from './instruments.ts';
import {
  HttpError,
  elapsedUs,
  isValidSessionToken,
  parseTimestampMs,
  previewKey,
  upperCountry,
  windowStartIso,
} from './util.ts';

const LATENCY_HEADER = 'x-doorman-latency-us';

export const ACTIONS = [
  'signup',
  'login',
  'sensitive_action',
  'sms_otp_send',
  'paywall_meter',
  'pricing_tier_check',
  'session_heartbeat',
  'trial_claim',
  'credit_grant',
  'promo_apply',
  'bonus_claim',
  'card_save',
  'atu_enable',
  'checkout',
  'atu_charge',
  'refund_request',
] as const;

const INCENTIVE_ACTIONS: ReadonlySet<string> = new Set(['trial_claim', 'promo_apply', 'bonus_claim', 'credit_grant']);
const PAYMENT_ACTIONS: ReadonlySet<string> = new Set(['checkout', 'card_save', 'atu_enable', 'atu_charge', 'refund_request']);
const DEVICE_HISTORY_ACTIONS: ReadonlySet<string> = new Set([
  'login',
  'sensitive_action',
  'session_heartbeat',
  'pricing_tier_check',
]);
/** Actions a page repeats by design; they do not consume the session's action budget. */
const PASSIVE_ACTIONS: ReadonlySet<string> = new Set(['session_heartbeat', 'paywall_meter', 'pricing_tier_check']);

const DEFAULT_SCOPES: Readonly<Record<string, string>> = {
  trial_claim: 'trial_default',
  promo_apply: 'first_purchase_promo',
  bonus_claim: 'bonus_default',
  credit_grant: 'free_credits_default',
};

/**
 * Mailbox providers with a large honest population. A burst of sign-ups on
 * one of them carries no information, so they are not tracked by the
 * new-domain surge counter.
 */
const MAJOR_MAIL_PROVIDERS: ReadonlySet<string> = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com', 'yahoo.com', 'ymail.com',
  'icloud.com', 'me.com', 'mac.com', 'aol.com', 'proton.me', 'protonmail.com', 'pm.me', 'gmx.com', 'gmx.net',
  'gmx.de', 'web.de', 'mail.com', 'zoho.com', 'fastmail.com', 'hey.com', 'tutanota.com', 'tuta.io', 'qq.com',
  '163.com', '126.com', 'naver.com', 'yandex.com',
]);

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const DEFAULT_BUCKET_INCENTIVE_BUDGET = 5;
const HUB_ACCOUNT_THRESHOLD = 5;
/** The session's action counter is written to the database at most every this many actions. */
const ACTIONS_PERSIST_EVERY = 5;
/** A session refreshes its account's device observation at most this often. */
const OBSERVATION_REFRESH_MS = 5 * 60_000;
const MAX_EDGE_EXPLANATIONS = 12;

const decideBodySchema = {
  type: 'object',
  required: ['action'],
  properties: {
    idempotency_key: { type: 'string', minLength: 1, maxLength: 200 },
    action: { type: 'string', enum: ACTIONS },
    event_token: { type: 'string', nullable: true, maxLength: 64 },
    session_token: { type: 'string', nullable: true, maxLength: 64 },
    account_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    account_created_at: { type: ['string', 'number'], nullable: true },
    email: { type: 'string', nullable: true, maxLength: 320 },
    rail: { type: 'string', enum: RAILS },
    amount_cents: { type: 'integer', minimum: 0 },
    currency: { type: 'string', minLength: 3, maxLength: 3 },
    card: cardSchema,
    psp_account_id: { type: 'string', nullable: true, maxLength: 120 },
    incentive_scope: { type: 'string', nullable: true, minLength: 1, maxLength: 120 },
    is_deferred_bonus: { type: 'boolean' },
    external_order_id: { type: 'string', nullable: true, maxLength: 200 },
    session_role: { type: 'string', enum: ['customer', 'staff'] },
    impersonated_by: { type: 'string', nullable: true, maxLength: 200 },
    requested_pricing_country: { type: 'string', nullable: true, maxLength: 2 },
    sms_phone_country: { type: 'string', nullable: true, maxLength: 2 },
    team_seat_limit: { type: 'integer', minimum: 1 },
    paywall_meter_limit: { type: 'integer', minimum: 0 },
    paywall_subject_key: { type: 'string', nullable: true, maxLength: 200 },
    local_fast_allow: { type: 'boolean' },
  },
} as const;

const railInstructionSchema = {
  type: 'object',
  properties: {
    rail: { type: 'string' },
    allow_card_transaction_create: { type: 'boolean' },
    require_three_d_secure_authenticated_before_capture: { type: 'boolean' },
    reroute_to_rail: { type: 'string', nullable: true },
    apply_incentive: { type: 'boolean' },
    summary: { type: 'string' },
  },
} as const;

const edgeReasonSchema = {
  type: 'object',
  properties: {
    target_account_id: { type: 'string', nullable: true },
    entity_type: { type: 'string' },
    entity_key_preview: { type: 'string' },
    min_hops: { type: 'integer' },
    path_strength: { type: 'string' },
    via_link_types: { type: 'array', items: { type: 'string' } },
    binding_source: { type: 'string' },
    has_poison: { type: 'boolean' },
    poison_strength: { type: 'string', nullable: true },
    poison_category: { type: 'string', nullable: true },
    has_prior_incentive_claim: { type: 'boolean' },
  },
} as const;

const diagnosticSchema = {
  type: 'object',
  properties: {
    probe: { type: 'string' },
    expected: { type: 'string' },
    received: { type: 'string' },
    severity: { type: 'string' },
  },
} as const;

/** Compiled once by Fastify into a dedicated serializer for the hot response. */
export const decisionResponseSchema = {
  type: 'object',
  properties: {
    decision_id: { type: 'string' },
    verdict: { type: 'string' },
    computed_verdict: { type: 'string' },
    is_shadow: { type: 'boolean' },
    is_holdout: { type: 'boolean' },
    signal_families: { type: 'array', items: { type: 'string' } },
    reason_codes: { type: 'array', items: { type: 'string' } },
    risk_score: { type: 'integer' },
    session_completeness: { type: 'string' },
    incentive_claim_id: { type: 'string', nullable: true },
    rail_instruction: railInstructionSchema,
    edge_reasons: { type: 'array', items: edgeReasonSchema },
    diagnostics: { type: 'array', items: diagnosticSchema },
    idempotent_replay: { type: 'boolean' },
    latency_us: { type: 'integer' },
  },
} as const;

export interface DecideBody {
  idempotency_key?: string;
  action: DoormanAction;
  event_token?: string | null;
  session_token?: string | null;
  account_id?: string | null;
  account_created_at?: string | number | null;
  email?: string | null;
  rail?: PaymentRail;
  amount_cents?: number;
  currency?: string;
  card?: CardInput | null;
  psp_account_id?: string | null;
  incentive_scope?: string | null;
  is_deferred_bonus?: boolean;
  external_order_id?: string | null;
  session_role?: 'customer' | 'staff';
  impersonated_by?: string | null;
  requested_pricing_country?: string | null;
  sms_phone_country?: string | null;
  team_seat_limit?: number;
  paywall_meter_limit?: number;
  paywall_subject_key?: string | null;
  local_fast_allow?: boolean;
}

interface RailInstructionWire {
  rail: string;
  allow_card_transaction_create: boolean;
  require_three_d_secure_authenticated_before_capture: boolean;
  reroute_to_rail: string | null;
  apply_incentive: boolean;
  summary: string;
}

interface EdgeReasonWire {
  target_account_id: string | null;
  entity_type: string;
  entity_key_preview: string;
  min_hops: number;
  path_strength: string;
  via_link_types: string[];
  binding_source: string;
  has_poison: boolean;
  poison_strength: string | null;
  poison_category: string | null;
  has_prior_incentive_claim: boolean;
}

export interface DecisionResponse {
  decision_id: string;
  verdict: string;
  computed_verdict: string;
  is_shadow: boolean;
  is_holdout: boolean;
  signal_families: string[];
  reason_codes: string[];
  risk_score: number;
  session_completeness: string;
  incentive_claim_id: string | null;
  rail_instruction: RailInstructionWire;
  edge_reasons: EdgeReasonWire[];
  diagnostics: ExpectedVsReceivedDiagnostic[];
  idempotent_replay: boolean;
  latency_us: number;
}

/** The response fields that are not columns of `decisions`; kept in `context_snapshot.out`. */
interface StoredDecisionOutput {
  rail_instruction: RailInstructionWire;
  edge_reasons: EdgeReasonWire[];
  diagnostics: ExpectedVsReceivedDiagnostic[];
  session_completeness: string;
  incentive_claim_id: string | null;
}

function railInstructionToWire(instruction: RailExecutionInstruction): RailInstructionWire {
  return {
    rail: instruction.rail,
    allow_card_transaction_create: instruction.allowCardTransactionCreate,
    require_three_d_secure_authenticated_before_capture: instruction.requireThreeDSecureAuthenticatedBeforeCapture,
    reroute_to_rail: instruction.rerouteToRail ?? null,
    apply_incentive: instruction.applyIncentive,
    summary: instruction.summary,
  };
}

function edgeToWire(edge: GraphEdgeExplanation): EdgeReasonWire {
  return {
    target_account_id: edge.targetAccountId ?? null,
    entity_type: edge.entityType,
    entity_key_preview: edge.entityKeyPreview,
    min_hops: edge.minHops,
    path_strength: edge.pathStrength,
    via_link_types: edge.viaLinkTypes,
    binding_source: edge.bindingSource,
    has_poison: edge.hasPoison,
    poison_strength: edge.poisonStrength ?? null,
    poison_category: edge.poisonCategory ?? null,
    has_prior_incentive_claim: edge.hasPriorIncentiveClaim === true,
  };
}

interface StoredDecisionRow {
  id: string;
  computed_verdict: string;
  returned_verdict: string;
  is_shadow: boolean;
  is_holdout: boolean;
  signal_families: string[];
  reason_codes: string[];
  risk_score: number;
  latency_us: number;
  context_snapshot: { out?: StoredDecisionOutput } | null;
}

const STORED_DECISION_COLUMNS = `id, computed_verdict, returned_verdict, is_shadow, is_holdout, signal_families,
  reason_codes, risk_score, latency_us, context_snapshot`;

function storedToResponse(row: StoredDecisionRow, replay: boolean): DecisionResponse {
  const out = row.context_snapshot?.out;
  return {
    decision_id: row.id,
    verdict: row.returned_verdict,
    computed_verdict: row.computed_verdict,
    is_shadow: row.is_shadow,
    is_holdout: row.is_holdout,
    signal_families: row.signal_families,
    reason_codes: row.reason_codes,
    risk_score: row.risk_score,
    session_completeness: out?.session_completeness ?? 'no_data',
    incentive_claim_id: out?.incentive_claim_id ?? null,
    rail_instruction: out?.rail_instruction ?? {
      rail: 'other',
      allow_card_transaction_create: row.returned_verdict === 'ALLOW',
      require_three_d_secure_authenticated_before_capture: false,
      reroute_to_rail: null,
      apply_incentive: row.returned_verdict === 'ALLOW',
      summary: '',
    },
    edge_reasons: out?.edge_reasons ?? [],
    diagnostics: out?.diagnostics ?? [],
    idempotent_replay: replay,
    latency_us: row.latency_us,
  };
}

async function loadStoredDecision(
  deps: ServerDeps,
  siteId: string,
  by: { id: string } | { idempotencyKey: string },
): Promise<StoredDecisionRow | null> {
  const byId = 'id' in by;
  const { rows } = await deps.pool.query<StoredDecisionRow>(
    `SELECT ${STORED_DECISION_COLUMNS} FROM decisions
     WHERE site_id = $1 AND ${byId ? 'id = $2::uuid' : 'idempotency_key = $2'}`,
    [siteId, byId ? by.id : by.idempotencyKey],
  );
  return rows[0] ?? null;
}

/** Quota key of the physical device: the hardware fingerprint within its subnet, else the cookie. */
function deviceQuotaKey(session: CachedBrowserSession | null): string | null {
  if (session === null) return null;
  const fp = session.taxonomy?.fpStableHw;
  if (fp) return `${fp}@${session.ipInfo?.subnetKey ?? session.clientIp}`;
  return session.cookieId ?? session.clientIp;
}

function hasVpnOrProxy(session: CachedBrowserSession): boolean {
  const ip = session.ipInfo;
  return ip !== null && (ip.isVpn || ip.isProxy || ip.isTor || ip.isHosting || ip.isRelay);
}

// -- small memo tables for the per-request hashing of e-mail and card data ------
const MEMO_MAX = 5_000;
const emailMemo = new Map<string, CanonicalEmailResult>();
const instrumentMemo = new Map<string, DerivedInstrument | null>();

function memoSet<V>(memo: Map<string, V>, key: string, value: V): V {
  if (memo.size >= MEMO_MAX) memo.clear();
  memo.set(key, value);
  return value;
}

function emailInfoOf(email: string): CanonicalEmailResult {
  return emailMemo.get(email) ?? memoSet(emailMemo, email, analyzeEmail(email));
}

function instrumentOf(
  siteId: string,
  rail: PaymentRail,
  card: CardInput | null | undefined,
  accountId: string | null,
  pspAccountId: string | null | undefined,
): DerivedInstrument | null {
  const key = [
    siteId, rail, accountId, pspAccountId, card?.psp_card_fingerprint, card?.psp_account_id, card?.payer_id, card?.brand,
    card?.last4, card?.exp_ym, card?.country, card?.funding, card?.wallet_type, card?.cardholder_name,
  ].join('\u0001');
  const hit = instrumentMemo.get(key);
  if (hit !== undefined) return hit;
  return memoSet(instrumentMemo, key, deriveInstrument(siteId, rail, card, accountId, pspAccountId));
}

interface LinkWrite {
  aType: string;
  aKey: string;
  bType: string;
  bKey: string;
  linkType: string;
  confidence: number;
  corroboratedBy: string | null;
}

/** Everything known about a request before the database is asked. */
interface RequestInputs {
  site: CachedSite;
  body: DecideBody;
  nowMs: number;
  action: DoormanAction;
  accountId: string | null;
  isStaff: boolean;
  isIncentive: boolean;
  token: string | null;
  session: CachedBrowserSession | null;
  completeness: SessionCompleteness;
  accountMismatch: boolean;
  previousAccount: string | null;
  emailInfo: CanonicalEmailResult | null;
  usableEmail: boolean;
  rail: PaymentRail | undefined;
  instrument: DerivedInstrument | null;
  incentiveScope: string | null;
  ckDeviceKey: string | null;
  fpDeviceKey: string | null;
}

interface Assembled {
  ctx: DecisionContext;
  edgeExplanations: GraphEdgeExplanation[];
  quarantinedHub: boolean;
  allowlistedDevice: boolean;
  /** The account was first seen more than a day ago. */
  accountPreexisting: boolean;
  /** Anchors that exist as graph nodes, and those whose link to the account is missing or stale. */
  knownAnchors: Set<string>;
  staleLinks: Set<string>;
  /** Device anchors the account is not linked to yet. */
  unlinkedDevices: Set<string>;
}

const anchorId = (entityType: string, entityKey: string): string => `${entityType}\u0000${entityKey}`;

/** Turns a context row plus the request into the engine's input. Pure: same row, same result. */
function assemble(inputs: RequestInputs, row: ContextRow): Assembled {
  const { site, body, nowMs, action, accountId, session } = inputs;

  // -- neighbourhood -> poison hits and explanations ---------------------------
  const hardPoisonHits: GraphEdgeExplanation[] = [];
  const softPoisonHits: GraphEdgeExplanation[] = [];
  const edgeExplanations: GraphEdgeExplanation[] = [];
  let emailCollision = false;
  if (row.hood !== null) {
    const best = new Map<string, HoodRow>();
    for (const item of row.hood) {
      const [hops, strength, via, entityType, entityKey] = item;
      if (entityType === 'account' && entityKey === accountId && hops > 0) continue;
      if (entityType === 'account' && hops > 0 && via[via.length - 1] === 'canonical_email') emailCollision = true;
      const id = anchorId(entityType, entityKey);
      const seen = best.get(id);
      if (seen === undefined) {
        best.set(id, item);
        continue;
      }
      // The strongest path wins, then the shortest.
      const rank = (strength === 'soft' ? 10 : 0) + hops;
      const seenRank = (seen[1] === 'soft' ? 10 : 0) + seen[0];
      if (rank < seenRank) best.set(id, item);
    }
    for (const [hops, strength, via, entityType, entityKey, poisonStrength, poisonCategory] of best.values()) {
      const pathStrength = strength === 'soft' ? 'soft' : 'hard';
      if (poisonStrength !== null) {
        const edge: GraphEdgeExplanation = {
          entityType,
          entityKeyPreview: previewKey(entityKey),
          minHops: hops,
          pathStrength,
          viaLinkTypes: via,
          bindingSource: 'server_signed',
          hasPoison: true,
          poisonStrength,
          poisonCategory: poisonCategory ?? undefined,
        };
        if (entityType === 'account') edge.targetAccountId = entityKey;
        // Poison is only as strong as both the anchor it sits on and the path to it.
        if (poisonStrength === 'hard' && pathStrength === 'hard') hardPoisonHits.push(edge);
        else softPoisonHits.push(edge);
      } else if (entityType === 'account' && hops > 0 && edgeExplanations.length < MAX_EDGE_EXPLANATIONS) {
        edgeExplanations.push({
          targetAccountId: entityKey,
          entityType,
          entityKeyPreview: previewKey(entityKey),
          minHops: hops,
          pathStrength,
          viaLinkTypes: via,
          bindingSource: 'server_signed',
          hasPoison: false,
        });
      }
    }
  }

  // -- device anchors: hub quarantine, allowlist, link freshness ----------------
  const accountPreexisting = row.acct_first_seen_at !== null && nowMs - row.acct_first_seen_at.getTime() > DAY_MS;
  let quarantinedHub = false;
  let allowlistedDevice = false;
  const knownAnchors = new Set<string>();
  const staleLinks = new Set<string>();
  const unlinkedDevices = new Set<string>();
  if (row.anchors !== null) {
    for (const [entityType, entityKey, hub, allowlisted, linkPresent, linkFresh] of row.anchors) {
      const id = anchorId(entityType, entityKey);
      knownAnchors.add(id);
      if (!linkFresh) staleLinks.add(id);
      if (entityType !== 'cookie' && entityType !== 'fp_stable_hw') continue;
      if (allowlisted) allowlistedDevice = true;
      // A quarantined hub keeps no immunity for itself: its own actions are still scored.
      if (hub) quarantinedHub = true;
      else if (!allowlisted && !linkPresent) unlinkedDevices.add(id);
    }
  }

  const bumped = row.bumped ?? {};
  const peeked = row.peeked ?? {};
  const budget = site.rulesConfig.bucket_incentive_budget ?? DEFAULT_BUCKET_INCENTIVE_BUDGET;
  const ip = session?.ipInfo ?? null;
  const currentGeoIsNew =
    ip !== null && ip.country !== 'XX' && !hasVpnOrProxy(session!) && !(row.geos7 ?? []).includes(ip.country);
  const priorObservations = (row.obs_total ?? 0) > 0;
  const instrument = inputs.instrument;

  const ctx: DecisionContext = {
    siteId: site.id,
    action,
    mode: resolveMode(site, action),
    holdoutPct: resolveHoldoutPct(site, action),
    holdoutSeedKey: `${site.id}:${action}:${inputs.incentiveScope ?? ''}:${accountId ?? session?.cookieId ?? inputs.token ?? ''}`,
    nowMs,
    sessionCompleteness: inputs.completeness,
    sessionRole: body.session_role ?? 'customer',
    impersonatedBy: body.impersonated_by ?? null,
    cookieId: session?.cookieId ?? null,
    boundAccountMismatchInSameSession: inputs.accountMismatch,
    isQuarantinedHubDevice: quarantinedHub,
    isStaffAllowlistedDevice: allowlistedDevice,
    picassoPassed: session?.challengePassed ?? null,
    taxonomy: session?.taxonomy ?? null,
    tcpSynOs: session?.tcpSynOs ?? null,
    ja4: session?.ja4 ?? null,
    ipInfo: ip,
    accountId,
    accountCreatedAtMs: parseTimestampMs(body.account_created_at) ?? row.acct_first_seen_at?.getTime() ?? null,
    emailInfo: inputs.emailInfo,
    canonicalEmailCollisionWithOtherAccount: emailCollision,
    mxDomainSignupSurgeCount: bumped.mx_domain_signup_surge ?? peeked.mx_domain_signup_surge ?? 0,
    smsPhoneCountry: upperCountry(body.sms_phone_country),
    smsDeviceOtpCount1h: bumped.sms_otp_device ?? 0,
    smsSubnetOtpCount1h: bumped.sms_otp_subnet ?? 0,
    accountVerifiedGood: row.acct_verified_good === true,
    accountManualVip: row.acct_manual_vip === true,
    accountCleanLtvCents: row.acct_ltv === null ? 0 : Number(row.acct_ltv),
    accountCardsFrozen: row.acct_frozen === true,
    instrumentKnownToAccount: row.inst_known === true,
    instrumentVerifiedGood: row.inst_verified_good === true,
    instrumentReissueContinuityMatch: row.reissue_match === true && row.acct_verified_good === true,
    rail: inputs.rail,
    amountCents: body.amount_cents,
    currency: body.currency,
    cardCountry: instrument?.country ?? null,
    fundingType: body.card ? (instrument?.funding ?? 'unknown') : undefined,
    walletType: body.card ? (instrument?.walletType ?? 'none') : undefined,
    threeDsStatus: body.card?.three_ds_status ?? undefined,
    declines24hOnAccount: row.declines ?? 0,
    distinctDeclinedCardholderHashes24h: row.declined_names ?? 0,
    cardholderMismatchAcrossAccounts: row.cardholder_mismatch === true,
    hardPoisonHits,
    softPoisonHits,
    priorIncentiveClaimOnGraph: false,
    incentiveClaimContention: false,
    incentiveScope: inputs.incentiveScope,
    isDeferredBonus: body.is_deferred_bonus === true,
    collisionBucketSurgeExceeded: (bumped.collision_tier_incentive_budget ?? 0) > budget,
    edgeExplanations,
    pageOpenedAtMs: session?.pageOpenedAtMs ?? null,
    parallelCheckoutTabsCount1m: row.parallel_sessions === null ? 0 : row.parallel_sessions + 1,
    loginDistinctAccountsOnDevice1h: row.other_accounts_1h === null ? 0 : row.other_accounts_1h + 1,
    isNewDeviceForPaidAccount: priorObservations && session !== null && row.ck_known !== true && row.fp_known !== true,
    isUnusualCountryOrAsnForAccount: priorObservations && ip !== null && row.country_known !== true && row.asn_known !== true,
    distinctPhysicalDevices7d:
      (row.fp7 ?? 0) > 0 || inputs.fpDeviceKey !== null
        ? (row.fp7 ?? 0) + (inputs.fpDeviceKey !== null && row.fp_recent !== true ? 1 : 0)
        : (row.ck7 ?? 0) + (inputs.ckDeviceKey !== null && row.ck_recent !== true ? 1 : 0),
    concurrentDistantGeos7d: (row.geos7?.length ?? 0) + (currentGeoIsNew ? 1 : 0),
    teamSeatLimit: body.team_seat_limit ?? site.rulesConfig.team_seat_limit,
    requestedPricingCountry: upperCountry(body.requested_pricing_country),
    historicalPrimaryCountry: row.primary_country,
    paywallMeterCount: bumped.paywall_meter ?? 0,
    paywallMeterLimit: body.paywall_meter_limit ?? site.rulesConfig.paywall_meter_limit,
  };

  return { ctx, edgeExplanations, quarantinedHub, allowlistedDevice, accountPreexisting, knownAnchors, staleLinks, unlinkedDevices };
}

interface GraphWrites {
  entTypes: string[];
  entKeys: string[];
  entTiers: (string | null)[];
  links: LinkWrite[];
  /** Device nodes that get their first link to a long-standing account: candidates for hub quarantine. */
  hubCandidateTypes: string[];
  hubCandidateKeys: string[];
  needed: boolean;
}

/** The nodes and edges this request has to store. */
function planGraphWrites(inputs: RequestInputs, row: ContextRow, assembled: Assembled): GraphWrites {
  const { accountId, session, isStaff } = inputs;
  const entTypes: string[] = [];
  const entKeys: string[] = [];
  const entTiers: (string | null)[] = [];
  const links: LinkWrite[] = [];
  const hubCandidateTypes: string[] = [];
  const hubCandidateKeys: string[] = [];
  const wantEntity = (entityType: string, entityKey: string, entityTier: string | null = null): void => {
    for (let i = 0; i < entTypes.length; i += 1) {
      if (entTypes[i] === entityType && entKeys[i] === entityKey) return;
    }
    entTypes.push(entityType);
    entKeys.push(entityKey);
    entTiers.push(entityTier);
  };
  if (accountId !== null && !isStaff) {
    if (row.acct_id === null) wantEntity('account', accountId);
    const linkTo = (
      entityType: string,
      entityKey: string,
      linkType: string,
      confidence: number,
      corroboratedBy: string | null,
      entityTier: string | null = null,
    ): void => {
      const id = anchorId(entityType, entityKey);
      // A link seen within the last hour is not rewritten on the hot path.
      if (row.acct_id !== null && assembled.knownAnchors.has(id) && !assembled.staleLinks.has(id)) return;
      wantEntity('account', accountId);
      wantEntity(entityType, entityKey, entityTier);
      links.push({ aType: 'account', aKey: accountId, bType: entityType, bKey: entityKey, linkType, confidence, corroboratedBy });
      if (assembled.accountPreexisting && assembled.unlinkedDevices.has(id)) {
        hubCandidateTypes.push(entityType);
        hubCandidateKeys.push(entityKey);
      }
    };
    if (session?.cookieId) linkTo('cookie', session.cookieId, 'cookie', 1, null);
    if (session?.fpEntityKey && session.taxonomy) {
      linkTo(
        'fp_stable_hw',
        session.fpEntityKey,
        'fp_stable_hw',
        session.taxonomy.collisionTier === 'TIER_DEDICATED_DESKTOP' ? 0.9 : 0.6,
        session.fpCorroboratedBy ?? 'cookie',
        session.taxonomy.collisionTier,
      );
    }
    if (inputs.usableEmail && inputs.emailInfo) {
      linkTo('canonical_email', inputs.emailInfo.canonicalHash, 'canonical_email', 1, null);
    }
    if (inputs.accountMismatch && inputs.previousAccount !== null) {
      // Two accounts driven from one browser session: a hard same_session edge.
      wantEntity('account', accountId);
      wantEntity('account', inputs.previousAccount);
      links.push({
        aType: 'account',
        aKey: accountId,
        bType: 'account',
        bKey: inputs.previousAccount,
        linkType: 'same_session',
        confidence: 1,
        corroboratedBy: null,
      });
    }
  }
  return {
    entTypes,
    entKeys,
    entTiers,
    links,
    hubCandidateTypes,
    hubCandidateKeys,
    needed: entTypes.length > 0 || links.length > 0,
  };
}

interface DecisionRecord {
  out: StoredDecisionOutput;
  snapshot: string;
}

/** The parts of a decision that are stored next to its verdict. */
function buildRecord(
  inputs: RequestInputs,
  ctx: DecisionContext,
  result: DecisionEvaluationResult,
  extraDiagnostics: ExpectedVsReceivedDiagnostic[],
  claimId: string | null,
): DecisionRecord {
  const out: StoredDecisionOutput = {
    rail_instruction: railInstructionToWire(result.railInstruction),
    edge_reasons: result.edgeReasons.map(edgeToWire),
    diagnostics: extraDiagnostics.length > 0 ? [...result.diagnostics, ...extraDiagnostics] : result.diagnostics,
    session_completeness: inputs.completeness,
    incentive_claim_id: claimId,
  };
  const snapshot = JSON.stringify({
    ctx: {
      ...ctx,
      // Addresses are kept as hashes only; the graph and this log hold no plaintext e-mail.
      emailInfo: inputs.emailInfo === null ? null : { ...inputs.emailInfo, canonicalEmail: undefined },
      edgeExplanations: undefined,
    },
    out,
    sdk_local_fast_allow: inputs.body.local_fast_allow === true ? true : undefined,
  });
  return { out, snapshot };
}

/**
 * Evaluates one `/v1/decide` request end to end and returns the response body.
 *
 * Everything runs in autocommit statements at `READ COMMITTED`:
 *
 *   - a warm request — its context is in the L1 cache and it has no graph
 *     writes — costs ONE round trip, the insert of its decision row;
 *   - a cold request costs two: the context read shaped for the action, then
 *     one statement with the decision row and all graph writes;
 *   - only an incentive that the rules are willing to grant additionally opens
 *     the `SERIALIZABLE` claim transaction, which always reads the database.
 *
 * `decisions.latency_us` holds the time spent before the final statement was
 * sent; the full latency is in the response and in the raw telemetry row.
 */
export async function evaluateDecision(
  deps: ServerDeps,
  site: CachedSite,
  body: DecideBody,
  startMs: number,
): Promise<DecisionResponse> {
  const nowMs = Date.now();
  const action = body.action;
  const accountId = body.account_id ?? null;
  const isStaff = body.session_role === 'staff';
  const isIncentive = INCENTIVE_ACTIONS.has(action);
  if (isIncentive && accountId === null) {
    throw new HttpError(400, 'account_id_required', `account_id is required for ${action}`);
  }

  // -- session (L1 RAM cache; the database only after a restart or eviction) --
  const token = body.event_token ?? body.session_token ?? null;
  const extraDiagnostics: ExpectedVsReceivedDiagnostic[] = [];
  let session: CachedBrowserSession | null = null;
  if (token !== null) {
    if (isValidSessionToken(token)) {
      session = deps.sessions.get(token, nowMs) ?? (await loadSession(deps, token, nowMs));
      if (session !== null && session.siteId !== site.id) session = null;
    }
    if (session === null) {
      extraDiagnostics.push({
        probe: 'event_token',
        expected: 'a live session handle issued for this site',
        received: 'unknown or expired',
        severity: 'info',
      });
    }
  }

  let completeness: SessionCompleteness = session?.completeness ?? 'no_data';
  let consumesBudget = false;
  if (session !== null && !PASSIVE_ACTIONS.has(action) && !isStaff) {
    if (session.actionsCount >= session.maxActions) {
      // A handle replayed past its budget no longer vouches for a live page.
      completeness = 'no_data';
      extraDiagnostics.push({
        probe: 'session_action_budget',
        expected: `<= ${session.maxActions} actions per session`,
        received: String(session.actionsCount + 1),
        severity: 'suspicious',
      });
    }
    consumesBudget = true;
    session.actionsCount += 1;
  }

  // -- session <-> account binding --------------------------------------------
  let accountMismatch = false;
  let bindAccount: string | null = null;
  let previousAccount: string | null = null;
  if (session !== null && accountId !== null && !isStaff) {
    if (session.boundAccountId === null) {
      session.boundAccountId = accountId;
      bindAccount = accountId;
    } else if (session.boundAccountId !== accountId) {
      accountMismatch = true;
      previousAccount = session.boundAccountId;
    }
  }

  // -- identity and instrument -------------------------------------------------
  const emailInfo = typeof body.email === 'string' && body.email.length > 0 ? emailInfoOf(body.email) : null;
  const usableEmail = emailInfo !== null && emailInfo.rawDomain !== '';
  const rail: PaymentRail | undefined = body.rail;
  const instrument =
    body.card || rail === 'crypto' || rail === 'bank_transfer'
      ? instrumentOf(site.id, rail ?? 'other', body.card, accountId, body.psp_account_id)
      : null;
  const incentiveScope = isIncentive ? (body.incentive_scope ?? DEFAULT_SCOPES[action]!) : (body.incentive_scope ?? null);

  // -- anchors presented by this request ---------------------------------------
  const anchorTypes: string[] = [];
  const anchorKeys: string[] = [];
  const anchorLinks: string[] = [];
  if (!isStaff) {
    if (session?.cookieId) {
      anchorTypes.push('cookie');
      anchorKeys.push(session.cookieId);
      anchorLinks.push('cookie');
    }
    if (session?.fpEntityKey) {
      anchorTypes.push('fp_stable_hw');
      anchorKeys.push(session.fpEntityKey);
      anchorLinks.push('fp_stable_hw');
    }
    if (usableEmail) {
      anchorTypes.push('canonical_email');
      anchorKeys.push(emailInfo.canonicalHash);
      anchorLinks.push('canonical_email');
    }
    if (instrument?.entityType && instrument.entityKey && instrument.linkType) {
      anchorTypes.push(instrument.entityType);
      anchorKeys.push(instrument.entityKey);
      anchorLinks.push(instrument.linkType);
    }
  }

  // -- quota counters ------------------------------------------------------------
  const bumpTypes: string[] = [];
  const bumpKeys: string[] = [];
  const bumpWindows: string[] = [];
  const peekTypes: string[] = [];
  const peekKeys: string[] = [];
  const peekWindows: string[] = [];
  const quotaKey = deviceQuotaKey(session);
  const tier = session?.taxonomy?.collisionTier;
  if (!isStaff) {
    if (action === 'paywall_meter') {
      const subject = quotaKey ?? (accountId !== null ? `acct:${accountId}` : null);
      if (subject !== null) {
        bumpTypes.push('paywall_meter');
        bumpKeys.push(`${body.paywall_subject_key ?? 'default'}|${subject}`);
        bumpWindows.push(windowStartIso(nowMs, DAY_MS));
      }
    } else if (action === 'sms_otp_send') {
      const hour = windowStartIso(nowMs, HOUR_MS);
      if (quotaKey !== null) {
        bumpTypes.push('sms_otp_device');
        bumpKeys.push(quotaKey);
        bumpWindows.push(hour);
      }
      if (session?.ipInfo) {
        bumpTypes.push('sms_otp_subnet');
        bumpKeys.push(session.ipInfo.subnetKey);
        bumpWindows.push(hour);
      }
    } else if (isIncentive && tier === 'TIER_HIGH_COLLISION' && session?.taxonomy) {
      bumpTypes.push('collision_tier_incentive_budget');
      bumpKeys.push(`${session.taxonomy.fpStableHw}|${session.ipInfo?.asn ?? 0}`);
      bumpWindows.push(windowStartIso(nowMs, DAY_MS));
    }
    if (usableEmail && !emailInfo.isPrivacyRelayDomain && !MAJOR_MAIL_PROVIDERS.has(emailInfo.rawDomain)) {
      const target = action === 'signup' ? [bumpTypes, bumpKeys, bumpWindows] : [peekTypes, peekKeys, peekWindows];
      target[0]!.push('mx_domain_signup_surge');
      target[1]!.push(emailInfo.rawDomain);
      target[2]!.push(windowStartIso(nowMs, HOUR_MS));
    }
  }

  const hasAccount = accountId !== null && !isStaff;
  const needPay = !isStaff && (PAYMENT_ACTIONS.has(action) || isIncentive || instrument !== null);
  const ckDeviceKey = session?.cookieId ? `ck:${session.cookieId}` : null;
  const fpDeviceKey = session?.taxonomy?.fpStableHw ? `fp:${session.taxonomy.fpStableHw}` : null;
  // Counting accounts per device across the whole site needs a high-entropy
  // key: the cookie, or the fingerprint of a dedicated desktop.
  const stuffingKeys: string[] = [];
  if (ckDeviceKey !== null) stuffingKeys.push(ckDeviceKey);
  if (fpDeviceKey !== null && tier === 'TIER_DEDICATED_DESKTOP') stuffingKeys.push(fpDeviceKey);
  const idempotencyKey = body.idempotency_key ?? null;

  const inputs: RequestInputs = {
    site,
    body,
    nowMs,
    action,
    accountId,
    isStaff,
    isIncentive,
    token,
    session,
    completeness,
    accountMismatch,
    previousAccount,
    emailInfo,
    usableEmail,
    rail,
    instrument,
    incentiveScope,
    ckDeviceKey,
    fpDeviceKey,
  };

  // -- session and device bookkeeping (throttled; the L1 session is authoritative) --
  const deviceKeys: string[] = [];
  if (
    session !== null &&
    hasAccount &&
    (session.observedAccountId !== accountId || nowMs - (session.observedAtMs ?? 0) > OBSERVATION_REFRESH_MS)
  ) {
    if (ckDeviceKey !== null) deviceKeys.push(ckDeviceKey);
    if (fpDeviceKey !== null) deviceKeys.push(fpDeviceKey);
    session.observedAccountId = accountId;
    session.observedAtMs = nowMs;
  }
  let persistActions: number | null = null;
  if (
    session !== null &&
    consumesBudget &&
    (bindAccount !== null ||
      session.actionsCount - (session.persistedActionsCount ?? 0) >= ACTIONS_PERSIST_EVERY ||
      session.actionsCount === session.maxActions)
  ) {
    persistActions = session.actionsCount;
    session.persistedActionsCount = session.actionsCount;
  }
  const hasBookkeeping = bindAccount !== null || persistActions !== null || deviceKeys.length > 0;
  const ip = session?.ipInfo ?? null;
  const viaAnonymizer = session !== null && hasVpnOrProxy(session);

  // -- context: L1 cache, else one READ COMMITTED statement shaped for this request ----
  const shape: ContextShape = {
    idem: idempotencyKey !== null,
    acct: hasAccount,
    anchors: anchorTypes.length > 0,
    pay: needPay && hasAccount,
    inst: needPay && instrument !== null,
    dev: hasAccount && (DEVICE_HISTORY_ACTIONS.has(action) || (needPay && !!instrument?.country)),
    stuffing: !isStaff && (action === 'login' || action === 'sensitive_action') && stuffingKeys.length > 0,
    parallel: hasAccount && (action === 'checkout' || action === 'card_save'),
    bump: bumpTypes.length > 0,
    peek: peekTypes.length > 0,
  };
  // Quota counters are bumped by the statement itself, so such a request always reads.
  const cacheable = !shape.bump;
  const signature = cacheable
    ? [
        site.id, action, hasAccount ? accountId : '', session?.sessionToken ?? '', anchorKeys.join(','),
        instrument?.rail ?? '', instrument?.instrumentKey ?? '', instrument?.cardholderHash ?? '',
        instrument?.brand ?? '', instrument?.country ?? '', peekKeys.join(','), peekWindows.join(','),
        stuffingKeys.join(','), ip?.country ?? '', ip?.asn ?? '',
      ].join('\u0001')
    : '';
  let row = isEmptyShape(shape)
    ? EMPTY_CONTEXT_ROW
    : cacheable
      ? deps.decisionContexts.get(signature, nowMs)
      : undefined;
  if (row === undefined) {
    const readMark = deps.decisionContexts.beginRead();
    const statement = contextStatement(shape);
    const params: ContextParams = {
      site: site.id,
      account: accountId,
      anchorTypes,
      anchorKeys,
      anchorLinks,
      idemKey: idempotencyKey,
      rail: instrument?.rail ?? null,
      instrumentKey: instrument?.instrumentKey ?? null,
      cardholderHash: instrument?.cardholderHash ?? null,
      bumpTypes,
      bumpKeys,
      bumpWindows,
      peekTypes,
      peekKeys,
      peekWindows,
      ckDeviceKey,
      fpDeviceKey,
      stuffingKeys,
      ipCountry: ip?.country ?? null,
      ipAsn: ip?.asn ?? null,
      sessionToken: session?.sessionToken ?? null,
    };
    const { rows } = await deps.pool.query<ContextRow>({
      name: statement.name,
      text: statement.text,
      values: contextValues(statement, params),
    });
    row = rows[0]!;
    if (row.idem_id !== null) {
      const stored = await loadStoredDecision(deps, site.id, { id: row.idem_id });
      if (stored !== null) return storedToResponse(stored, true);
    }
    // A verified account on a card that is not verified itself: the one case
    // where card-reissue continuity can change the verdict, so only then is it read.
    if (
      row.acct_verified_good === true &&
      row.inst_verified_good !== true &&
      instrument !== null &&
      instrument.cardholderHash !== null &&
      session !== null &&
      (session.cookieId !== null || session.taxonomy?.fpStableHw != null)
    ) {
      const reissue = await deps.pool.query<{ reissue_match: boolean }>({
        name: 'dm_decide_reissue',
        text: REISSUE_MATCH_SQL,
        values: [
          site.id,
          instrument.cardholderHash,
          instrument.brand,
          instrument.country,
          instrument.rail,
          instrument.instrumentKey,
          accountId,
          session.cookieId,
          session.taxonomy?.fpStableHw ?? null,
        ],
      });
      row.reissue_match = reissue.rows[0]?.reissue_match === true;
    }
    if (row.idem_id === null && cacheable) {
      deps.decisionContexts.set(
        signature,
        hasAccount ? DecisionContextCache.accountKey(site.id, accountId!) : null,
        row,
        nowMs,
        readMark,
      );
    }
  }

  const assembled = assemble(inputs, row);
  const ctx = assembled.ctx;
  let result: DecisionEvaluationResult = decideAction(ctx);
  const decisionId = randomUUID();
  let claimId: string | null = null;

  // -- durable one-per-human claim (SERIALIZABLE, only when it would be granted) --
  if (isIncentive && !isStaff && (result.computedVerdict === 'ALLOW' || result.computedVerdict === 'DEGRADED_TRIAL')) {
    const anchors: ClaimAnchor[] = [];
    const deviceIsHub = assembled.quarantinedHub || assembled.allowlistedDevice;
    if (session?.cookieId && !deviceIsHub) anchors.push({ type: 'cookie', key: session.cookieId });
    if (session?.fpEntityKey && !deviceIsHub) anchors.push({ type: 'corroborated_fp_hw', key: session.fpEntityKey });
    if (usableEmail) anchors.push({ type: 'canonical_email', key: emailInfo.canonicalHash });
    if (instrument?.entityType === 'psp_card_fp' && instrument.entityKey) {
      anchors.push({ type: 'psp_card_fp', key: instrument.entityKey });
    }
    const claim = await acquireDurableIncentiveClaim(
      deps.pool,
      {
        siteId: site.id,
        incentiveScope: incentiveScope!,
        action: action as IncentiveAction,
        accountId: accountId!,
        anchors,
        externalOrderId: body.external_order_id ?? undefined,
        decisionId,
        isDeferredBonus: body.is_deferred_bonus === true,
      },
      { lockTimeoutMs: 80 },
    );
    if (claim.outcome === 'rejected') {
      if (claim.reason === 'contention') {
        ctx.incentiveClaimContention = true;
      } else {
        ctx.priorIncentiveClaimOnGraph = true;
        if (claim.reason !== 'already_settled') {
          const conflict = claim.conflict;
          assembled.edgeExplanations.push({
            targetAccountId: conflict.accountId,
            entityType: conflict.anchor?.type ?? 'account',
            entityKeyPreview: previewKey(conflict.anchor?.key ?? conflict.accountId),
            minHops: conflict.minHops,
            pathStrength: conflict.pathStrength,
            viaLinkTypes: conflict.viaLinkTypes,
            bindingSource: 'server_signed',
            hasPoison: false,
            hasPriorIncentiveClaim: true,
          });
        }
      }
      result = decideAction(ctx);
    } else {
      claimId = claim.claim.id;
    }
  }

  // -- commit ---------------------------------------------------------------------------
  const record = buildRecord(inputs, ctx, result, extraDiagnostics, claimId);
  const writes = planGraphWrites(inputs, row, assembled);
  const decisionValues: unknown[] = [
    decisionId,
    site.id,
    idempotencyKey,
    action,
    accountId,
    session?.sessionToken ?? null,
    rail ?? null,
    body.amount_cents ?? null,
    body.currency ? body.currency.toUpperCase() : null,
    result.computedVerdict,
    result.returnedVerdict,
    result.isShadow,
    result.isHoldout,
    result.signalFamilies,
    result.reasonCodes,
    result.riskScore,
    elapsedUs(startMs),
    record.snapshot,
  ];
  let committed: { rows: { id: string }[] };
  if (writes.needed) {
    // New nodes, edges or a quarantine flag: stored with the decision in one statement.
    committed = await deps.pool.query<{ id: string }>({
      name: 'dm_decide_commit',
      text: DECISION_COMMIT_SQL,
      values: [
        ...decisionValues,
        writes.entTypes,
        writes.entKeys,
        writes.entTiers,
        writes.links.map((link) => link.aType),
        writes.links.map((link) => link.aKey),
        writes.links.map((link) => link.bType),
        writes.links.map((link) => link.bKey),
        writes.links.map((link) => link.linkType),
        writes.links.map((link) => link.confidence),
        writes.links.map((link) => link.corroboratedBy),
        bindAccount,
        persistActions,
        deviceKeys,
        ip?.country ?? null,
        ip?.asn ?? null,
        subnetKeyToCidr(ip?.subnetKey),
        viaAnonymizer,
      ],
    });
    // The neighbourhood just changed: the next request of these accounts reads again.
    if (hasAccount) deps.decisionContexts.invalidateAccount(site.id, accountId!);
    if (previousAccount !== null) deps.decisionContexts.invalidateAccount(site.id, previousAccount);
    if (writes.hubCandidateKeys.length > 0) {
      // One device signing in to five long-standing accounts is a support desk
      // or an account-takeover station. Checked right after the new link is
      // stored, off the request path: graph transit through the device is cut
      // from then on, and the device itself is scored as a hub.
      deps.pool
        .query({
          name: 'dm_hub_quarantine',
          text: HUB_QUARANTINE_SQL,
          values: [site.id, writes.hubCandidateTypes, writes.hubCandidateKeys, HUB_ACCOUNT_THRESHOLD],
        })
        .then((flagged) => {
          if ((flagged.rowCount ?? 0) > 0) deps.decisionContexts.clear();
        })
        .catch((err: unknown) => deps.logError('hub quarantine', err));
    }
  } else {
    // The common case: the decision row is the only thing this request stores.
    committed = await deps.pool.query<{ id: string }>({
      name: 'dm_decide_insert',
      text: DECISION_INSERT_SQL,
      values: decisionValues,
    });
    if (hasBookkeeping && session !== null) {
      deps.pool
        .query({
          name: 'dm_decide_bookkeeping',
          text: SESSION_BOOKKEEPING_SQL,
          values: [
            site.id,
            session.sessionToken,
            bindAccount,
            persistActions,
            hasAccount ? accountId : null,
            deviceKeys,
            ip?.country ?? null,
            ip?.asn ?? null,
            subnetKeyToCidr(ip?.subnetKey),
            viaAnonymizer,
          ],
        })
        .catch((err: unknown) => deps.logError('session bookkeeping', err));
    }
  }
  if (committed.rows.length === 0 && idempotencyKey !== null) {
    // An earlier or concurrent request with the same idempotency key owns the decision.
    const stored = await loadStoredDecision(deps, site.id, { idempotencyKey });
    if (stored !== null) return storedToResponse(stored, true);
  }

  // -- raw telemetry, off the request path ---------------------------------------------
  const latencyUs = elapsedUs(startMs);
  const families = result.signalFamilies;
  deps.telemetry.enqueueTelemetryEvent({
    siteId: site.id,
    action,
    sessionToken: session?.sessionToken ?? null,
    accountId,
    collisionTier: tier ?? null,
    fpStableHw: session?.taxonomy?.fpStableHw ?? null,
    cookieId: session?.cookieId ?? null,
    clientIp: session?.clientIp ?? null,
    ipAsn: ip?.asn ?? null,
    ipCountry: ip?.country ?? null,
    ipFlags: ip?.flags ?? null,
    ja4: session?.ja4 ?? null,
    envTriggered: families.includes('ENV'),
    idTriggered: families.includes('ID'),
    payTriggered: families.includes('PAY'),
    graphTriggered: families.includes('GRAPH') || families.includes('POISON'),
    behaviorTriggered: families.includes('BEHAVIOR'),
    elapsedToActionMs: session ? nowMs - session.pageOpenedAtMs : null,
    verdict: result.computedVerdict,
    isShadow: result.isShadow,
    payload: {
      decision_id: decisionId,
      returned_verdict: result.returnedVerdict,
      reason_codes: result.reasonCodes,
      latency_us: latencyUs,
    },
    createdAtMs: nowMs,
  });

  return {
    decision_id: decisionId,
    verdict: result.returnedVerdict,
    computed_verdict: result.computedVerdict,
    is_shadow: result.isShadow,
    is_holdout: result.isHoldout,
    signal_families: families,
    reason_codes: result.reasonCodes,
    risk_score: result.riskScore,
    session_completeness: completeness,
    incentive_claim_id: claimId,
    rail_instruction: record.out.rail_instruction,
    edge_reasons: record.out.edge_reasons,
    diagnostics: record.out.diagnostics,
    idempotent_replay: false,
    latency_us: latencyUs,
  };
}

export function registerDecideRoutes(app: FastifyInstance, deps: ServerDeps): void {
  app.post<{ Body: DecideBody }>(
    '/v1/decide',
    { schema: { body: decideBodySchema, response: { 200: decisionResponseSchema } } },
    async (request, reply) => {
      const startMs = performance.now();
      const found = requireApiKey(deps, request, 'decide');
      const auth = found instanceof Promise ? await found : found;
      const response = await evaluateDecision(deps, auth.site, request.body, startMs);
      reply.header(LATENCY_HEADER, response.latency_us);
      return response;
    },
  );

  app.get<{ Params: { id: string } }>(
    '/v1/decisions/:id',
    {
      schema: {
        params: {
          type: 'object',
          required: ['id'],
          properties: { id: { type: 'string', format: 'uuid' } },
        },
        response: { 200: decisionResponseSchema },
      },
    },
    async (request, reply) => {
      const startMs = performance.now();
      const found = requireApiKey(deps, request, 'decide');
      const auth = found instanceof Promise ? await found : found;
      const stored = await loadStoredDecision(deps, auth.site.id, { id: request.params.id });
      if (stored === null) throw new HttpError(404, 'decision_not_found', 'no such decision for this site');
      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return storedToResponse(stored, false);
    },
  );
}
