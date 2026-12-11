import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import type { PoolClient } from 'pg';
import { upsertEntity } from '../db/graph-sql.ts';
import { computePreemptiveRefundEv } from '../engine/index.ts';
import type { CachedSite } from './caches.ts';
import { requireApiKey } from './context.ts';
import type { ServerDeps } from './context.ts';
import { enqueueOutboxEvent, lockOutboxForSite } from './outbox.ts';
import { HttpError, elapsedUs, previewKey, withTransaction } from './util.ts';

const LATENCY_HEADER = 'x-doorman-latency-us';

export const FEEDBACK_TYPES = [
  'dispute_opened',
  'early_fraud_alert',
  'dispute_won',
  'dispute_lost',
  'fraud_refund',
  'service_refund',
  'manual_poison',
  'manual_unpoison',
  'manual_verify_whale',
] as const;
export type FeedbackType = (typeof FEEDBACK_TYPES)[number];

const ALERT_SOURCES = ['psp', 'tc40', 'ethoca', 'cdrn', 'rdr', 'operator'] as const;

/**
 * Dispute reasons that describe a service disagreement, not card fraud. A
 * dispute carrying one of them never poisons unless the merchant explicitly
 * marks it as fraud.
 */
export const SERVICE_DISPUTE_REASON_CODES: ReadonlySet<string> = new Set([
  'product_not_received',
  'product_unacceptable',
  'subscription_canceled',
  'duplicate',
  'credit_not_processed',
  'general',
]);

/** Undisputed payments of a ring are candidates for a preemptive refund for this long. */
const SIBLING_PAYMENT_WINDOW_DAYS = 120;

export interface FeedbackBody {
  idempotency_key?: string;
  type: FeedbackType;
  alert_source?: (typeof ALERT_SOURCES)[number];
  external_payment_id?: string | null;
  account_id?: string | null;
  psp_reason_code?: string | null;
  is_fraud_reason?: boolean;
  /** Treat as fraud even though the reason code names a service dispute. */
  fraud_override?: boolean;
  amount_cents?: number;
  currency?: string;
  /** Who took a manual action, e.g. `operator:42`. */
  operator?: string | null;
  note?: string | null;
  payload?: Record<string, unknown>;
}

export const feedbackBodySchema = {
  type: 'object',
  required: ['type'],
  properties: {
    idempotency_key: { type: 'string', minLength: 1, maxLength: 200 },
    type: { type: 'string', enum: FEEDBACK_TYPES },
    alert_source: { type: 'string', enum: ALERT_SOURCES },
    external_payment_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    account_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    psp_reason_code: { type: 'string', nullable: true, maxLength: 120 },
    is_fraud_reason: { type: 'boolean' },
    fraud_override: { type: 'boolean' },
    amount_cents: { type: 'integer', minimum: 0 },
    currency: { type: 'string', minLength: 3, maxLength: 3 },
    operator: { type: 'string', nullable: true, maxLength: 200 },
    note: { type: 'string', nullable: true, maxLength: 2000 },
    payload: { type: 'object', additionalProperties: true },
  },
} as const;

export interface RefundRecommendation {
  external_payment_id: string;
  account_id: string;
  amount_cents: number;
  recommendation: 'AUTO_PREEMPTIVE_REFUND' | 'REVIEW_PREEMPTIVE_REFUND';
}

export interface FeedbackResult {
  ok: true;
  feedback_id: string | null;
  /** True when this idempotency key was processed before; nothing was applied again. */
  duplicate: boolean;
  type: FeedbackType;
  account_id: string | null;
  /** Whether the event was treated as fraud (false for service disputes). */
  is_fraud: boolean;
  poisoned_entities: { entity_type: string; entity_key_preview: string; strength: 'hard' | 'soft' }[];
  frozen_accounts: string[];
  /** Manually verified accounts in the ring: never frozen automatically. */
  review_required_accounts: string[];
  preemptive_refunds: RefundRecommendation[];
  lifted_poison_records: number;
  unfrozen_accounts: string[];
  outbox_events: number;
}

interface PaymentContext {
  account_id: string;
  rail: string;
  cookie_id: string | null;
  fp_stable_hw: string | null;
  instrument_key: string | null;
  anchor_class: string | null;
}

async function loadPaymentContext(
  client: PoolClient,
  siteId: string,
  externalPaymentId: string,
): Promise<PaymentContext | null> {
  const attempts = await client.query<PaymentContext>(
    `SELECT pa.account_id, pa.rail, pa.cookie_id, pa.fp_stable_hw, i.instrument_key, i.anchor_class
     FROM payment_attempts pa
     LEFT JOIN payment_instruments i ON i.id = pa.instrument_id
     WHERE pa.site_id = $1 AND pa.external_payment_id = $2
     ORDER BY pa.created_at DESC
     LIMIT 1`,
    [siteId, externalPaymentId],
  );
  if (attempts.rows[0]) return attempts.rows[0];
  const evidence = await client.query<PaymentContext>(
    `SELECT account_id, rail, cookie_id, fp_stable_hw, NULL::text AS instrument_key, NULL::text AS anchor_class
     FROM payment_evidence
     WHERE site_id = $1 AND external_payment_id = $2`,
    [siteId, externalPaymentId],
  );
  return evidence.rows[0] ?? null;
}

interface TargetEntity {
  id: string;
  entity_type: string;
  entity_key: string;
  collision_tier: string | null;
  quarantine_hub: boolean;
}

interface SiblingAccount {
  id: string;
  entity_key: string;
  manual_vip: boolean;
  verified: boolean;
  path_strength: 'seed' | 'hard' | 'soft';
}

interface PoisonOutcome {
  poisoned: FeedbackResult['poisoned_entities'];
  frozen: string[];
  reviewRequired: string[];
  refunds: RefundRecommendation[];
  events: number;
}

/**
 * Confirmed fraud on an account: poison the anchors of the fraudulent payment
 * (never stronger than the anchor itself), freeze the card rails of every
 * hard-linked sibling account, and evaluate their undisputed payments for a
 * preemptive refund.
 */
async function applyFraudPoison(
  client: PoolClient,
  site: CachedSite,
  input: {
    feedbackId: string;
    accountId: string;
    payment: PaymentContext | null;
    sourcePaymentId: string | null;
    category: 'chargeback_fraud' | 'early_fraud_alert' | 'manual';
    pspReasonCode: string | null;
  },
): Promise<PoisonOutcome> {
  const account = await upsertEntity(client, { siteId: site.id, entityType: 'account', entityKey: input.accountId });

  // -- which anchors carry the poison ------------------------------------------
  const payment = input.payment;
  const wanted: [string, string][] = [];
  if (payment?.instrument_key && payment.anchor_class === 'hard') wanted.push(['psp_card_fp', payment.instrument_key]);
  if (payment?.cookie_id) wanted.push(['cookie', payment.cookie_id]);
  if (payment?.fp_stable_hw) wanted.push(['fp_stable_hw', payment.fp_stable_hw]);
  let anchors: TargetEntity[];
  if (wanted.length > 0) {
    ({ rows: anchors } = await client.query<TargetEntity>(
      `SELECT e.id, e.entity_type, e.entity_key, e.collision_tier, e.quarantine_hub
       FROM unnest($2::text[], $3::text[]) AS t(entity_type, entity_key)
       JOIN entities e ON e.site_id = $1 AND e.entity_type = t.entity_type AND e.entity_key = t.entity_key`,
      [site.id, wanted.map((pair) => pair[0]), wanted.map((pair) => pair[1])],
    ));
  } else {
    // No payment on record (manual action): fall back to the account's own anchors.
    ({ rows: anchors } = await client.query<TargetEntity>(
      `SELECT e.id, e.entity_type, e.entity_key, e.collision_tier, e.quarantine_hub
       FROM (
           (SELECT l.entity_b_id AS other_id FROM entity_links l
            WHERE l.site_id = $1 AND l.entity_a_id = $2::bigint AND l.revoked_at IS NULL LIMIT 64)
           UNION ALL
           (SELECT l.entity_a_id AS other_id FROM entity_links l
            WHERE l.site_id = $1 AND l.entity_b_id = $2::bigint AND l.revoked_at IS NULL LIMIT 64)
       ) n
       JOIN entities e ON e.id = n.other_id
       WHERE e.entity_type IN ('psp_card_fp', 'cookie', 'fp_stable_hw')`,
      [site.id, account.id],
    ));
  }

  const targets: { id: string; type: string; key: string; strength: 'hard' | 'soft' }[] = [
    { id: account.id, type: 'account', key: input.accountId, strength: 'hard' },
  ];
  for (const anchor of anchors) {
    // A shared hub device is never poisoned: its visitors are unrelated to each other.
    if (anchor.quarantine_hub) continue;
    if (anchor.entity_type === 'fp_stable_hw') {
      // Fingerprint poison is soft and exists only for dedicated desktops.
      if (anchor.collision_tier !== 'TIER_DEDICATED_DESKTOP') continue;
      targets.push({ id: anchor.id, type: anchor.entity_type, key: anchor.entity_key, strength: 'soft' });
    } else {
      targets.push({ id: anchor.id, type: anchor.entity_type, key: anchor.entity_key, strength: 'hard' });
    }
  }

  const inserted = await client.query<{ entity_id: string }>(
    `INSERT INTO poison_records
         (site_id, entity_id, anchor_strength, reason_category, psp_reason_code, source_feedback_id, source_payment_id)
     SELECT $1, t.entity_id, t.strength, $4, $5, $6::uuid, $7
     FROM unnest($2::bigint[], $3::text[]) AS t(entity_id, strength)
     WHERE NOT EXISTS (
         SELECT 1 FROM poison_records p
         WHERE p.site_id = $1 AND p.entity_id = t.entity_id AND p.active AND p.reason_category = $4
           AND p.source_payment_id IS NOT DISTINCT FROM $7)
     RETURNING entity_id`,
    [
      site.id,
      targets.map((target) => target.id),
      targets.map((target) => target.strength),
      input.category,
      input.pspReasonCode,
      input.feedbackId,
      input.sourcePaymentId,
    ],
  );
  const newlyPoisoned = new Set(inserted.rows.map((row) => String(row.entity_id)));
  const poisoned = targets
    .filter((target) => newlyPoisoned.has(target.id))
    .map((target) => ({ entity_type: target.type, entity_key_preview: previewKey(target.key), strength: target.strength }));

  // -- the ring: accounts reachable over hard edges only -----------------------
  const seeds = targets.filter((target) => target.strength === 'hard').map((target) => target.id);
  const { rows: ring } = await client.query<SiblingAccount>(
    `SELECT e.id, e.entity_key, e.manual_vip, (e.verified_good_at IS NOT NULL) AS verified, n.path_strength
     FROM traverse_entity_neighborhood($1, $2::bigint[]) n
     JOIN entities e ON e.id = n.entity_id
     WHERE e.entity_type = 'account' AND n.path_strength IN ('seed', 'hard')`,
    [site.id, seeds],
  );
  const members = new Map<string, SiblingAccount>();
  for (const member of ring) members.set(member.entity_key, member);
  if (!members.has(input.accountId)) {
    members.set(input.accountId, {
      id: account.id,
      entity_key: input.accountId,
      manual_vip: account.manualVip,
      verified: account.verifiedGoodAt !== null,
      path_strength: 'seed',
    });
  }
  const reviewRequired = [...members.values()].filter((member) => member.manual_vip).map((member) => member.entity_key);
  const freezable = [...members.values()].filter((member) => !member.manual_vip);
  const { rows: frozenRows } = await client.query<{ entity_key: string }>(
    `UPDATE entities
     SET auto_top_up_frozen = true, saved_cards_frozen = true
     WHERE site_id = $1 AND id = ANY ($2::bigint[]) AND NOT (auto_top_up_frozen AND saved_cards_frozen)
     RETURNING entity_key`,
    [site.id, freezable.map((member) => member.id)],
  );
  const frozen = frozenRows.map((row) => row.entity_key);

  // -- preemptive refunds on the ring's undisputed payments ---------------------
  const { rows: siblings } = await client.query<{
    external_payment_id: string;
    account_id: string;
    rail: string;
    amount_cents: string;
    fee_loss_cents: string;
    account_names: number;
    card_name_conflict: boolean;
  }>(
    `SELECT pe.external_payment_id, pe.account_id, pe.rail, pe.amount_cents,
            COALESCE(pa.fee_loss_cents, 0) AS fee_loss_cents,
            (SELECT count(DISTINCT x.cardholder_norm_hash)::integer
             FROM payment_attempts x
             WHERE x.site_id = $1 AND x.account_id = pe.account_id AND x.cardholder_norm_hash IS NOT NULL)
                AS account_names,
            (pa.instrument_id IS NOT NULL AND EXISTS (
                SELECT 1 FROM payment_attempts y
                WHERE y.site_id = $1 AND y.instrument_id = pa.instrument_id
                  AND y.cardholder_norm_hash IS NOT NULL
                  AND y.cardholder_norm_hash IS DISTINCT FROM pe.cardholder_norm_hash)) AS card_name_conflict
     FROM payment_evidence pe
     LEFT JOIN payment_attempts pa
       ON pa.site_id = pe.site_id AND pa.rail = pe.rail AND pa.external_payment_id = pe.external_payment_id
     WHERE pe.site_id = $1 AND pe.account_id = ANY ($2::text[])
       AND NOT pe.disputed AND NOT pe.refunded
       AND pe.succeeded_at > now() - make_interval(days => $4)
       AND pe.rail NOT IN ('crypto', 'bank_transfer')
       AND pe.external_payment_id IS DISTINCT FROM $3
       AND NOT EXISTS (SELECT 1 FROM preemptive_refund_candidates c
                       WHERE c.site_id = $1 AND c.external_payment_id = pe.external_payment_id)
     ORDER BY pe.succeeded_at DESC
     LIMIT 500`,
    [site.id, [...members.keys()], input.sourcePaymentId, SIBLING_PAYMENT_WINDOW_DAYS],
  );

  let events = 0;
  await enqueueOutboxEvent(client, site, 'ring.poisoned', `ring.poisoned:${input.feedbackId}`, {
    feedback_id: input.feedbackId,
    account_id: input.accountId,
    source_payment_id: input.sourcePaymentId,
    reason_category: input.category,
    psp_reason_code: input.pspReasonCode,
    poisoned_entities: poisoned,
    ring_accounts: [...members.keys()],
    frozen_accounts: frozen,
    review_required_accounts: reviewRequired,
  });
  events += 1;
  for (const accountId of frozen) {
    await enqueueOutboxEvent(client, site, 'account.cards_frozen', `account.cards_frozen:${input.feedbackId}:${accountId}`, {
      account_id: accountId,
      auto_top_up_frozen: true,
      saved_cards_frozen: true,
      feedback_id: input.feedbackId,
      source_payment_id: input.sourcePaymentId,
    });
    events += 1;
  }

  const refunds: RefundRecommendation[] = [];
  for (const sibling of siblings) {
    const member = members.get(sibling.account_id);
    const amountCents = Number(sibling.amount_cents);
    const feeLossCents = Number(sibling.fee_loss_cents);
    // One account paying under several names, or one card presented under
    // several names, is a foreign-cardholder payment.
    const cardholderMismatch = sibling.account_names >= 2 || sibling.card_name_conflict;
    const ev = computePreemptiveRefundEv({
      amountCents,
      feeLossCents,
      pDispute: site.defaultPDispute,
      disputeFeeCents: site.disputeFeeCents,
      ratioPenaltyCents: site.ratioPenaltyCents,
      autoRefundMaxCents: site.autoRefundMaxCents,
      linkStrength: 'hard',
      cardholderMismatch,
      siblingIsVerifiedWhale: member?.manual_vip === true || member?.verified === true,
    });
    if (!ev.shouldQueue || ev.recommendation === 'SKIP') continue;
    const candidate = await client.query<{ id: string }>(
      `INSERT INTO preemptive_refund_candidates
           (site_id, trigger_feedback_id, sibling_account_id, external_payment_id, rail, amount_cents,
            fee_loss_cents, p_dispute, dispute_fee_cents, ratio_penalty_cents, keep_expected_loss_cents,
            refund_cost_cents, link_strength, cardholder_mismatch, recommendation)
       VALUES ($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'hard', $13, $14)
       ON CONFLICT (site_id, external_payment_id) DO NOTHING
       RETURNING id`,
      [
        site.id,
        input.feedbackId,
        sibling.account_id,
        sibling.external_payment_id,
        sibling.rail,
        amountCents,
        feeLossCents,
        site.defaultPDispute,
        site.disputeFeeCents,
        site.ratioPenaltyCents,
        ev.keepExpectedLossCents,
        ev.refundCostCents,
        cardholderMismatch,
        ev.recommendation,
      ],
    );
    if (candidate.rows.length === 0) continue;
    refunds.push({
      external_payment_id: sibling.external_payment_id,
      account_id: sibling.account_id,
      amount_cents: amountCents,
      recommendation: ev.recommendation,
    });
    await enqueueOutboxEvent(
      client,
      site,
      'preemptive_refund.recommended',
      `preemptive_refund.recommended:${sibling.external_payment_id}`,
      {
        candidate_id: candidate.rows[0]!.id,
        external_payment_id: sibling.external_payment_id,
        account_id: sibling.account_id,
        rail: sibling.rail,
        amount_cents: amountCents,
        recommendation: ev.recommendation,
        refund_cost_cents: ev.refundCostCents,
        keep_expected_loss_cents: ev.keepExpectedLossCents,
        cardholder_mismatch: cardholderMismatch,
        link_strength: 'hard',
        rationale: ev.rationale,
        feedback_id: input.feedbackId,
        source_payment_id: input.sourcePaymentId,
      },
    );
    events += 1;
  }

  return { poisoned, frozen, reviewRequired, refunds, events };
}

interface LiftOutcome {
  lifted: number;
  unfrozen: string[];
  events: number;
}

/**
 * Reverses poison: by the payment whose dispute was won, or for an account
 * together with every record written by the same feedback. Accounts of the
 * ring get their card rails back once no active hard poison is left within
 * their hard neighbourhood.
 */
async function liftPoison(
  client: PoolClient,
  site: CachedSite,
  input: {
    feedbackId: string;
    accountId: string | null;
    sourcePaymentId: string | null;
    reason: 'dispute_won' | 'manual_unpoison';
    liftedBy: string;
  },
): Promise<LiftOutcome> {
  const { rows: lifted } = await client.query<{
    id: string;
    entity_id: string;
    source_feedback_id: string | null;
    entity_type: string;
    entity_key: string;
  }>(
    `WITH own AS (
         SELECT p.id, p.source_feedback_id, p.source_payment_id
         FROM poison_records p
         JOIN entities e ON e.id = p.entity_id
         WHERE p.site_id = $1 AND p.active
           AND (($2::text IS NOT NULL AND p.source_payment_id = $2)
                OR ($3::boolean AND e.entity_type = 'account' AND e.entity_key = $4))
     ),
     lifted AS (
         UPDATE poison_records p
         SET active = false, lifted_at = now(), lifted_reason = $5, lifted_by = $6
         WHERE p.site_id = $1 AND p.active
           AND (p.id IN (SELECT id FROM own)
                OR p.source_feedback_id IN (SELECT source_feedback_id FROM own WHERE source_feedback_id IS NOT NULL)
                OR p.source_payment_id IN (SELECT source_payment_id FROM own WHERE source_payment_id IS NOT NULL))
         RETURNING p.id, p.entity_id, p.source_feedback_id
     )
     SELECT l.id, l.entity_id, l.source_feedback_id, e.entity_type, e.entity_key
     FROM lifted l
     JOIN entities e ON e.id = l.entity_id`,
    [
      site.id,
      input.reason === 'dispute_won' ? input.sourcePaymentId : null,
      input.reason === 'manual_unpoison',
      input.accountId,
      input.reason,
      input.liftedBy,
    ],
  );
  if (lifted.length === 0) return { lifted: 0, unfrozen: [], events: 0 };

  const liftedEntityIds = [...new Set(lifted.map((row) => String(row.entity_id)))];
  const feedbackIds = [...new Set(lifted.map((row) => row.source_feedback_id).filter((id): id is string => id !== null))];

  // Frozen accounts around the lifted anchors, each re-checked on its own neighbourhood.
  const { rows: candidates } = await client.query<{ id: string; entity_key: string }>(
    `SELECT DISTINCT e.id, e.entity_key
     FROM traverse_entity_neighborhood($1, $2::bigint[]) n
     JOIN entities e ON e.id = n.entity_id
     WHERE e.entity_type = 'account' AND n.path_strength IN ('seed', 'hard')
       AND (e.auto_top_up_frozen OR e.saved_cards_frozen)`,
    [site.id, liftedEntityIds],
  );
  const clear: string[] = [];
  for (const candidate of candidates) {
    const { rows } = await client.query<{ still_poisoned: boolean }>(
      `SELECT EXISTS (
           SELECT 1
           FROM traverse_entity_neighborhood($1, ARRAY[$2::bigint]) n
           JOIN poison_records p
             ON p.site_id = $1 AND p.entity_id = n.entity_id AND p.active AND p.anchor_strength = 'hard'
            AND (p.expires_at IS NULL OR p.expires_at > now())
           WHERE n.path_strength IN ('seed', 'hard')
       ) AS still_poisoned`,
      [site.id, candidate.id],
    );
    if (rows[0]?.still_poisoned !== true) clear.push(candidate.id);
  }
  const { rows: unfrozenRows } = await client.query<{ entity_key: string }>(
    `UPDATE entities SET auto_top_up_frozen = false, saved_cards_frozen = false
     WHERE site_id = $1 AND id = ANY ($2::bigint[])
     RETURNING entity_key`,
    [site.id, clear],
  );
  const unfrozen = unfrozenRows.map((row) => row.entity_key);

  // Refund recommendations raised by the reversed feedback are no longer wanted.
  const dismissed = await client.query<{ external_payment_id: string }>(
    `UPDATE preemptive_refund_candidates
     SET status = 'dismissed', resolved_at = now()
     WHERE site_id = $1 AND status = 'open' AND trigger_feedback_id = ANY ($2::uuid[])
     RETURNING external_payment_id`,
    [site.id, feedbackIds],
  );

  const entities = lifted.map((row) => ({ entity_type: row.entity_type, entity_key_preview: previewKey(row.entity_key) }));
  const liftedAccounts = lifted.filter((row) => row.entity_type === 'account').map((row) => row.entity_key);
  await enqueueOutboxEvent(client, site, 'poison.lifted', `poison.lifted:${input.feedbackId}`, {
    feedback_id: input.feedbackId,
    reason: input.reason,
    lifted_by: input.liftedBy,
    account_id: input.accountId,
    source_payment_id: input.sourcePaymentId,
    lifted_entities: entities,
    cleared_accounts: liftedAccounts,
    unfrozen_accounts: unfrozen,
    dismissed_refund_recommendations: dismissed.rows.map((row) => row.external_payment_id),
  });
  // The association announced by ring.poisoned is withdrawn: the merchant should
  // drop the ring flag it mirrored locally for these accounts.
  await enqueueOutboxEvent(client, site, 'link.revoked', `link.revoked:ring:${input.feedbackId}`, {
    kind: 'ring_association',
    feedback_id: input.feedbackId,
    reason: input.reason,
    revoked_by: input.liftedBy,
    source_payment_id: input.sourcePaymentId,
    accounts: [...new Set([...liftedAccounts, ...unfrozen])],
    trigger_feedback_ids: feedbackIds,
  });
  return { lifted: lifted.length, unfrozen, events: 2 };
}

/** Whether a feedback event is to be treated as card fraud. */
export function isFraudFeedback(body: Pick<FeedbackBody, 'type' | 'psp_reason_code' | 'is_fraud_reason' | 'fraud_override'>): boolean {
  if (body.fraud_override === true) return true;
  if (body.type === 'service_refund') return false;
  if (body.is_fraud_reason === false) return false;
  const code = body.psp_reason_code?.trim().toLowerCase();
  if (code && SERVICE_DISPUTE_REASON_CODES.has(code)) return false;
  return true;
}

/**
 * Applies one feedback event in a single transaction. All outbox rows of the
 * event are written in that transaction, so a state change and its
 * announcement commit or roll back together.
 */
export async function processFeedback(deps: ServerDeps, site: CachedSite, body: FeedbackBody): Promise<FeedbackResult> {
  const type = body.type;
  const externalPaymentId = body.external_payment_id ?? null;
  const manual = type === 'manual_poison' || type === 'manual_unpoison' || type === 'manual_verify_whale';
  if (manual && !body.account_id) {
    throw new HttpError(400, 'account_id_required', `account_id is required for ${type}`);
  }
  if (!manual && externalPaymentId === null && !body.account_id) {
    throw new HttpError(400, 'payment_or_account_required', 'external_payment_id or account_id is required');
  }
  // PSP events are retried by their sender, so the same event maps to the same
  // key. A manual action is deliberate every time it is taken.
  const idempotencyKey =
    body.idempotency_key ??
    (manual
      ? `${type}:${randomUUID()}`
      : `${type}:${externalPaymentId ?? body.account_id}:${body.alert_source ?? 'psp'}`);
  const isFraud = isFraudFeedback(body);
  const alertSource = body.alert_source ?? (manual ? 'operator' : 'psp');
  const actor = body.operator ? `operator:${body.operator}` : manual ? 'operator' : `system:${type}`;

  const outcome = await applyFeedback(deps, site, body, {
    type,
    externalPaymentId,
    idempotencyKey,
    isFraud,
    alertSource,
    actor,
  });
  // Poison, freezes and maturity may have changed for a whole ring.
  if (!outcome.duplicate) deps.decisionContexts.clear();
  return outcome;
}

interface PreparedFeedback {
  type: FeedbackType;
  externalPaymentId: string | null;
  idempotencyKey: string;
  isFraud: boolean;
  alertSource: string;
  actor: string;
}

function applyFeedback(
  deps: ServerDeps,
  site: CachedSite,
  body: FeedbackBody,
  prepared: PreparedFeedback,
): Promise<FeedbackResult> {
  const { type, externalPaymentId, idempotencyKey, isFraud, alertSource, actor } = prepared;
  return withTransaction(deps.pool, async (client) => {
    await lockOutboxForSite(client, site.id);

    const payment = externalPaymentId !== null ? await loadPaymentContext(client, site.id, externalPaymentId) : null;
    const accountId = body.account_id ?? payment?.account_id ?? null;

    const inserted = await client.query<{ id: string }>(
      `INSERT INTO feedback_events
           (site_id, idempotency_key, feedback_type, alert_source, external_payment_id, account_id,
            psp_reason_code, is_fraud_reason, amount_cents, currency, payload)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb)
       ON CONFLICT (site_id, idempotency_key) DO NOTHING
       RETURNING id`,
      [
        site.id,
        idempotencyKey,
        type,
        alertSource,
        externalPaymentId,
        accountId,
        body.psp_reason_code ?? null,
        isFraud,
        body.amount_cents ?? null,
        body.currency ? body.currency.toUpperCase() : null,
        JSON.stringify({ ...(body.payload ?? {}), ...(body.note ? { note: body.note } : {}) }),
      ],
    );
    const result: FeedbackResult = {
      ok: true,
      feedback_id: inserted.rows[0]?.id ?? null,
      duplicate: inserted.rows.length === 0,
      type,
      account_id: accountId,
      is_fraud: isFraud,
      poisoned_entities: [],
      frozen_accounts: [],
      review_required_accounts: [],
      preemptive_refunds: [],
      lifted_poison_records: 0,
      unfrozen_accounts: [],
      outbox_events: 0,
    };
    if (result.duplicate || result.feedback_id === null) return result;
    const feedbackId = result.feedback_id;

    const markPayment = async (attemptStatus: string | null, disputed: boolean | null, refunded: boolean | null) => {
      if (externalPaymentId === null) return;
      if (attemptStatus !== null) {
        await client.query(
          `UPDATE payment_attempts SET status = $3
           WHERE site_id = $1 AND external_payment_id = $2 AND status IN ('succeeded', 'disputed', 'refunded')`,
          [site.id, externalPaymentId, attemptStatus],
        );
      }
      await client.query(
        `UPDATE payment_evidence
         SET disputed = COALESCE($3, disputed), refunded = COALESCE($4, refunded)
         WHERE site_id = $1 AND external_payment_id = $2`,
        [site.id, externalPaymentId, disputed, refunded],
      );
    };

    const poison = async (category: 'chargeback_fraud' | 'early_fraud_alert' | 'manual') => {
      if (accountId === null) return;
      const outcome = await applyFraudPoison(client, site, {
        feedbackId,
        accountId,
        payment,
        sourcePaymentId: externalPaymentId,
        category,
        pspReasonCode: body.psp_reason_code ?? null,
      });
      result.poisoned_entities = outcome.poisoned;
      result.frozen_accounts = outcome.frozen;
      result.review_required_accounts = outcome.reviewRequired;
      result.preemptive_refunds = outcome.refunds;
      result.outbox_events += outcome.events;
    };

    switch (type) {
      case 'dispute_opened':
        // The payment is disputed either way; only fraud disputes poison.
        await markPayment('disputed', true, null);
        if (isFraud) await poison('chargeback_fraud');
        break;
      case 'early_fraud_alert':
        await markPayment('disputed', true, null);
        if (isFraud) await poison('early_fraud_alert');
        break;
      case 'fraud_refund':
        await markPayment('refunded', null, true);
        if (isFraud) await poison('early_fraud_alert');
        break;
      case 'service_refund':
        await markPayment('refunded', null, true);
        break;
      case 'dispute_lost':
        break;
      case 'dispute_won': {
        await markPayment('succeeded', false, null);
        const outcome = await liftPoison(client, site, {
          feedbackId,
          accountId,
          sourcePaymentId: externalPaymentId,
          reason: 'dispute_won',
          liftedBy: 'system:dispute_won',
        });
        result.lifted_poison_records = outcome.lifted;
        result.unfrozen_accounts = outcome.unfrozen;
        result.outbox_events += outcome.events;
        break;
      }
      case 'manual_poison':
        await poison('manual');
        break;
      case 'manual_unpoison': {
        const outcome = await liftPoison(client, site, {
          feedbackId,
          accountId,
          sourcePaymentId: null,
          reason: 'manual_unpoison',
          liftedBy: actor,
        });
        result.lifted_poison_records = outcome.lifted;
        result.unfrozen_accounts = outcome.unfrozen;
        result.outbox_events += outcome.events;
        break;
      }
      case 'manual_verify_whale': {
        const account = await upsertEntity(client, { siteId: site.id, entityType: 'account', entityKey: accountId! });
        await client.query(
          `UPDATE entities
           SET manual_vip = true,
               verified_good_at = COALESCE(verified_good_at, now()),
               verified_good_reason = COALESCE(verified_good_reason, 'manual_vip'),
               metadata = metadata || jsonb_build_object('verified_by', $3::text)
           WHERE site_id = $1 AND id = $2::bigint`,
          [site.id, account.id, actor],
        );
        break;
      }
    }
    return result;
  });
}

export function registerFeedbackRoutes(app: FastifyInstance, deps: ServerDeps): void {
  app.post<{ Body: FeedbackBody }>(
    '/v1/feedback',
    { schema: { body: feedbackBodySchema } },
    async (request, reply) => {
      const startMs = performance.now();
      const found = requireApiKey(deps, request, 'feedback');
      const auth = found instanceof Promise ? await found : found;
      const result = await processFeedback(deps, auth.site, request.body);
      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return result;
    },
  );
}
