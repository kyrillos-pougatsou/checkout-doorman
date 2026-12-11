import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import { acquireDurableIncentiveClaim, settleIncentiveClaim } from '../db/graph-sql.ts';
import type { ClaimAnchor } from '../db/graph-sql.ts';
import { analyzeEmail } from '../engine/index.ts';
import type { PaymentRail } from '../engine/index.ts';
import type { CachedSite } from './caches.ts';
import { loadSession, requireApiKey } from './context.ts';
import type { ApiScope, ServerDeps } from './context.ts';
import { processFeedback } from './feedback.ts';
import { RAILS, cardSchema } from './instruments.ts';
import type { CardInput } from './instruments.ts';
import { recordPaymentAttempt } from './payments.ts';
import { HttpError, elapsedUs, isValidSessionToken } from './util.ts';

const LATENCY_HEADER = 'x-doorman-latency-us';

const OUTCOME_TYPES = ['payment_succeeded', 'payment_declined', 'chargeback_received', 'dispute_won', 'promo_claimed'] as const;
type OutcomeType = (typeof OUTCOME_TYPES)[number];

/**
 * One flat event shape for a merchant's existing PSP webhook handler. Every
 * field of the full endpoints is accepted under its own name; the short
 * aliases (`payment_id`, `order_id`, `card_fingerprint`, `reason_code`,
 * `promo_code`) cover the common case in one line.
 */
interface OutcomeBody {
  type: OutcomeType;
  idempotency_key?: string;
  account_id?: string | null;
  payment_id?: string | null;
  external_payment_id?: string | null;
  order_id?: string | null;
  external_order_id?: string | null;
  decision_id?: string | null;
  event_token?: string | null;
  rail?: PaymentRail;
  amount_cents?: number;
  fee_loss_cents?: number;
  currency?: string;
  decline_code?: string | null;
  card_fingerprint?: string | null;
  card?: CardInput | null;
  psp_account_id?: string | null;
  email?: string | null;
  is_atu?: boolean;
  occurred_at?: string | number | null;
  reason_code?: string | null;
  psp_reason_code?: string | null;
  is_fraud_reason?: boolean;
  fraud_override?: boolean;
  alert_source?: 'psp' | 'tc40' | 'ethoca' | 'cdrn' | 'rdr' | 'operator';
  promo_code?: string | null;
  incentive_scope?: string | null;
}

const outcomeBodySchema = {
  type: 'object',
  required: ['type'],
  properties: {
    type: { type: 'string', enum: OUTCOME_TYPES },
    idempotency_key: { type: 'string', minLength: 1, maxLength: 200 },
    account_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    payment_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    external_payment_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    order_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    external_order_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    decision_id: { type: 'string', nullable: true, format: 'uuid' },
    event_token: { type: 'string', nullable: true, maxLength: 64 },
    rail: { type: 'string', enum: RAILS },
    amount_cents: { type: 'integer', minimum: 0 },
    fee_loss_cents: { type: 'integer', minimum: 0 },
    currency: { type: 'string', minLength: 3, maxLength: 3 },
    decline_code: { type: 'string', nullable: true, maxLength: 120 },
    card_fingerprint: { type: 'string', nullable: true, maxLength: 200 },
    card: cardSchema,
    psp_account_id: { type: 'string', nullable: true, maxLength: 120 },
    email: { type: 'string', nullable: true, maxLength: 320 },
    is_atu: { type: 'boolean' },
    occurred_at: { type: ['string', 'number'], nullable: true },
    reason_code: { type: 'string', nullable: true, maxLength: 120 },
    psp_reason_code: { type: 'string', nullable: true, maxLength: 120 },
    is_fraud_reason: { type: 'boolean' },
    fraud_override: { type: 'boolean' },
    alert_source: { type: 'string', enum: ['psp', 'tc40', 'ethoca', 'cdrn', 'rdr', 'operator'] },
    promo_code: { type: 'string', nullable: true, maxLength: 100 },
    incentive_scope: { type: 'string', nullable: true, maxLength: 120 },
  },
} as const;

const SCOPE_OF: Readonly<Record<OutcomeType, ApiScope>> = {
  payment_succeeded: 'payments',
  payment_declined: 'payments',
  chargeback_received: 'feedback',
  dispute_won: 'feedback',
  promo_claimed: 'decide',
};

function required<T>(value: T | null | undefined, field: string, type: string): T {
  if (value === null || value === undefined) {
    throw new HttpError(400, 'missing_field', `${field} is required for ${type}`);
  }
  return value;
}

/** A promo the merchant already granted: recorded as a consumed one-per-human claim. */
async function recordPromoClaimed(deps: ServerDeps, site: CachedSite, body: OutcomeBody): Promise<Record<string, unknown>> {
  const accountId = required(body.account_id, 'account_id', body.type);
  const scope = body.incentive_scope ?? (body.promo_code ? `promo:${body.promo_code}` : 'first_purchase_promo');
  const anchors: ClaimAnchor[] = [];
  if (body.event_token && isValidSessionToken(body.event_token)) {
    const session = await loadSession(deps, body.event_token, Date.now());
    if (session !== null && session.siteId === site.id) {
      if (session.cookieId) anchors.push({ type: 'cookie', key: session.cookieId });
      if (session.fpEntityKey) anchors.push({ type: 'corroborated_fp_hw', key: session.fpEntityKey });
    }
  }
  if (body.email) {
    const email = analyzeEmail(body.email);
    if (email.rawDomain !== '') anchors.push({ type: 'canonical_email', key: email.canonicalHash });
  }
  const claim = await acquireDurableIncentiveClaim(deps.pool, {
    siteId: site.id,
    incentiveScope: scope,
    action: 'promo_apply',
    accountId,
    anchors,
    externalOrderId: body.external_order_id ?? body.order_id ?? undefined,
  });
  if (claim.outcome === 'rejected') {
    return {
      ok: true,
      type: body.type,
      recorded: claim.reason === 'already_settled',
      incentive_scope: scope,
      conflict: claim.reason,
      conflicting_account_id: 'conflict' in claim ? claim.conflict.accountId : null,
    };
  }
  await settleIncentiveClaim(deps.pool, { siteId: site.id, claimId: claim.claim.id });
  return { ok: true, type: body.type, recorded: true, incentive_scope: scope, claim_id: claim.claim.id, conflict: null };
}

export function registerOutcomeRoutes(app: FastifyInstance, deps: ServerDeps): void {
  app.post<{ Body: OutcomeBody }>(
    '/v1/outcomes',
    { schema: { body: outcomeBodySchema } },
    async (request, reply) => {
      const startMs = performance.now();
      const body = request.body;
      const found = requireApiKey(deps, request, SCOPE_OF[body.type]);
      const auth = found instanceof Promise ? await found : found;
      const site = auth.site;
      const paymentId = body.external_payment_id ?? body.payment_id ?? null;
      const orderId = body.external_order_id ?? body.order_id ?? null;
      let result: Record<string, unknown>;

      switch (body.type) {
        case 'payment_succeeded':
        case 'payment_declined': {
          const card: CardInput | null =
            body.card ?? (body.card_fingerprint ? { psp_card_fingerprint: body.card_fingerprint } : null);
          const outcome = await recordPaymentAttempt(deps, site, {
            idempotency_key: body.idempotency_key,
            status: body.type === 'payment_succeeded' ? 'succeeded' : 'failed',
            external_payment_id: paymentId,
            external_order_id: orderId,
            account_id: required(body.account_id, 'account_id', body.type),
            decision_id: body.decision_id ?? null,
            event_token: body.event_token ?? null,
            rail: body.rail ?? 'other',
            amount_cents: body.amount_cents ?? 0,
            fee_loss_cents: body.fee_loss_cents,
            currency: body.currency,
            decline_code: body.decline_code ?? null,
            card,
            psp_account_id: body.psp_account_id ?? null,
            email: body.email ?? null,
            is_atu: body.is_atu,
            occurred_at: body.occurred_at ?? null,
          });
          result = { ...outcome, type: body.type };
          break;
        }
        case 'chargeback_received':
        case 'dispute_won': {
          if (paymentId === null && !body.account_id) {
            throw new HttpError(400, 'missing_field', `payment_id or account_id is required for ${body.type}`);
          }
          const outcome = await processFeedback(deps, site, {
            idempotency_key: body.idempotency_key,
            type: body.type === 'chargeback_received' ? 'dispute_opened' : 'dispute_won',
            alert_source: body.alert_source,
            external_payment_id: paymentId,
            account_id: body.account_id ?? null,
            psp_reason_code: body.psp_reason_code ?? body.reason_code ?? null,
            is_fraud_reason: body.is_fraud_reason,
            fraud_override: body.fraud_override,
            amount_cents: body.amount_cents,
            currency: body.currency,
          });
          result = { ...outcome, type: body.type, feedback_type: outcome.type };
          break;
        }
        case 'promo_claimed':
          result = await recordPromoClaimed(deps, site, body);
          break;
      }
      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return result;
    },
  );
}
