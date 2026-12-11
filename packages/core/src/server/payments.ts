import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import type { PoolClient } from 'pg';
import { releaseIncentiveClaim, settleIncentiveClaim, upsertEntity, upsertEntityLink } from '../db/graph-sql.ts';
import { analyzeEmail } from '../engine/index.ts';
import type { PaymentRail } from '../engine/index.ts';
import type { CachedSite } from './caches.ts';
import { loadSession, requireApiKey } from './context.ts';
import type { ServerDeps } from './context.ts';
import { RAILS, cardSchema, deriveInstrument, isIrreversibleRail } from './instruments.ts';
import type { CardInput } from './instruments.ts';
import { elapsedUs, isValidCookieId, isValidSessionToken, parseTimestampMs, withTransaction } from './util.ts';
import { isIP } from 'node:net';

const LATENCY_HEADER = 'x-doorman-latency-us';

/** Days a payment must have aged, with at least two clean cycles, to count as positive maturity. */
const AGED_CYCLE_DAYS = 45;
const EVIDENCE_RETENTION_DAYS = 540;

export type PaymentAttemptStatus = 'pending' | 'succeeded' | 'failed' | 'canceled';

export interface PaymentAttemptBody {
  idempotency_key?: string;
  status: PaymentAttemptStatus;
  external_payment_id?: string | null;
  external_order_id?: string | null;
  account_id: string;
  decision_id?: string | null;
  event_token?: string | null;
  session_token?: string | null;
  rail: PaymentRail;
  amount_cents: number;
  fee_loss_cents?: number;
  currency?: string;
  decline_code?: string | null;
  card?: CardInput | null;
  psp_account_id?: string | null;
  email?: string | null;
  is_atu?: boolean;
  occurred_at?: string | number | null;
  /** Device context for server-initiated payments that have no session handle. */
  client_ip?: string | null;
  cookie_id?: string | null;
  fp_stable_hw?: string | null;
}

export const paymentAttemptBodySchema = {
  type: 'object',
  required: ['status', 'account_id', 'rail', 'amount_cents'],
  properties: {
    idempotency_key: { type: 'string', minLength: 1, maxLength: 200 },
    status: { type: 'string', enum: ['pending', 'succeeded', 'failed', 'canceled'] },
    external_payment_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    external_order_id: { type: 'string', nullable: true, minLength: 1, maxLength: 200 },
    account_id: { type: 'string', minLength: 1, maxLength: 200 },
    decision_id: { type: 'string', nullable: true, format: 'uuid' },
    event_token: { type: 'string', nullable: true, maxLength: 64 },
    session_token: { type: 'string', nullable: true, maxLength: 64 },
    rail: { type: 'string', enum: RAILS },
    amount_cents: { type: 'integer', minimum: 0 },
    fee_loss_cents: { type: 'integer', minimum: 0 },
    currency: { type: 'string', minLength: 3, maxLength: 3 },
    decline_code: { type: 'string', nullable: true, maxLength: 120 },
    card: cardSchema,
    psp_account_id: { type: 'string', nullable: true, maxLength: 120 },
    email: { type: 'string', nullable: true, maxLength: 320 },
    is_atu: { type: 'boolean' },
    occurred_at: { type: ['string', 'number'], nullable: true },
    client_ip: { type: 'string', nullable: true, maxLength: 64 },
    cookie_id: { type: 'string', nullable: true, maxLength: 64 },
    fp_stable_hw: { type: 'string', nullable: true, maxLength: 64 },
  },
} as const;

export interface PaymentAttemptResult {
  ok: true;
  attempt_id: string;
  status: string;
  /** True when this exact outcome was already recorded; nothing was counted twice. */
  duplicate: boolean;
  instrument: {
    id: string;
    instrument_key: string;
    anchor_class: string;
    verified_good: boolean;
    predecessor_instrument_id: string | null;
    reissue_inherited: boolean;
  } | null;
  account: { verified_good: boolean; verified_good_reason: string | null; manual_vip: boolean };
  claims: { settled: number; released: number };
  velocity: {
    declines_24h: number;
    distinct_declined_cardholders_24h: number;
    card_testing_suspected: boolean;
  };
  evidence_recorded: boolean;
}

interface DeviceContext {
  clientIp: string | null;
  cookieId: string | null;
  fpStableHw: string | null;
}

async function resolveDeviceContext(
  deps: ServerDeps,
  client: PoolClient,
  site: CachedSite,
  body: PaymentAttemptBody,
  decisionExists: boolean,
): Promise<DeviceContext> {
  const token = body.event_token ?? body.session_token ?? null;
  if (token !== null && isValidSessionToken(token)) {
    const session = await loadSession(deps, token, Date.now());
    if (session !== null && session.siteId === site.id) {
      return {
        clientIp: session.clientIp,
        cookieId: session.cookieId,
        fpStableHw: session.taxonomy?.fpStableHw ?? null,
      };
    }
  }
  if (decisionExists && body.decision_id) {
    // The decision already names the session the payment was made from.
    const { rows } = await client.query<{ client_ip: string; cookie_id: string | null; fp_stable_hw: string | null }>(
      `SELECT host(s.client_ip) AS client_ip, s.cookie_id, s.fp_stable_hw
       FROM decisions d
       JOIN browser_sessions s ON s.session_token = d.session_token AND s.site_id = d.site_id
       WHERE d.id = $1::uuid AND d.site_id = $2`,
      [body.decision_id, site.id],
    );
    if (rows[0]) {
      return { clientIp: rows[0].client_ip, cookieId: rows[0].cookie_id, fpStableHw: rows[0].fp_stable_hw };
    }
  }
  return {
    clientIp: typeof body.client_ip === 'string' && isIP(body.client_ip) !== 0 ? body.client_ip : null,
    cookieId: isValidCookieId(body.cookie_id) ? body.cookie_id : null,
    fpStableHw: typeof body.fp_stable_hw === 'string' && body.fp_stable_hw.length > 0 ? body.fp_stable_hw : null,
  };
}

/** Whether a stored attempt may move to the reported status. */
function isForwardTransition(from: string, to: PaymentAttemptStatus): boolean {
  if (from === to) return false;
  if (from === 'pending') return true;
  // A declined intent can still succeed on a later confirmation of the same payment.
  return from === 'failed' && to === 'succeeded';
}

/**
 * Records one payment attempt outcome and everything that follows from it:
 * the instrument and its graph node, card-reissue continuity, settlement or
 * release of incentive claims, positive maturity and the 540-day evidence row.
 * One `READ COMMITTED` transaction; replaying the same outcome changes nothing.
 */
export async function recordPaymentAttempt(
  deps: ServerDeps,
  site: CachedSite,
  body: PaymentAttemptBody,
): Promise<PaymentAttemptResult> {
  const rail = body.rail;
  const status = body.status;
  const externalPaymentId = body.external_payment_id ?? null;
  const idempotencyKey =
    body.idempotency_key ?? (externalPaymentId !== null ? `${rail}:${externalPaymentId}` : `auto:${randomUUID()}`);
  const instrument = deriveInstrument(site.id, rail, body.card, body.account_id, body.psp_account_id);
  const threeDs = body.card?.three_ds_status ?? 'none';
  const occurredAtMs = parseTimestampMs(body.occurred_at) ?? Date.now();
  const occurredAt = new Date(occurredAtMs).toISOString();
  const currency = (body.currency ?? 'USD').toUpperCase();
  const emailInfo = typeof body.email === 'string' && body.email.length > 0 ? analyzeEmail(body.email) : null;
  const emailHash = emailInfo !== null && emailInfo.rawDomain !== '' ? emailInfo.canonicalHash : null;

  const result = await recordPaymentAttemptInTransaction(deps, site, body, {
    rail,
    status,
    externalPaymentId,
    idempotencyKey,
    instrument,
    threeDs,
    occurredAt,
    currency,
    emailHash,
  });
  // Declines, maturity and instruments of this account have changed: the next
  // decision reads them again.
  deps.decisionContexts.invalidateAccount(site.id, body.account_id);
  return result;
}

interface PreparedAttempt {
  rail: PaymentRail;
  status: PaymentAttemptStatus;
  externalPaymentId: string | null;
  idempotencyKey: string;
  instrument: ReturnType<typeof deriveInstrument>;
  threeDs: NonNullable<CardInput['three_ds_status']>;
  occurredAt: string;
  currency: string;
  emailHash: string | null;
}

function recordPaymentAttemptInTransaction(
  deps: ServerDeps,
  site: CachedSite,
  body: PaymentAttemptBody,
  prepared: PreparedAttempt,
): Promise<PaymentAttemptResult> {
  const { rail, status, externalPaymentId, idempotencyKey, instrument, threeDs, occurredAt, currency, emailHash } = prepared;
  return withTransaction(deps.pool, async (client) => {
    // Serialises concurrent reports about one payment (webhook retries, pending vs succeeded races).
    await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [
      `dm-pay:${site.id}:${rail}:${externalPaymentId ?? idempotencyKey}`,
    ]);

    let decisionId: string | null = null;
    if (body.decision_id) {
      const { rows } = await client.query('SELECT 1 FROM decisions WHERE id = $1::uuid AND site_id = $2', [
        body.decision_id,
        site.id,
      ]);
      if (rows.length > 0) decisionId = body.decision_id;
    }
    const device = await resolveDeviceContext(deps, client, site, body, decisionId !== null);

    // -- graph: account, card, e-mail -----------------------------------------
    const account = await upsertEntity(client, { siteId: site.id, entityType: 'account', entityKey: body.account_id });
    if (instrument?.entityType && instrument.entityKey && instrument.linkType) {
      const cardEntity = await upsertEntity(client, {
        siteId: site.id,
        entityType: instrument.entityType,
        entityKey: instrument.entityKey,
      });
      await upsertEntityLink(client, {
        siteId: site.id,
        entityAId: account.id,
        entityBId: cardEntity.id,
        linkType: instrument.linkType,
        confidence: instrument.anchorClass === 'hard' ? 1 : 0.5,
        provenance: { source: 'payment_attempt', external_payment_id: externalPaymentId },
      });
    }
    if (emailHash !== null) {
      const emailEntity = await upsertEntity(client, {
        siteId: site.id,
        entityType: 'canonical_email',
        entityKey: emailHash,
      });
      await upsertEntityLink(client, {
        siteId: site.id,
        entityAId: account.id,
        entityBId: emailEntity.id,
        linkType: 'canonical_email',
        confidence: 1,
        provenance: { source: 'payment_attempt' },
      });
    }

    // -- instrument --------------------------------------------------------------
    let instrumentId: string | null = null;
    let instrumentVerified = false;
    let predecessorId: string | null = null;
    let reissueInherited = false;
    if (instrument !== null) {
      const { rows } = await client.query<{
        id: string;
        verified_good_at: Date | null;
        predecessor_instrument_id: string | null;
      }>(
        `INSERT INTO payment_instruments
             (site_id, rail, instrument_key, anchor_class, psp_account_id, psp_card_fingerprint, card_brand,
              card_last4, card_exp_ym, card_country, funding_type, wallet_type, cardholder_norm_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (site_id, rail, instrument_key) DO UPDATE SET
             last_seen_at = now(),
             card_brand = COALESCE(payment_instruments.card_brand, EXCLUDED.card_brand),
             card_last4 = COALESCE(payment_instruments.card_last4, EXCLUDED.card_last4),
             card_exp_ym = COALESCE(EXCLUDED.card_exp_ym, payment_instruments.card_exp_ym),
             card_country = COALESCE(payment_instruments.card_country, EXCLUDED.card_country),
             cardholder_norm_hash = COALESCE(payment_instruments.cardholder_norm_hash, EXCLUDED.cardholder_norm_hash)
         RETURNING id, verified_good_at, predecessor_instrument_id`,
        [
          site.id,
          rail,
          instrument.instrumentKey,
          instrument.anchorClass,
          instrument.pspAccountId,
          instrument.pspCardFingerprint,
          instrument.brand,
          instrument.last4,
          instrument.expYm,
          instrument.country,
          instrument.funding,
          instrument.walletType,
          instrument.cardholderHash,
        ],
      );
      const stored = rows[0]!;
      instrumentId = stored.id;
      instrumentVerified = stored.verified_good_at !== null;
      predecessorId = stored.predecessor_instrument_id;

      // Card reissue: the same holder, brand and country on a card this account
      // already paid with and that is trusted. The new card inherits that trust
      // only when the paying device is one the account has paid from before.
      const eligible =
        !instrumentVerified &&
        predecessorId === null &&
        instrument.anchorClass !== 'irreversible' &&
        instrument.cardholderHash !== null &&
        instrument.brand !== null &&
        instrument.country !== null;
      if (eligible) {
        const prior = await client.query<{ id: string; device_familiar: boolean }>(
          `SELECT i2.id,
                  EXISTS (
                      SELECT 1 FROM payment_evidence pe
                      WHERE pe.site_id = $1 AND pe.account_id = $6 AND NOT pe.disputed AND NOT pe.refunded
                        AND (pe.cookie_id = $7 OR pe.fp_stable_hw = $8)
                  ) AS device_familiar
           FROM payment_instruments i2
           WHERE i2.site_id = $1 AND i2.cardholder_norm_hash = $2 AND i2.card_brand = $3 AND i2.card_country = $4
             AND i2.verified_good_at IS NOT NULL AND i2.id <> $5::uuid
             AND EXISTS (SELECT 1 FROM payment_attempts pa
                         WHERE pa.site_id = $1 AND pa.instrument_id = i2.id AND pa.account_id = $6
                           AND pa.status = 'succeeded')
           ORDER BY i2.last_seen_at DESC
           LIMIT 1`,
          [
            site.id,
            instrument.cardholderHash,
            instrument.brand,
            instrument.country,
            instrumentId,
            body.account_id,
            device.cookieId,
            device.fpStableHw,
          ],
        );
        const match = prior.rows[0];
        if (match) {
          predecessorId = match.id;
          reissueInherited =
            account.verifiedGoodAt !== null && match.device_familiar && status !== 'failed' && status !== 'canceled';
          await client.query(
            `UPDATE payment_instruments SET
                 predecessor_instrument_id = $2::uuid,
                 verified_good_at = CASE WHEN $3 THEN now() ELSE verified_good_at END,
                 verified_good_reason = CASE WHEN $3 THEN 'card_reissue_inherited' ELSE verified_good_reason END
             WHERE id = $1::uuid`,
            [instrumentId, predecessorId, reissueInherited],
          );
          if (reissueInherited) instrumentVerified = true;
        }
      }
    }

    // -- the attempt row -----------------------------------------------------------
    const existing = await client.query<{ id: string; status: string }>(
      `SELECT id, status FROM payment_attempts
       WHERE site_id = $1
         AND (idempotency_key = $2 OR ($3::text IS NOT NULL AND rail = $4 AND external_payment_id = $3))
       ORDER BY (idempotency_key = $2) DESC
       LIMIT 1
       FOR UPDATE`,
      [site.id, idempotencyKey, externalPaymentId, rail],
    );
    const prior = existing.rows[0];
    let attemptId: string;
    let applied = true;
    if (prior === undefined) {
      const inserted = await client.query<{ id: string }>(
        `INSERT INTO payment_attempts
             (site_id, idempotency_key, external_payment_id, external_order_id, account_id, decision_id,
              instrument_id, rail, amount_cents, fee_loss_cents, currency, status, decline_code, three_ds_status,
              liability_shift, cardholder_norm_hash, card_country, client_ip, cookie_id, fp_stable_hw, is_atu,
              created_at)
         VALUES ($1, $2, $3, $4, $5, $6::uuid, $7::uuid, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                 $18::inet, $19, $20, $21, $22)
         RETURNING id`,
        [
          site.id,
          idempotencyKey,
          externalPaymentId,
          body.external_order_id ?? null,
          body.account_id,
          decisionId,
          instrumentId,
          rail,
          body.amount_cents,
          body.fee_loss_cents ?? 0,
          currency,
          status,
          body.decline_code ?? null,
          threeDs,
          threeDs === 'authenticated',
          instrument?.cardholderHash ?? null,
          instrument?.country ?? null,
          device.clientIp,
          device.cookieId,
          device.fpStableHw,
          body.is_atu === true,
          occurredAt,
        ],
      );
      attemptId = inserted.rows[0]!.id;
    } else {
      attemptId = prior.id;
      applied = isForwardTransition(prior.status, status);
      if (applied) {
        await client.query(
          `UPDATE payment_attempts SET
               status = $2,
               decline_code = COALESCE($3, decline_code),
               three_ds_status = CASE WHEN $4 = 'none' THEN three_ds_status ELSE $4 END,
               liability_shift = liability_shift OR $5,
               instrument_id = COALESCE($6::uuid, instrument_id),
               cardholder_norm_hash = COALESCE($7, cardholder_norm_hash),
               card_country = COALESCE($8, card_country),
               external_order_id = COALESCE($9, external_order_id),
               decision_id = COALESCE($10::uuid, decision_id),
               fee_loss_cents = GREATEST(fee_loss_cents, $11),
               client_ip = COALESCE(client_ip, $12::inet),
               cookie_id = COALESCE(cookie_id, $13),
               fp_stable_hw = COALESCE(fp_stable_hw, $14)
           WHERE id = $1::uuid`,
          [
            attemptId,
            status,
            body.decline_code ?? null,
            threeDs,
            threeDs === 'authenticated',
            instrumentId,
            instrument?.cardholderHash ?? null,
            instrument?.country ?? null,
            body.external_order_id ?? null,
            decisionId,
            body.fee_loss_cents ?? 0,
            device.clientIp,
            device.cookieId,
            device.fpStableHw,
          ],
        );
      }
    }

    // -- consequences of a new terminal outcome ----------------------------------
    let settled = 0;
    let released = 0;
    let evidenceRecorded = false;
    let accountVerified = account.verifiedGoodAt !== null;
    let accountVerifiedReason = account.verifiedGoodReason;
    if (applied && status !== 'pending') {
      const claimIds = new Set<string>();
      if (decisionId !== null) {
        const byDecision = await client.query<{ id: string }>(
          `SELECT id FROM incentive_claims
           WHERE site_id = $1 AND decision_id = $2::uuid AND status = 'pending_settlement'`,
          [site.id, decisionId],
        );
        for (const row of byDecision.rows) claimIds.add(row.id);
      }
      const transition = async (selector: { claimId: string } | { externalOrderId: string }): Promise<number> => {
        const changed =
          status === 'succeeded'
            ? await settleIncentiveClaim(client, { siteId: site.id, ...selector })
            : await releaseIncentiveClaim(client, { siteId: site.id, reason: `payment_${status}`, ...selector });
        return changed.length;
      };
      let changedClaims = 0;
      if (body.external_order_id) changedClaims += await transition({ externalOrderId: body.external_order_id });
      for (const claimId of claimIds) changedClaims += await transition({ claimId });
      if (status === 'succeeded') settled = changedClaims;
      else released = changedClaims;
    }

    if (applied && status === 'succeeded') {
      const irreversible = isIrreversibleRail(rail);
      const authenticated = threeDs === 'authenticated';
      const promoteReason = authenticated ? '3ds2_authenticated' : irreversible ? 'irreversible_rail_history' : null;
      // Positive maturity is granted on evidence: an authenticated 3DS payment, an
      // irreversible rail, or two aged clean cycles — never on a poisoned account.
      const promoted = await client.query<{ verified_good_at: Date | null; verified_good_reason: string | null }>(
        `UPDATE entities e SET
             first_paid_at = LEAST(COALESCE(e.first_paid_at, $3::timestamptz), $3::timestamptz),
             clean_payment_cycles = e.clean_payment_cycles + 1,
             clean_authenticated_ltv_cents = e.clean_authenticated_ltv_cents + $4::bigint,
             clean_irreversible_ltv_cents = e.clean_irreversible_ltv_cents + $5::bigint,
             verified_good_at = COALESCE(e.verified_good_at, CASE WHEN g.reason IS NOT NULL THEN now() END),
             verified_good_reason = COALESCE(e.verified_good_reason, g.reason)
         FROM (
             SELECT CASE
                 WHEN EXISTS (SELECT 1 FROM poison_records p
                              WHERE p.site_id = $1 AND p.entity_id = $2::bigint AND p.active) THEN NULL
                 WHEN $6::text IS NOT NULL THEN $6::text
                 WHEN x.clean_payment_cycles + 1 >= 2
                      AND LEAST(COALESCE(x.first_paid_at, $3::timestamptz), $3::timestamptz)
                          <= now() - make_interval(days => $7)
                      AND NOT EXISTS (SELECT 1 FROM payment_evidence pe
                                      WHERE pe.site_id = $1 AND pe.account_id = $8 AND pe.disputed)
                     THEN 'aged_clean_cycles'
             END AS reason
             FROM entities x WHERE x.id = $2::bigint
         ) g
         WHERE e.site_id = $1 AND e.id = $2::bigint
         RETURNING e.verified_good_at, e.verified_good_reason`,
        [
          site.id,
          account.id,
          occurredAt,
          authenticated ? body.amount_cents : 0,
          irreversible ? body.amount_cents : 0,
          promoteReason,
          AGED_CYCLE_DAYS,
          body.account_id,
        ],
      );
      accountVerified = promoted.rows[0]?.verified_good_at != null;
      accountVerifiedReason = promoted.rows[0]?.verified_good_reason ?? accountVerifiedReason;

      if (instrumentId !== null && !instrumentVerified) {
        const verified = await client.query<{ verified: boolean }>(
          `UPDATE payment_instruments i SET
               verified_good_at = now(),
               verified_good_reason = COALESCE($2::text, 'aged_clean_cycles')
           WHERE i.id = $1::uuid AND i.verified_good_at IS NULL
             AND ($2::text IS NOT NULL OR (
                 SELECT count(*) >= 2 AND min(pa.created_at) <= now() - make_interval(days => $3)
                 FROM payment_attempts pa
                 WHERE pa.instrument_id = i.id AND pa.status = 'succeeded'))
           RETURNING true AS verified`,
          [instrumentId, promoteReason, AGED_CYCLE_DAYS],
        );
        if (verified.rows.length > 0) instrumentVerified = true;
      }

      const evidence = await client.query(
        `INSERT INTO payment_evidence
             (site_id, external_payment_id, rail, account_id, amount_cents, currency, succeeded_at, client_ip,
              cookie_id, fp_stable_hw, canonical_email, cardholder_norm_hash, psp_card_fingerprint,
              three_ds_status, retain_until)
         VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8::inet, $9, $10, $11, $12, $13, $14,
                 $7::timestamptz + make_interval(days => $15))
         ON CONFLICT (site_id, external_payment_id) DO NOTHING`,
        [
          site.id,
          externalPaymentId ?? `attempt:${attemptId}`,
          rail,
          body.account_id,
          body.amount_cents,
          currency,
          occurredAt,
          device.clientIp,
          device.cookieId,
          device.fpStableHw,
          emailHash,
          instrument?.cardholderHash ?? null,
          instrument?.pspCardFingerprint ?? null,
          threeDs,
          EVIDENCE_RETENTION_DAYS,
        ],
      );
      evidenceRecorded = (evidence.rowCount ?? 0) > 0;
    }

    const velocity = await client.query<{ declines: number; names: number }>(
      `SELECT count(*)::integer AS declines, count(DISTINCT cardholder_norm_hash)::integer AS names
       FROM payment_attempts
       WHERE site_id = $1 AND account_id = $2 AND status = 'failed' AND created_at > now() - interval '24 hours'`,
      [site.id, body.account_id],
    );
    const declines = velocity.rows[0]?.declines ?? 0;
    const names = velocity.rows[0]?.names ?? 0;

    return {
      ok: true,
      attempt_id: attemptId,
      status: applied || prior === undefined ? status : prior.status,
      duplicate: prior !== undefined && !applied,
      instrument:
        instrument !== null && instrumentId !== null
          ? {
              id: instrumentId,
              instrument_key: instrument.instrumentKey,
              anchor_class: instrument.anchorClass,
              verified_good: instrumentVerified,
              predecessor_instrument_id: predecessorId,
              reissue_inherited: reissueInherited,
            }
          : null,
      account: {
        verified_good: accountVerified,
        verified_good_reason: accountVerifiedReason,
        manual_vip: account.manualVip,
      },
      claims: { settled, released },
      velocity: {
        declines_24h: declines,
        distinct_declined_cardholders_24h: names,
        card_testing_suspected: declines >= 8 || (declines >= 4 && names >= 2),
      },
      evidence_recorded: evidenceRecorded,
    };
  });
}

export function registerPaymentRoutes(app: FastifyInstance, deps: ServerDeps): void {
  app.post<{ Body: PaymentAttemptBody }>(
    '/v1/payment-attempt',
    { schema: { body: paymentAttemptBodySchema } },
    async (request, reply) => {
      const startMs = performance.now();
      const found = requireApiKey(deps, request, 'payments');
      const auth = found instanceof Promise ? await found : found;
      const result = await recordPaymentAttempt(deps, auth.site, request.body);
      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return result;
    },
  );
}
