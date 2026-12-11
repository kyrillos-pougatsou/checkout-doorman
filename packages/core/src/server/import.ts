import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import { analyzeEmail } from '../engine/index.ts';
import type { PaymentRail } from '../engine/index.ts';
import type { CachedSite } from './caches.ts';
import { requireApiKey } from './context.ts';
import type { ServerDeps } from './context.ts';
import { SERVICE_DISPUTE_REASON_CODES } from './feedback.ts';
import { RAILS, cardSchema, deriveInstrument, isIrreversibleRail } from './instruments.ts';
import type { CardInput, DerivedInstrument } from './instruments.ts';
import { HttpError, elapsedUs, isValidCookieId, parseTimestampMs, withTransaction } from './util.ts';

const LATENCY_HEADER = 'x-doorman-latency-us';
const DAY_MS = 86_400_000;
const EVIDENCE_RETENTION_DAYS = 540;
/** A clean historical payment this old counts as positive maturity on its own. */
const VERIFIED_MIN_AGE_DAYS = 45;
export const IMPORT_MAX_BATCH = 5_000;

export interface HistoricalPayment {
  external_payment_id: string;
  account_id: string;
  rail: PaymentRail;
  amount_cents: number;
  currency?: string;
  succeeded_at: string | number;
  email?: string | null;
  client_ip?: string | null;
  cookie_id?: string | null;
  fp_stable_hw?: string | null;
  card?: CardInput | null;
  psp_account_id?: string | null;
  disputed?: boolean;
  /** False for a service dispute; such a payment is excluded from trust but never poisons. */
  dispute_is_fraud?: boolean;
  dispute_reason_code?: string | null;
  refunded?: boolean;
}

export interface ImportBody {
  payments: HistoricalPayment[];
}

const importBodySchema = {
  type: 'object',
  required: ['payments'],
  properties: {
    payments: {
      type: 'array',
      minItems: 1,
      maxItems: IMPORT_MAX_BATCH,
      items: {
        type: 'object',
        required: ['external_payment_id', 'account_id', 'rail', 'amount_cents', 'succeeded_at'],
        properties: {
          external_payment_id: { type: 'string', minLength: 1, maxLength: 200 },
          account_id: { type: 'string', minLength: 1, maxLength: 200 },
          rail: { type: 'string', enum: RAILS },
          amount_cents: { type: 'integer', minimum: 0 },
          currency: { type: 'string', minLength: 3, maxLength: 3 },
          succeeded_at: { type: ['string', 'number'] },
          email: { type: 'string', nullable: true, maxLength: 320 },
          client_ip: { type: 'string', nullable: true, maxLength: 64 },
          cookie_id: { type: 'string', nullable: true, maxLength: 64 },
          fp_stable_hw: { type: 'string', nullable: true, maxLength: 64 },
          card: cardSchema,
          psp_account_id: { type: 'string', nullable: true, maxLength: 120 },
          disputed: { type: 'boolean' },
          dispute_is_fraud: { type: 'boolean' },
          dispute_reason_code: { type: 'string', nullable: true, maxLength: 120 },
          refunded: { type: 'boolean' },
        },
      },
    },
  },
} as const;

export interface ImportResult {
  ok: true;
  received: number;
  imported: number;
  /** Payments already known from an earlier import or a live report; left untouched. */
  skipped_existing: number;
  evidence_rows: number;
  accounts_verified_good: number;
  instruments_verified_good: number;
  poison_records: number;
}

interface PreparedPayment {
  paymentId: string;
  accountId: string;
  rail: PaymentRail;
  amountCents: number;
  currency: string;
  succeededAtMs: number;
  succeededAt: string;
  emailHash: string | null;
  clientIp: string | null;
  cookieId: string | null;
  fpStableHw: string | null;
  instrument: DerivedInstrument | null;
  threeDs: string;
  disputed: boolean;
  fraudDispute: boolean;
  reasonCode: string | null;
  refunded: boolean;
}

const key = (entityType: string, entityKey: string): string => `${entityType}\u0000${entityKey}`;

/**
 * Seeds the graph, instruments, the evidence ledger and positive maturity from
 * a merchant's payment history, so long-standing customers are recognised from
 * the first live request. Set-based statements in one transaction; importing
 * the same payments again changes nothing.
 */
export async function importHistoricalPayments(
  deps: ServerDeps,
  site: CachedSite,
  body: ImportBody,
): Promise<ImportResult> {
  const nowMs = Date.now();
  const seenIds = new Set<string>();
  const prepared: PreparedPayment[] = [];
  body.payments.forEach((payment, index) => {
    const succeededAtMs = parseTimestampMs(payment.succeeded_at);
    if (succeededAtMs === null || succeededAtMs > nowMs + DAY_MS) {
      throw new HttpError(400, 'invalid_succeeded_at', `payments[${index}].succeeded_at is not a valid past timestamp`);
    }
    if (seenIds.has(payment.external_payment_id)) return;
    seenIds.add(payment.external_payment_id);
    const email = typeof payment.email === 'string' && payment.email.length > 0 ? analyzeEmail(payment.email) : null;
    const disputed = payment.disputed === true;
    const reasonCode = payment.dispute_reason_code?.trim().toLowerCase() ?? null;
    prepared.push({
      paymentId: payment.external_payment_id,
      accountId: payment.account_id,
      rail: payment.rail,
      amountCents: payment.amount_cents,
      currency: (payment.currency ?? 'USD').toUpperCase(),
      succeededAtMs,
      succeededAt: new Date(succeededAtMs).toISOString(),
      emailHash: email !== null && email.rawDomain !== '' ? email.canonicalHash : null,
      clientIp: typeof payment.client_ip === 'string' && isIP(payment.client_ip) !== 0 ? payment.client_ip : null,
      cookieId: isValidCookieId(payment.cookie_id) ? payment.cookie_id : null,
      fpStableHw: payment.fp_stable_hw || null,
      instrument: deriveInstrument(site.id, payment.rail, payment.card, payment.account_id, payment.psp_account_id),
      threeDs: payment.card?.three_ds_status ?? 'none',
      disputed,
      fraudDispute:
        disputed && payment.dispute_is_fraud !== false && !(reasonCode !== null && SERVICE_DISPUTE_REASON_CODES.has(reasonCode)),
      reasonCode,
      refunded: payment.refunded === true,
    });
  });

  const result = await importPrepared(deps, site, body.payments.length, prepared, nowMs);
  if (result.imported > 0) deps.decisionContexts.clear();
  return result;
}

function importPrepared(
  deps: ServerDeps,
  site: CachedSite,
  received: number,
  prepared: PreparedPayment[],
  nowMs: number,
): Promise<ImportResult> {
  return withTransaction(deps.pool, async (client) => {
    // -- attempts first: their insert tells which payments are new ---------------
    // Instruments have to exist before the attempts that reference them.
    const instruments = new Map<string, DerivedInstrument>();
    for (const row of prepared) {
      if (row.instrument) instruments.set(`${row.instrument.rail}\u0000${row.instrument.instrumentKey}`, row.instrument);
    }
    const instrumentIds = new Map<string, string>();
    if (instruments.size > 0) {
      const list = [...instruments.values()];
      const { rows } = await client.query<{ id: string; rail: string; instrument_key: string }>(
        `INSERT INTO payment_instruments
             (site_id, rail, instrument_key, anchor_class, psp_account_id, psp_card_fingerprint, card_brand,
              card_last4, card_exp_ym, card_country, funding_type, wallet_type, cardholder_norm_hash)
         SELECT $1, t.rail, t.instrument_key, t.anchor_class, t.psp_account_id, t.psp_card_fingerprint, t.card_brand,
                t.card_last4, t.card_exp_ym, t.card_country, t.funding_type, t.wallet_type, t.cardholder_norm_hash
         FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[],
                     $10::text[], $11::text[], $12::text[], $13::text[])
              AS t(rail, instrument_key, anchor_class, psp_account_id, psp_card_fingerprint, card_brand, card_last4,
                   card_exp_ym, card_country, funding_type, wallet_type, cardholder_norm_hash)
         ON CONFLICT (site_id, rail, instrument_key) DO UPDATE SET
             cardholder_norm_hash = COALESCE(payment_instruments.cardholder_norm_hash, EXCLUDED.cardholder_norm_hash),
             card_country = COALESCE(payment_instruments.card_country, EXCLUDED.card_country),
             card_brand = COALESCE(payment_instruments.card_brand, EXCLUDED.card_brand)
         RETURNING id, rail, instrument_key`,
        [
          site.id,
          list.map((i) => i.rail),
          list.map((i) => i.instrumentKey),
          list.map((i) => i.anchorClass),
          list.map((i) => i.pspAccountId),
          list.map((i) => i.pspCardFingerprint),
          list.map((i) => i.brand),
          list.map((i) => i.last4),
          list.map((i) => i.expYm),
          list.map((i) => i.country),
          list.map((i) => i.funding),
          list.map((i) => i.walletType),
          list.map((i) => i.cardholderHash),
        ],
      );
      for (const row of rows) instrumentIds.set(`${row.rail}\u0000${row.instrument_key}`, row.id);
    }
    const instrumentIdOf = (row: PreparedPayment): string | null =>
      row.instrument ? (instrumentIds.get(`${row.instrument.rail}\u0000${row.instrument.instrumentKey}`) ?? null) : null;

    const { rows: insertedAttempts } = await client.query<{ external_payment_id: string }>(
      `INSERT INTO payment_attempts
           (site_id, idempotency_key, external_payment_id, account_id, instrument_id, rail, amount_cents, currency,
            status, three_ds_status, liability_shift, cardholder_norm_hash, card_country, client_ip, cookie_id,
            fp_stable_hw, created_at)
       SELECT $1, 'import:' || t.rail || ':' || t.payment_id, t.payment_id, t.account_id, t.instrument_id::uuid,
              t.rail, t.amount_cents, t.currency, t.status, t.three_ds, t.three_ds = 'authenticated',
              t.cardholder_norm_hash, t.card_country, t.client_ip::inet, t.cookie_id, t.fp_stable_hw, t.succeeded_at
       FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::bigint[], $7::text[], $8::text[], $9::text[],
                   $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::timestamptz[])
            AS t(payment_id, account_id, instrument_id, rail, amount_cents, currency, status, three_ds,
                 cardholder_norm_hash, card_country, client_ip, cookie_id, fp_stable_hw, succeeded_at)
       ON CONFLICT DO NOTHING
       RETURNING external_payment_id`,
      [
        site.id,
        prepared.map((r) => r.paymentId),
        prepared.map((r) => r.accountId),
        prepared.map((r) => instrumentIdOf(r)),
        prepared.map((r) => r.rail),
        prepared.map((r) => r.amountCents),
        prepared.map((r) => r.currency),
        prepared.map((r) => (r.disputed ? 'disputed' : r.refunded ? 'refunded' : 'succeeded')),
        prepared.map((r) => r.threeDs),
        prepared.map((r) => r.instrument?.cardholderHash ?? null),
        prepared.map((r) => r.instrument?.country ?? null),
        prepared.map((r) => r.clientIp),
        prepared.map((r) => r.cookieId),
        prepared.map((r) => r.fpStableHw),
        prepared.map((r) => r.succeededAt),
      ],
    );
    const newIds = new Set(insertedAttempts.map((row) => row.external_payment_id));
    const fresh = prepared.filter((row) => newIds.has(row.paymentId));
    const result: ImportResult = {
      ok: true,
      received,
      imported: fresh.length,
      skipped_existing: prepared.length - fresh.length,
      evidence_rows: 0,
      accounts_verified_good: 0,
      instruments_verified_good: 0,
      poison_records: 0,
    };
    if (fresh.length === 0) return result;

    // -- graph nodes ------------------------------------------------------------------
    const firstSeen = new Map<string, { type: string; key: string; first: number; last: number }>();
    const touch = (entityType: string, entityKey: string, ts: number): void => {
      const id = key(entityType, entityKey);
      const seen = firstSeen.get(id);
      if (seen === undefined) firstSeen.set(id, { type: entityType, key: entityKey, first: ts, last: ts });
      else {
        if (ts < seen.first) seen.first = ts;
        if (ts > seen.last) seen.last = ts;
      }
    };
    for (const row of fresh) {
      touch('account', row.accountId, row.succeededAtMs);
      if (row.instrument?.entityType && row.instrument.entityKey) {
        touch(row.instrument.entityType, row.instrument.entityKey, row.succeededAtMs);
      }
      if (row.emailHash) touch('canonical_email', row.emailHash, row.succeededAtMs);
      if (row.cookieId) touch('cookie', row.cookieId, row.succeededAtMs);
    }
    const nodes = [...firstSeen.values()];
    const { rows: entityRows } = await client.query<{ id: string; entity_type: string; entity_key: string }>(
      `INSERT INTO entities (site_id, entity_type, entity_key, first_seen_at, last_seen_at)
       SELECT $1, t.entity_type, t.entity_key, t.first_seen, t.last_seen
       FROM unnest($2::text[], $3::text[], $4::timestamptz[], $5::timestamptz[])
            AS t(entity_type, entity_key, first_seen, last_seen)
       ON CONFLICT (site_id, entity_type, entity_key) DO UPDATE SET
           first_seen_at = LEAST(entities.first_seen_at, EXCLUDED.first_seen_at)
       RETURNING id, entity_type, entity_key`,
      [
        site.id,
        nodes.map((n) => n.type),
        nodes.map((n) => n.key),
        nodes.map((n) => new Date(n.first).toISOString()),
        nodes.map((n) => new Date(n.last).toISOString()),
      ],
    );
    const entityIds = new Map<string, string>();
    for (const row of entityRows) entityIds.set(key(row.entity_type, row.entity_key), String(row.id));

    // -- graph edges ------------------------------------------------------------------
    const edges = new Map<string, { a: string; b: string; type: string; confidence: number; first: number }>();
    const connect = (accountId: string, entityType: string, entityKey: string, linkType: string, confidence: number, ts: number): void => {
      const a = entityIds.get(key('account', accountId));
      const b = entityIds.get(key(entityType, entityKey));
      if (!a || !b) return;
      const id = `${a}\u0000${b}\u0000${linkType}`;
      const seen = edges.get(id);
      if (seen === undefined) edges.set(id, { a, b, type: linkType, confidence, first: ts });
      else if (ts < seen.first) seen.first = ts;
    };
    for (const row of fresh) {
      const instrument = row.instrument;
      if (instrument?.entityType && instrument.entityKey && instrument.linkType) {
        connect(row.accountId, instrument.entityType, instrument.entityKey, instrument.linkType, instrument.anchorClass === 'hard' ? 1 : 0.5, row.succeededAtMs);
      }
      if (row.emailHash) connect(row.accountId, 'canonical_email', row.emailHash, 'canonical_email', 1, row.succeededAtMs);
      if (row.cookieId) connect(row.accountId, 'cookie', row.cookieId, 'cookie', 1, row.succeededAtMs);
    }
    if (edges.size > 0) {
      const list = [...edges.values()];
      await client.query(
        `INSERT INTO entity_links
             (site_id, entity_a_id, entity_b_id, link_class, link_type, confidence, provenance, first_seen_at)
         SELECT $1, LEAST(t.a, t.b), GREATEST(t.a, t.b),
                CASE WHEN t.link_type = 'weak_card_tuple' THEN 'soft' ELSE 'hard' END,
                t.link_type, t.confidence, '{"source": "historical_import"}'::jsonb, t.first_seen
         FROM unnest($2::bigint[], $3::bigint[], $4::text[], $5::numeric[], $6::timestamptz[])
              AS t(a, b, link_type, confidence, first_seen)
         ON CONFLICT (site_id, entity_a_id, entity_b_id, link_type) WHERE revoked_at IS NULL DO NOTHING`,
        [
          site.id,
          list.map((e) => e.a),
          list.map((e) => e.b),
          list.map((e) => e.type),
          list.map((e) => e.confidence),
          list.map((e) => new Date(e.first).toISOString()),
        ],
      );
    }

    // -- evidence ledger: retention counts from the payment, not from the import --------
    const retainable = fresh.filter((row) => row.succeededAtMs + EVIDENCE_RETENTION_DAYS * DAY_MS > nowMs);
    if (retainable.length > 0) {
      const evidence = await client.query(
        `INSERT INTO payment_evidence
             (site_id, external_payment_id, rail, account_id, amount_cents, currency, succeeded_at, client_ip,
              cookie_id, fp_stable_hw, canonical_email, cardholder_norm_hash, psp_card_fingerprint,
              three_ds_status, disputed, refunded, retain_until)
         SELECT $1, t.payment_id, t.rail, t.account_id, t.amount_cents, t.currency, t.succeeded_at,
                t.client_ip::inet, t.cookie_id, t.fp_stable_hw, t.canonical_email, t.cardholder_norm_hash,
                t.psp_card_fingerprint, t.three_ds, t.disputed, t.refunded,
                t.succeeded_at + make_interval(days => $16)
         FROM unnest($2::text[], $3::text[], $4::text[], $5::bigint[], $6::text[], $7::timestamptz[], $8::text[],
                     $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::boolean[],
                     $17::boolean[])
              AS t(payment_id, rail, account_id, amount_cents, currency, succeeded_at, client_ip, cookie_id,
                   fp_stable_hw, canonical_email, cardholder_norm_hash, psp_card_fingerprint, three_ds, disputed,
                   refunded)
         ON CONFLICT (site_id, external_payment_id) DO NOTHING`,
        [
          site.id,
          retainable.map((r) => r.paymentId),
          retainable.map((r) => r.rail),
          retainable.map((r) => r.accountId),
          retainable.map((r) => r.amountCents),
          retainable.map((r) => r.currency),
          retainable.map((r) => r.succeededAt),
          retainable.map((r) => r.clientIp),
          retainable.map((r) => r.cookieId),
          retainable.map((r) => r.fpStableHw),
          retainable.map((r) => r.emailHash),
          retainable.map((r) => r.instrument?.cardholderHash ?? null),
          retainable.map((r) => r.instrument?.pspCardFingerprint ?? null),
          retainable.map((r) => r.threeDs),
          retainable.map((r) => r.disputed),
          EVIDENCE_RETENTION_DAYS,
          retainable.map((r) => r.refunded),
        ],
      );
      result.evidence_rows = evidence.rowCount ?? 0;
    }

    // -- historical fraud disputes poison their hard anchors ------------------------
    const poisonEntity: string[] = [];
    const poisonPayment: string[] = [];
    const poisonReason: (string | null)[] = [];
    for (const row of fresh) {
      if (!row.fraudDispute) continue;
      const targets: (string | undefined)[] = [entityIds.get(key('account', row.accountId))];
      if (row.instrument?.entityType === 'psp_card_fp' && row.instrument.entityKey) {
        targets.push(entityIds.get(key('psp_card_fp', row.instrument.entityKey)));
      }
      if (row.cookieId) targets.push(entityIds.get(key('cookie', row.cookieId)));
      for (const id of targets) {
        if (!id) continue;
        poisonEntity.push(id);
        poisonPayment.push(row.paymentId);
        poisonReason.push(row.reasonCode);
      }
    }
    if (poisonEntity.length > 0) {
      const poison = await client.query(
        `INSERT INTO poison_records (site_id, entity_id, anchor_strength, reason_category, psp_reason_code, source_payment_id)
         SELECT $1, t.entity_id, 'hard', 'chargeback_fraud', t.reason, t.payment_id
         FROM unnest($2::bigint[], $3::text[], $4::text[]) AS t(entity_id, payment_id, reason)
         WHERE NOT EXISTS (SELECT 1 FROM poison_records p
                           WHERE p.site_id = $1 AND p.entity_id = t.entity_id AND p.source_payment_id = t.payment_id)`,
        [site.id, poisonEntity, poisonPayment, poisonReason],
      );
      result.poison_records = poison.rowCount ?? 0;
    }

    // -- positive maturity ---------------------------------------------------------------
    // Trust needs evidence: a clean payment that has aged past the dispute
    // window, an authenticated 3DS payment, or an irreversible rail — and no
    // fraud dispute anywhere in the account's imported history.
    const matureBefore = nowMs - VERIFIED_MIN_AGE_DAYS * DAY_MS;
    interface Totals { first: number; cycles: number; auth: number; irreversible: number; proof: boolean; fraud: boolean }
    const byAccount = new Map<string, Totals>();
    const byInstrument = new Map<string, { proof: boolean; fraud: boolean }>();
    for (const row of fresh) {
      const clean = !row.disputed && !row.refunded;
      const proof = clean && (row.succeededAtMs <= matureBefore || row.threeDs === 'authenticated' || isIrreversibleRail(row.rail));
      const totals = byAccount.get(row.accountId) ?? { first: row.succeededAtMs, cycles: 0, auth: 0, irreversible: 0, proof: false, fraud: false };
      if (row.succeededAtMs < totals.first) totals.first = row.succeededAtMs;
      if (clean) {
        totals.cycles += 1;
        if (row.threeDs === 'authenticated') totals.auth += row.amountCents;
        if (isIrreversibleRail(row.rail)) totals.irreversible += row.amountCents;
      }
      if (proof) totals.proof = true;
      if (row.fraudDispute) totals.fraud = true;
      byAccount.set(row.accountId, totals);
      const instrumentId = instrumentIdOf(row);
      if (instrumentId !== null) {
        const state = byInstrument.get(instrumentId) ?? { proof: false, fraud: false };
        if (proof) state.proof = true;
        if (row.fraudDispute) state.fraud = true;
        byInstrument.set(instrumentId, state);
      }
    }
    const accounts = [...byAccount.entries()];
    const verified = await client.query<{ newly_verified: boolean }>(
      `UPDATE entities e SET
           first_paid_at = LEAST(COALESCE(e.first_paid_at, t.first_paid), t.first_paid),
           clean_payment_cycles = e.clean_payment_cycles + t.cycles,
           clean_authenticated_ltv_cents = e.clean_authenticated_ltv_cents + t.auth_ltv,
           clean_irreversible_ltv_cents = e.clean_irreversible_ltv_cents + t.irreversible_ltv,
           verified_good_at = COALESCE(e.verified_good_at, CASE WHEN g.grant_trust THEN now() END),
           verified_good_reason = COALESCE(e.verified_good_reason, CASE WHEN g.grant_trust THEN 'historical_import' END)
       FROM unnest($2::bigint[], $3::timestamptz[], $4::integer[], $5::bigint[], $6::bigint[], $7::boolean[])
            AS t(id, first_paid, cycles, auth_ltv, irreversible_ltv, eligible)
       CROSS JOIN LATERAL (
           SELECT t.eligible AND NOT EXISTS (
               SELECT 1 FROM poison_records p WHERE p.site_id = $1 AND p.entity_id = t.id AND p.active
           ) AS grant_trust
       ) g
       WHERE e.site_id = $1 AND e.id = t.id
       RETURNING (g.grant_trust AND e.verified_good_reason = 'historical_import') AS newly_verified`,
      [
        site.id,
        accounts.map(([accountId]) => entityIds.get(key('account', accountId)) ?? null),
        accounts.map(([, t]) => new Date(t.first).toISOString()),
        accounts.map(([, t]) => t.cycles),
        accounts.map(([, t]) => t.auth),
        accounts.map(([, t]) => t.irreversible),
        accounts.map(([, t]) => t.proof && !t.fraud),
      ],
    );
    result.accounts_verified_good = verified.rows.filter((row) => row.newly_verified).length;

    const trustedInstruments = [...byInstrument.entries()].filter(([, s]) => s.proof && !s.fraud).map(([id]) => id);
    if (trustedInstruments.length > 0) {
      const promoted = await client.query(
        `UPDATE payment_instruments
         SET verified_good_at = now(), verified_good_reason = 'historical_import'
         WHERE id = ANY ($1::uuid[]) AND verified_good_at IS NULL`,
        [trustedInstruments],
      );
      result.instruments_verified_good = promoted.rowCount ?? 0;
    }
    return result;
  });
}

export function registerImportRoutes(app: FastifyInstance, deps: ServerDeps): void {
  app.post<{ Body: ImportBody }>(
    '/v1/import/historical-payments',
    { schema: { body: importBodySchema }, bodyLimit: 16 * 1024 * 1024 },
    async (request, reply) => {
      const startMs = performance.now();
      const found = requireApiKey(deps, request, 'import');
      const auth = found instanceof Promise ? await found : found;
      const result = await importHistoricalPayments(deps, auth.site, request.body);
      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return result;
    },
  );
}
