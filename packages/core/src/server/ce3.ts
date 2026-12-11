import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import { requireApiKey } from './context.ts';
import type { ServerDeps } from './context.ts';
import { HttpError, elapsedUs } from './util.ts';

const LATENCY_HEADER = 'x-doorman-latency-us';

/** Visa Compelling Evidence 3.0: prior transactions must be this old, relative to the disputed one. */
export const CE3_MIN_AGE_DAYS = 120;
export const CE3_MAX_AGE_DAYS = 365;
export const CE3_REQUIRED_PRIOR_TRANSACTIONS = 2;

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

const EVIDENCE_COLUMNS = `external_payment_id, rail, account_id, amount_cents, currency, succeeded_at,
  host(client_ip) AS client_ip, cookie_id, fp_stable_hw, psp_card_fingerprint, three_ds_status, disputed, refunded`;

type MatchedElement = 'device_id' | 'ip_address' | 'account_id' | 'device_fingerprint';

function describe(row: EvidenceRow): Record<string, unknown> {
  return {
    payment_id: row.external_payment_id,
    rail: row.rail,
    account_id: row.account_id,
    amount_cents: Number(row.amount_cents),
    currency: row.currency,
    succeeded_at: row.succeeded_at.toISOString(),
    client_ip: row.client_ip,
    cookie_id: row.cookie_id,
    fp_stable_hw: row.fp_stable_hw,
    three_ds_status: row.three_ds_status,
  };
}

export function registerCe3Routes(app: FastifyInstance, deps: ServerDeps): void {
  app.get<{ Querystring: { payment_id: string } }>(
    '/v1/ce3-bundle',
    {
      schema: {
        querystring: {
          type: 'object',
          required: ['payment_id'],
          properties: { payment_id: { type: 'string', minLength: 1, maxLength: 200 } },
        },
      },
    },
    async (request, reply) => {
      const startMs = performance.now();
      const found = requireApiKey(deps, request, 'ce3');
      const auth = found instanceof Promise ? await found : found;
      const siteId = auth.site.id;
      const paymentId = request.query.payment_id;

      const disputedRows = await deps.pool.query<EvidenceRow>(
        `SELECT ${EVIDENCE_COLUMNS} FROM payment_evidence WHERE site_id = $1 AND external_payment_id = $2`,
        [siteId, paymentId],
      );
      const disputed = disputedRows.rows[0];
      if (!disputed) {
        throw new HttpError(404, 'payment_not_found', 'no evidence is on record for this payment_id');
      }

      // Prior undisputed, unrefunded payments made 120..365 days before the
      // disputed one from the same device id or the same IP address.
      const priorRows =
        disputed.cookie_id === null && disputed.client_ip === null
          ? { rows: [] as EvidenceRow[] }
          : await deps.pool.query<EvidenceRow>(
              `SELECT ${EVIDENCE_COLUMNS}
               FROM payment_evidence
               WHERE site_id = $1 AND external_payment_id <> $2
                 AND NOT disputed AND NOT refunded
                 AND succeeded_at >= $3::timestamptz - make_interval(days => $6)
                 AND succeeded_at <= $3::timestamptz - make_interval(days => $7)
                 AND (($4::text IS NOT NULL AND cookie_id = $4) OR ($5::inet IS NOT NULL AND client_ip = $5::inet))
               ORDER BY succeeded_at DESC
               LIMIT 50`,
              [
                siteId,
                paymentId,
                disputed.succeeded_at.toISOString(),
                disputed.cookie_id,
                disputed.client_ip,
                CE3_MAX_AGE_DAYS,
                CE3_MIN_AGE_DAYS,
              ],
            );

      const prior = priorRows.rows.map((row) => {
        const matched: MatchedElement[] = [];
        if (disputed.cookie_id !== null && row.cookie_id === disputed.cookie_id) matched.push('device_id');
        if (disputed.client_ip !== null && row.client_ip === disputed.client_ip) matched.push('ip_address');
        if (row.account_id === disputed.account_id) matched.push('account_id');
        if (disputed.fp_stable_hw !== null && row.fp_stable_hw === disputed.fp_stable_hw) matched.push('device_fingerprint');
        // Cookie and hardware fingerprint both describe the device: one core element.
        const deviceMatch = matched.includes('device_id') || matched.includes('device_fingerprint');
        const ipMatch = matched.includes('ip_address');
        const coreElements = (deviceMatch ? 1 : 0) + (ipMatch ? 1 : 0) + (matched.includes('account_id') ? 1 : 0);
        const sameCard =
          row.psp_card_fingerprint !== null && disputed.psp_card_fingerprint !== null
            ? row.psp_card_fingerprint === disputed.psp_card_fingerprint
            : null;
        return {
          ...describe(row),
          days_before_disputed: Math.floor((disputed.succeeded_at.getTime() - row.succeeded_at.getTime()) / 86_400_000),
          matched_elements: matched,
          same_card: sameCard,
          // Two core elements, one of them the device or the IP, on the same card.
          qualifies: coreElements >= 2 && (deviceMatch || ipMatch) && sameCard !== false,
        };
      });
      const qualifying = prior.filter((row) => row.qualifies);

      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return {
        payment_id: paymentId,
        ce3_qualified: qualifying.length >= CE3_REQUIRED_PRIOR_TRANSACTIONS,
        qualifying_transactions: qualifying.length,
        requirements: {
          prior_transactions: CE3_REQUIRED_PRIOR_TRANSACTIONS,
          age_window_days: [CE3_MIN_AGE_DAYS, CE3_MAX_AGE_DAYS],
          undisputed_and_unrefunded: true,
          core_elements: 'two of account id, IP address, device id; at least one of them IP address or device id',
        },
        disputed_payment: { ...describe(disputed), disputed: disputed.disputed, refunded: disputed.refunded },
        prior_transactions: prior,
        generated_at: new Date().toISOString(),
      };
    },
  );
}
