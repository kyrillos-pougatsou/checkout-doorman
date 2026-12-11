/**
 * Replay timeline event schema (NDJSON-compatible) and its parsing helpers.
 *
 * A timeline is a flat list of two event kinds: a checkout attempt (the
 * decision point plus what historically happened to the payment) and the
 * arrival of feedback about an earlier payment. Feedback is stamped with the
 * moment it ARRIVED, never the moment the payment was made; the replay relies
 * on that to stay causal.
 */

import type { DecisionContextInput, HardwareTelemetryInput, PaymentRail } from '../../core/src/engine/types.ts';

export type FraudArchetype =
  | 'fraud_ring'
  | 'fraud_card_tester'
  | 'fraud_antidetect_ring'
  | 'fraud_quiet_first_timer';

export type LegitArchetype =
  | 'legit_regular'
  | 'legit_whale'
  | 'legit_antidetect_buyer'
  | 'legit_rdp_whale'
  | 'legit_mobile_safari';

export type GroundTruthLabel = LegitArchetype | FraudArchetype;

export const FRAUD_ARCHETYPES: readonly FraudArchetype[] = [
  'fraud_ring',
  'fraud_card_tester',
  'fraud_antidetect_ring',
  'fraud_quiet_first_timer',
];

export const LEGIT_ARCHETYPES: readonly LegitArchetype[] = [
  'legit_regular',
  'legit_whale',
  'legit_antidetect_buyer',
  'legit_rdp_whale',
  'legit_mobile_safari',
];

export const GROUND_TRUTH_LABELS: readonly GroundTruthLabel[] = [...LEGIT_ARCHETYPES, ...FRAUD_ARCHETYPES];

export function isFraudLabel(label: GroundTruthLabel): label is FraudArchetype {
  return label.startsWith('fraud_');
}

export type ReplayCheckoutAction = 'checkout' | 'promo_apply' | 'trial_claim' | 'card_save';
export type ThreeDsStatus = 'authenticated' | 'attempted' | 'not_supported' | 'failed' | 'none';
export type FundingType = 'credit' | 'debit' | 'prepaid' | 'virtual' | 'unknown';
export type ReplayIpInfo = NonNullable<DecisionContextInput['ipInfo']>;

export interface ReplayCardInput {
  /** PSP card fingerprint: a hard anchor. */
  pspCardFp?: string;
  /** `brand:last4:exp_ym` style tuple for rails without a fingerprint: a soft anchor. */
  weakTuple?: string;
  brand?: string;
  last4?: string;
  expYm?: string;
  country?: string;
  fundingType?: FundingType;
  cardholderHash?: string;
  /** 3DS result of THIS payment. An outcome: never visible to this payment's own decision. */
  threeDsStatus?: ThreeDsStatus;
}

export interface CheckoutAttemptEvent {
  kind: 'checkout_attempt';
  tsMs: number;
  paymentId: string;
  accountId: string;
  accountCreatedAtMs: number;
  pageOpenedAtMs?: number;
  /** Defaults to `checkout`. */
  action?: ReplayCheckoutAction;
  rail: PaymentRail;
  amountCents: number;
  /** PSP fee that is not returned on refund; estimated from the amount when absent. */
  feeLossCents?: number;
  email?: string;
  cookieId?: string;
  sessionToken?: string;
  sessionRole?: 'customer' | 'staff';
  telemetry?: HardwareTelemetryInput;
  ipInfo?: DecisionContextInput['ipInfo'];
  card?: ReplayCardInput;
  /** Historical outcome. An outcome: never visible to this payment's own decision. */
  paymentOutcome: 'succeeded' | 'failed';
  declineCode?: string;
  /** Ground truth. Used for scoring and outcome simulation only, never as a decision input. */
  groundTruthLabel: GroundTruthLabel;
}

export type FeedbackType = 'dispute_opened' | 'early_fraud_alert' | 'dispute_won' | 'service_dispute';

export interface FeedbackArrivalEvent {
  kind: 'feedback_arrival';
  /** When the feedback reached the merchant, not when the payment was made. */
  tsMs: number;
  feedbackId: string;
  paymentId: string;
  accountId: string;
  feedbackType: FeedbackType;
  reasonCode?: string;
  isFraudReason: boolean;
}

export type ReplayTimelineEvent = CheckoutAttemptEvent | FeedbackArrivalEvent;

/** True when this feedback is a fraud signal that poisons (as opposed to a service dispute or a win). */
export function isFraudFeedback(event: FeedbackArrivalEvent): boolean {
  return (
    (event.feedbackType === 'dispute_opened' || event.feedbackType === 'early_fraud_alert') && event.isFraudReason
  );
}

// ---------------------------------------------------------------------------
// Ordering
// ---------------------------------------------------------------------------

/**
 * Returns a new array ordered for replay: ascending `tsMs`; at the same
 * millisecond feedback is applied before decisions (feedback with
 * `tsMs <= t` is visible to a decision at `t`); otherwise input order is kept.
 */
export function sortTimeline(events: readonly ReplayTimelineEvent[]): ReplayTimelineEvent[] {
  return events
    .map((event, index) => ({ event, index }))
    .sort(
      (a, b) =>
        a.event.tsMs - b.event.tsMs ||
        kindRank(a.event) - kindRank(b.event) ||
        a.index - b.index,
    )
    .map((entry) => entry.event);
}

function kindRank(event: ReplayTimelineEvent): number {
  return event.kind === 'feedback_arrival' ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Validation and NDJSON
// ---------------------------------------------------------------------------

export class ReplayInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReplayInputError';
  }
}

const RAILS: ReadonlySet<string> = new Set(['stripe', 'paddle', 'paypal', 'crypto', 'bank_transfer', 'other']);
const ACTIONS: ReadonlySet<string> = new Set(['checkout', 'promo_apply', 'trial_claim', 'card_save']);
const FEEDBACK_TYPES: ReadonlySet<string> = new Set([
  'dispute_opened',
  'early_fraud_alert',
  'dispute_won',
  'service_dispute',
]);
const LABELS: ReadonlySet<string> = new Set(GROUND_TRUTH_LABELS);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Checks the fields the replay depends on and returns the value typed. */
export function validateTimelineEvent(raw: unknown, where = 'event'): ReplayTimelineEvent {
  if (!isRecord(raw)) throw new ReplayInputError(`${where}: expected a JSON object`);
  const fail = (message: string): never => {
    throw new ReplayInputError(`${where}: ${message}`);
  };
  const text = (field: string): string => {
    const value = raw[field];
    if (typeof value !== 'string' || value.length === 0) return fail(`"${field}" must be a non-empty string`);
    return value;
  };
  const finite = (field: string): number => {
    const value = raw[field];
    if (typeof value !== 'number' || !Number.isFinite(value)) return fail(`"${field}" must be a finite number`);
    return value;
  };

  finite('tsMs');
  text('paymentId');
  text('accountId');
  if (raw.kind === 'checkout_attempt') {
    finite('accountCreatedAtMs');
    if (finite('amountCents') < 0) fail('"amountCents" must not be negative');
    if (!RAILS.has(text('rail'))) fail(`unknown rail "${String(raw.rail)}"`);
    if (raw.action !== undefined && !ACTIONS.has(String(raw.action))) fail(`unknown action "${String(raw.action)}"`);
    if (raw.paymentOutcome !== 'succeeded' && raw.paymentOutcome !== 'failed') {
      fail('"paymentOutcome" must be "succeeded" or "failed"');
    }
    if (!LABELS.has(text('groundTruthLabel'))) fail(`unknown groundTruthLabel "${String(raw.groundTruthLabel)}"`);
    if (raw.card !== undefined && !isRecord(raw.card)) fail('"card" must be an object');
    if (raw.telemetry !== undefined && raw.telemetry !== null) {
      if (!isRecord(raw.telemetry) || typeof raw.telemetry.userAgent !== 'string') {
        fail('"telemetry" must be an object with a string "userAgent"');
      }
    }
    if (raw.ipInfo !== undefined && raw.ipInfo !== null) {
      if (!isRecord(raw.ipInfo) || typeof raw.ipInfo.ip !== 'string') {
        fail('"ipInfo" must be an object with a string "ip"');
      }
    }
    return raw as unknown as CheckoutAttemptEvent;
  }
  if (raw.kind === 'feedback_arrival') {
    text('feedbackId');
    if (!FEEDBACK_TYPES.has(text('feedbackType'))) fail(`unknown feedbackType "${String(raw.feedbackType)}"`);
    if (typeof raw.isFraudReason !== 'boolean') fail('"isFraudReason" must be a boolean');
    return raw as unknown as FeedbackArrivalEvent;
  }
  return fail(`unknown kind "${String(raw.kind)}"`);
}

/** Parses an NDJSON timeline; blank lines are skipped. Does not sort. */
export function parseNdjsonTimeline(text: string): ReplayTimelineEvent[] {
  const events: ReplayTimelineEvent[] = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (line.length === 0) continue;
    let raw: unknown;
    try {
      raw = JSON.parse(line);
    } catch (err) {
      throw new ReplayInputError(`line ${i + 1}: invalid JSON (${(err as Error).message})`);
    }
    events.push(validateTimelineEvent(raw, `line ${i + 1}`));
  }
  return events;
}

export function serializeNdjsonTimeline(events: readonly ReplayTimelineEvent[]): string {
  return events.map((event) => JSON.stringify(event)).join('\n') + '\n';
}
