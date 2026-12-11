/**
 * Point-in-time replay and graph ablation harness.
 *
 * A historical timeline is replayed through the real decision engine three
 * times, each time with a different view of the provenance graph:
 *
 *   local_only        no cross-account edges at all
 *   graph_1hop        accounts that directly share an anchor
 *   graph_2hop_typed  the full typed graph (<= 2 hard steps, <= 1 soft step)
 *
 * The replay has two strictly separated phases.
 *
 *   Online phase   walks the timeline in timestamp order. A decision sees only
 *                  what had happened, and only the feedback that had ARRIVED,
 *                  before its own instant. Truncating the timeline at any
 *                  moment therefore cannot change a decision made before it.
 *   Scoring phase  runs afterwards and is the only place where ground-truth
 *                  labels and the eventual fate of each payment are compared
 *                  with what the online phase did.
 *
 * By default the replay is counterfactual: a payment the engine would have
 * stopped never happens, so it leaves no history and its dispute never arrives
 * as a signal. Outcome simulation may use the ground-truth label (a stolen
 * card does not pass 3DS), but only after the decision has been taken.
 */

import * as coreEngine from '../../core/src/engine/index.ts';
import type {
  CanonicalEmailResult,
  DecisionContextInput,
  DecisionEvaluationResult,
  DoormanAction,
  DoormanVerdict,
  HardwareTaxonomyResult,
  HardwareTelemetryInput,
  PaymentRail,
  PreemptiveRefundEvInput,
  PreemptiveRefundEvResult,
  SignalFamily,
} from '../../core/src/engine/types.ts';
import { CausalState, REPLAY_GRAPH_MODES, resolveReplayConfig, toDecisionView } from './causal-state.ts';
import type {
  AttemptOutcome,
  FeedbackStatus,
  ReplayConfig,
  ReplayConfigInput,
  ReplayGraphMode,
  SiblingRelation,
} from './causal-state.ts';
import { FRAUD_ARCHETYPES, isFraudFeedback, isFraudLabel, sortTimeline } from './events.ts';
import type {
  CheckoutAttemptEvent,
  FeedbackType,
  FraudArchetype,
  GroundTruthLabel,
  ReplayCheckoutAction,
  ReplayTimelineEvent,
} from './events.ts';

export * from './events.ts';
export {
  CausalState,
  DEFAULT_REPLAY_CONFIG,
  REPLAY_GRAPH_MODES,
  resolveReplayConfig,
  subnetKeyOf,
  toDecisionView,
} from './causal-state.ts';
export type {
  AttemptOutcome,
  CausalStateDeps,
  DecisionView,
  FeedbackEffect,
  FeedbackStatus,
  Observation,
  PaymentRecord,
  ReplayConfig,
  ReplayConfigInput,
  ReplayEvConfig,
  ReplayGraphMode,
  SiblingCandidate,
  SiblingRelation,
} from './causal-state.ts';

// ---------------------------------------------------------------------------
// Engine binding
// ---------------------------------------------------------------------------

/** The pure functions of the decision engine the replay drives. */
export interface ReplayEngine {
  classifyHardwareTelemetry(input: HardwareTelemetryInput): HardwareTaxonomyResult;
  analyzeEmail(email: string): CanonicalEmailResult;
  decideAction(ctx: DecisionContextInput): DecisionEvaluationResult;
  computePreemptiveRefundEv(input: PreemptiveRefundEvInput): PreemptiveRefundEvResult;
}

/** The production decision engine. */
export const CORE_ENGINE: ReplayEngine = {
  classifyHardwareTelemetry: coreEngine.classifyHardwareTelemetry,
  analyzeEmail: coreEngine.analyzeEmail,
  decideAction: coreEngine.decideAction,
  computePreemptiveRefundEv: coreEngine.computePreemptiveRefundEv,
};

export interface ReplayOptions {
  config?: ReplayConfigInput;
  /** Defaults to the production engine; injectable for experiments. */
  engine?: ReplayEngine;
  /** Free-text dataset name carried into the report. */
  datasetName?: string;
}

// ---------------------------------------------------------------------------
// Online-phase records
// ---------------------------------------------------------------------------

/** What the verdict meant for the card transaction. */
export type ReplayDisposition =
  | 'proceeded'
  | 'step_up_3ds_passed'
  | 'step_up_3ds_failed'
  | 'non_card_rail'
  | 'held_manual_review'
  | 'blocked';

export interface ReplayDecisionRecord {
  seq: number;
  tsMs: number;
  paymentId: string;
  accountId: string;
  action: ReplayCheckoutAction;
  rail: PaymentRail;
  amountCents: number;
  /** Ground truth, copied for scoring; it was not an input of the decision. */
  groundTruthLabel: GroundTruthLabel;
  historicalOutcome: 'succeeded' | 'failed';
  /** Verdict of the payment gate. */
  verdict: DoormanVerdict;
  /** Verdict of the incentive decision, for `promo_apply` / `trial_claim` events. */
  incentiveVerdict: DoormanVerdict | null;
  signalFamilies: SignalFamily[];
  reasonCodes: string[];
  hardPoisonHits: number;
  softPoisonHits: number;
  /** Poison hits that reach this account from OTHER accounts. */
  crossPoisonHits: number;
  /** Accounts whose poison was visible to this decision (including its own). */
  poisonTargets: string[];
  disposition: ReplayDisposition;
  /** Whether a card transaction exists in the replayed world, and whether it succeeded. */
  transactionCreated: boolean;
  succeeded: boolean;
  accountVerifiedGood: boolean;
  instrumentKnownToAccount: boolean;
  instrumentReissueContinuityMatch: boolean;
  isQuarantinedHubDevice: boolean;
  isStaffSession: boolean;
  /** False for warm-up decisions before `measureFromMs`. */
  measured: boolean;
}

export interface PreemptiveRefundRecord {
  tsMs: number;
  triggerFeedbackId: string;
  triggerPaymentId: string;
  paymentId: string;
  accountId: string;
  amountCents: number;
  feeLossCents: number;
  relation: SiblingRelation;
  steps: number;
  linkStrength: 'hard' | 'soft';
  cardholderMismatch: boolean;
  siblingIsVerifiedWhale: boolean;
  pDispute: number;
  recommendation: PreemptiveRefundEvResult['recommendation'];
}

export interface FeedbackLogRecord {
  tsMs: number;
  feedbackId: string;
  paymentId: string;
  accountId: string;
  feedbackType: FeedbackType;
  isFraudReason: boolean;
  status: FeedbackStatus;
}

// ---------------------------------------------------------------------------
// Report types
// ---------------------------------------------------------------------------

export interface CountAndCents {
  count: number;
  cents: number;
}

export interface PreventionByAction {
  /** `BLOCK` / `NON_CARD_RAIL_ONLY` / `HOLD_MANUAL_REVIEW`: no card transaction was created. */
  blockOrNonCardRail: CountAndCents;
  /** `STEP_UP_3DS`: authentication was enforced before capture and the payment did not complete. */
  stepUp3ds: CountAndCents;
  /**
   * `DENY_INCENTIVE` on the incentive decision. Informational and not additive:
   * the purchase stays open at full price, so this alone prevents no dispute.
   */
  denyIncentive: CountAndCents;
}

export interface ArchetypeProtection {
  disputedTx: number;
  disputedCents: number;
  preventedCount: number;
  recallPct: number;
  grossPreventedCents: number;
  byAction: PreventionByAction;
  preemptiveSavesCount: number;
  preemptiveSavesCents: number;
  missedCount: number;
  missedCents: number;
  combinedProtectionPct: number;
}

export interface PrePaymentReport {
  /** Eventually disputed fraud payments stopped or shifted to 3DS before the payment. */
  preventedCount: number;
  recallPct: number;
  grossPreventedCents: number;
  byAction: PreventionByAction;
  byArchetype: Record<FraudArchetype, ArchetypeProtection>;
  /** Historically declined fraud attempts that were stopped before reaching the PSP. */
  fraudDeclinedAttemptsStopped: number;
}

export interface PreemptiveRefundReport {
  /** Fraud payments refunded automatically strictly before their own dispute arrived. */
  preemptiveSavesCount: number;
  preemptiveSavesCents: number;
  /** `saves * (dispute fee + ratio penalty - fee loss) - unneeded refunds * (amount + fee loss)`. */
  netEvSavedCents: number;
  autoRefundsIssued: CountAndCents;
  /** Automatic refunds of fraud-labelled payments that were never going to be disputed. */
  autoRefundsOnUndisputedFraud: CountAndCents;
  /** Automatic refunds of honest payments: pure self-harm. */
  autoRefundsOnLegit: CountAndCents;
  reviewQueued: CountAndCents;
  /** Queued for review early enough (review SLA) to beat the payment's own dispute. Not counted as saves. */
  reviewQueuedInTimeOnDisputedFraud: CountAndCents;
  reviewQueuedOnLegit: CountAndCents;
  /** Candidates the EV rule declined (soft link, whale, or refund dearer than the expected loss). */
  skippedCandidates: number;
}

export interface FalsePositiveAudit {
  /** Payments of `legit_whale` / `legit_rdp_whale` that lost the card rail. Hard target: 0. */
  legitWhalesBlocked: number;
  /** RDP whale accounts linked to a fraud account or hit by its poison. Hard target: 0. */
  legitRdpWhalesFalseMerged: number;
  /** Payments of `legit_antidetect_buyer` that lost the card rail. Hard target: 0. */
  legitAntidetectBuyersCardBlocked: number;
  /**
   * Honest accounts that were worked on from a staff session or from a device
   * shared by five or more accounts, and were hit by another account's poison.
   * Derived from the raw timeline, not from what the engine quarantined.
   * Hard target: 0.
   */
  supportImpersonatedCustomersCrossPoisoned: number;
  /** Whale payments on a reissued card that lost the card rail. Hard target: 0. */
  reissuedWhaleCardsBlocked: number;
  /** `null` when the timeline has no effective `dispute_won`. Hard target: true. */
  disputeWonUnpoisonedCleanly: boolean | null;

  // Supporting detail
  /** Honest accounts that were worked on from a staff session or a shared support-like device. */
  supportTouchedHonestAccounts: number;
  /** Honest accounts hit, at any decision, by the poison of a fraud-labelled account. */
  legitAccountsCrossPoisonedByFraud: number;
  legitMobileSafariFalseMerged: number;
  reissuedWhaleCardsSeen: number;
  reissuedWhaleCardsAllowed: number;
  staffSessionDecisions: number;
  staffSessionDecisionsNotAllowed: number;
  quarantinedHubs: number;
  disputeWon: {
    poisonLifted: number;
    decisionsPoisonedBeforeWin: number;
    decisionsStillPoisonedAfterWin: number;
  };
  /** All honest payments that lost the card rail, whales or not. */
  legitCardBlocked: CountAndCents;
  legitCardBlockedByLabel: Partial<Record<GroundTruthLabel, number>>;
  /** Honest payments sent through 3DS (friction, not a block). */
  legitStepUp3ds: number;
  legitIncentivesDenied: number;
  hardTargetsMet: boolean;
  hardTargetViolations: string[];
}

export interface ReplayModeReport {
  mode: ReplayGraphMode;
  totals: {
    decisions: number;
    measuredDecisions: number;
    fraudAttempts: number;
    legitAttempts: number;
    eventualDisputedFraudTx: number;
    eventualDisputedFraudCents: number;
    feedbackApplied: number;
    feedbackSuppressed: number;
  };
  prePayment: PrePaymentReport;
  preemptive: PreemptiveRefundReport;
  /** (pre-payment prevented + preemptive saves) / eventually disputed fraud payments. */
  combinedOnlineProtectionRatePct: number;
  missed: CountAndCents;
  falsePositiveAudit: FalsePositiveAudit;
  verdictMatrix: Partial<Record<GroundTruthLabel, Partial<Record<DoormanVerdict, number>>>>;
  performance: { elapsedMs: number; decisionsPerSecond: number; avgMicrosPerDecision: number };
}

export interface ReplayComparisonReport {
  generatedBy: string;
  dataset: {
    name: string;
    events: number;
    checkoutAttempts: number;
    feedbackArrivals: number;
    firstTsMs: number | null;
    lastTsMs: number | null;
    attemptsByLabel: Partial<Record<GroundTruthLabel, number>>;
  };
  config: ReplayConfig;
  assumptions: string[];
  modes: Record<ReplayGraphMode, ReplayModeReport>;
  monotonicity: {
    prePaymentRecallPct: Record<ReplayGraphMode, number>;
    combinedProtectionPct: Record<ReplayGraphMode, number>;
    fraudRingPrePaymentRecallPct: Record<ReplayGraphMode, number>;
    fraudRingRecallStrictlyIncreasing: boolean;
    combinedProtectionNonDecreasing: boolean;
  };
  hardTargetsMet: boolean;
}

export interface ReplayRunResult {
  mode: ReplayGraphMode;
  config: ReplayConfig;
  decisions: ReplayDecisionRecord[];
  refunds: PreemptiveRefundRecord[];
  feedbackLog: FeedbackLogRecord[];
  quarantinedHubs: { key: string; entityType: string; quarantinedAtMs: number; accountIds: string[] }[];
  report: ReplayModeReport;
}

export interface ReplayComparisonResult {
  report: ReplayComparisonReport;
  runs: Record<ReplayGraphMode, ReplayRunResult>;
}

// ---------------------------------------------------------------------------
// Online phase
// ---------------------------------------------------------------------------

function gateActionOf(action: ReplayCheckoutAction, amountCents: number): DoormanAction {
  if (action === 'card_save') return 'card_save';
  if (action === 'trial_claim' && amountCents === 0) return 'card_save';
  return 'checkout';
}

function isIncentiveAction(action: ReplayCheckoutAction): action is 'promo_apply' | 'trial_claim' {
  return action === 'promo_apply' || action === 'trial_claim';
}

const INCENTIVE_REFUSALS: ReadonlySet<DoormanVerdict> = new Set<DoormanVerdict>([
  'DENY_INCENTIVE',
  'BLOCK',
  'HOLD_MANUAL_REVIEW',
  'NON_CARD_RAIL_ONLY',
]);

function isIrreversibleRail(rail: PaymentRail): boolean {
  return rail === 'crypto' || rail === 'bank_transfer';
}

/**
 * What the gate verdict does to the historical attempt. This is a model of the
 * world's reaction, applied after the decision:
 *  - `BLOCK` / `HOLD_MANUAL_REVIEW`: nothing is created;
 *  - `NON_CARD_RAIL_ONLY`: a card transaction is not created (an attempt that
 *    was already on an irreversible rail goes through);
 *  - `STEP_UP_3DS`: authentication is enforced before capture. An honest buyer
 *    authenticates. A fraud-labelled payment does not complete unless history
 *    shows it authenticated anyway;
 *  - anything else: the attempt goes the way it historically went.
 */
function dispositionOf(event: CheckoutAttemptEvent, verdict: DoormanVerdict): {
  disposition: ReplayDisposition;
  outcome: Omit<AttemptOutcome, 'incentiveGranted'>;
} {
  const historical = {
    transactionCreated: true,
    succeeded: event.paymentOutcome === 'succeeded',
    threeDsStatus: event.card?.threeDsStatus ?? null,
  };
  const stopped = { transactionCreated: false, succeeded: false, threeDsStatus: null };
  const irreversible = isIrreversibleRail(event.rail);

  switch (verdict) {
    case 'BLOCK':
      return { disposition: 'blocked', outcome: stopped };
    case 'HOLD_MANUAL_REVIEW':
      return { disposition: 'held_manual_review', outcome: stopped };
    case 'NON_CARD_RAIL_ONLY':
      return irreversible
        ? { disposition: 'proceeded', outcome: historical }
        : { disposition: 'non_card_rail', outcome: stopped };
    case 'STEP_UP_3DS': {
      if (irreversible) return { disposition: 'proceeded', outcome: historical };
      if (event.card?.threeDsStatus === 'authenticated') {
        return { disposition: 'step_up_3ds_passed', outcome: historical };
      }
      if (isFraudLabel(event.groundTruthLabel)) {
        return {
          disposition: 'step_up_3ds_failed',
          outcome: { transactionCreated: true, succeeded: false, threeDsStatus: 'failed' },
        };
      }
      return historical.succeeded
        ? {
            disposition: 'step_up_3ds_passed',
            outcome: { transactionCreated: true, succeeded: true, threeDsStatus: 'authenticated' },
          }
        : { disposition: 'step_up_3ds_passed', outcome: historical };
    }
    default:
      return { disposition: 'proceeded', outcome: historical };
  }
}

interface OnlineResult {
  state: CausalState;
  decisions: ReplayDecisionRecord[];
  refunds: PreemptiveRefundRecord[];
  feedbackLog: FeedbackLogRecord[];
  elapsedMs: number;
}

function runOnlinePhase(
  sorted: readonly ReplayTimelineEvent[],
  mode: ReplayGraphMode,
  config: ReplayConfig,
  engine: ReplayEngine,
): OnlineResult {
  const state = new CausalState(mode, config, engine);
  const decisions: ReplayDecisionRecord[] = [];
  const refunds: PreemptiveRefundRecord[] = [];
  const feedbackLog: FeedbackLogRecord[] = [];
  const measureFromMs = config.measureFromMs ?? Number.NEGATIVE_INFINITY;
  const startedAt = performance.now();

  for (const event of sorted) {
    if (event.kind === 'feedback_arrival') {
      const effect = state.applyFeedback(event);
      feedbackLog.push({
        tsMs: event.tsMs,
        feedbackId: event.feedbackId,
        paymentId: event.paymentId,
        accountId: event.accountId,
        feedbackType: event.feedbackType,
        isFraudReason: event.isFraudReason,
        status: effect.status,
      });
      for (const sibling of effect.siblings) {
        const ev = engine.computePreemptiveRefundEv({
          amountCents: sibling.payment.amountCents,
          feeLossCents: sibling.payment.feeLossCents,
          pDispute: sibling.pDispute,
          disputeFeeCents: config.ev.disputeFeeCents,
          ratioPenaltyCents: config.ev.ratioPenaltyCents,
          autoRefundMaxCents: config.ev.autoRefundMaxCents,
          linkStrength: sibling.linkStrength,
          cardholderMismatch: sibling.cardholderMismatch,
          siblingIsVerifiedWhale: sibling.siblingIsVerifiedWhale,
        });
        refunds.push({
          tsMs: event.tsMs,
          triggerFeedbackId: event.feedbackId,
          triggerPaymentId: event.paymentId,
          paymentId: sibling.payment.paymentId,
          accountId: sibling.payment.accountId,
          amountCents: sibling.payment.amountCents,
          feeLossCents: sibling.payment.feeLossCents,
          relation: sibling.relation,
          steps: sibling.steps,
          linkStrength: sibling.linkStrength,
          cardholderMismatch: sibling.cardholderMismatch,
          siblingIsVerifiedWhale: sibling.siblingIsVerifiedWhale,
          pDispute: sibling.pDispute,
          recommendation: ev.recommendation,
        });
        // An automatic refund is executed at once, so the payment can no
        // longer be disputed. In observation mode nothing is executed; the
        // payment is only marked so it is not recommended twice.
        if (ev.recommendation === 'AUTO_PREEMPTIVE_REFUND' && config.counterfactual) {
          state.markRefunded(sibling.payment.paymentId, event.tsMs);
        } else if (ev.recommendation !== 'SKIP') {
          state.markReviewQueued(sibling.payment.paymentId, event.tsMs);
        }
      }
      continue;
    }

    const view = toDecisionView(event);
    const obs = state.observe(view);

    let incentiveVerdict: DoormanVerdict | null = null;
    if (isIncentiveAction(view.action)) {
      incentiveVerdict = engine.decideAction(state.buildContext(obs, view.action)).returnedVerdict;
    }
    const gate = engine.decideAction(state.buildContext(obs, gateActionOf(view.action, view.amountCents)));
    const verdict = gate.returnedVerdict;

    const { disposition, outcome } = dispositionOf(event, verdict);
    const applied: AttemptOutcome = config.counterfactual
      ? { ...outcome, incentiveGranted: incentiveVerdict !== null && !INCENTIVE_REFUSALS.has(incentiveVerdict) }
      : {
          transactionCreated: true,
          succeeded: event.paymentOutcome === 'succeeded',
          threeDsStatus: event.card?.threeDsStatus ?? null,
          incentiveGranted: incentiveVerdict !== null,
        };
    state.recordOutcome(obs, applied);

    const poisonTargets: string[] = [];
    for (const hit of obs.hardPoisonHits) if (hit.targetAccountId) poisonTargets.push(hit.targetAccountId);
    for (const hit of obs.softPoisonHits) if (hit.targetAccountId) poisonTargets.push(hit.targetAccountId);

    decisions.push({
      seq: decisions.length,
      tsMs: event.tsMs,
      paymentId: event.paymentId,
      accountId: event.accountId,
      action: view.action,
      rail: event.rail,
      amountCents: event.amountCents,
      groundTruthLabel: event.groundTruthLabel,
      historicalOutcome: event.paymentOutcome,
      verdict,
      incentiveVerdict,
      signalFamilies: gate.signalFamilies,
      reasonCodes: gate.reasonCodes,
      hardPoisonHits: obs.hardPoisonHits.length,
      softPoisonHits: obs.softPoisonHits.length,
      crossPoisonHits: obs.crossPoisonHitCount,
      poisonTargets,
      disposition,
      transactionCreated: applied.transactionCreated,
      succeeded: applied.succeeded,
      accountVerifiedGood: obs.accountVerifiedGood,
      instrumentKnownToAccount: obs.instrumentKnownToAccount,
      instrumentReissueContinuityMatch: obs.instrumentReissueContinuityMatch,
      isQuarantinedHubDevice: obs.isQuarantinedHubDevice,
      isStaffSession: obs.isStaffSession,
      measured: event.tsMs >= measureFromMs,
    });
  }

  return { state, decisions, refunds, feedbackLog, elapsedMs: performance.now() - startedAt };
}

// ---------------------------------------------------------------------------
// Scoring phase (retrospective by design)
// ---------------------------------------------------------------------------

function pct(numerator: number, denominator: number): number {
  return denominator === 0 ? 0 : Math.round((numerator / denominator) * 1000) / 10;
}

function zero(): CountAndCents {
  return { count: 0, cents: 0 };
}

function add(target: CountAndCents, cents: number): void {
  target.count++;
  target.cents += cents;
}

function emptyByAction(): PreventionByAction {
  return { blockOrNonCardRail: zero(), stepUp3ds: zero(), denyIncentive: zero() };
}

function emptyArchetype(): ArchetypeProtection {
  return {
    disputedTx: 0,
    disputedCents: 0,
    preventedCount: 0,
    recallPct: 0,
    grossPreventedCents: 0,
    byAction: emptyByAction(),
    preemptiveSavesCount: 0,
    preemptiveSavesCents: 0,
    missedCount: 0,
    missedCents: 0,
    combinedProtectionPct: 0,
  };
}

const CARD_STOPPED: ReadonlySet<ReplayDisposition> = new Set<ReplayDisposition>([
  'blocked',
  'non_card_rail',
  'held_manual_review',
]);

/** Ground truth of the raw timeline: what eventually happened to each payment. */
interface TimelineTruth {
  /** Payment id -> arrival of its first fraud feedback. */
  firstFraudFeedbackAtMs: Map<string, number>;
  wonPayments: Set<string>;
  fraudAccounts: Set<string>;
  labelsByAccount: Map<string, Set<GroundTruthLabel>>;
  /** Accounts acted on from a staff session or from a device shared by many accounts. */
  supportTouchedAccounts: Set<string>;
}

/** A cookie seen on this many accounts is treated as a shared (support-like) device when scoring. */
const SHARED_DEVICE_MIN_ACCOUNTS = 5;

function readTimelineTruth(sorted: readonly ReplayTimelineEvent[]): TimelineTruth {
  const truth: TimelineTruth = {
    firstFraudFeedbackAtMs: new Map(),
    wonPayments: new Set(),
    fraudAccounts: new Set(),
    labelsByAccount: new Map(),
    supportTouchedAccounts: new Set(),
  };
  const accountsByCookie = new Map<string, Set<string>>();
  for (const event of sorted) {
    if (event.kind === 'checkout_attempt') {
      let labels = truth.labelsByAccount.get(event.accountId);
      if (labels === undefined) truth.labelsByAccount.set(event.accountId, (labels = new Set()));
      labels.add(event.groundTruthLabel);
      if (isFraudLabel(event.groundTruthLabel)) truth.fraudAccounts.add(event.accountId);
      if (event.sessionRole === 'staff') truth.supportTouchedAccounts.add(event.accountId);
      else if (event.cookieId) {
        let accounts = accountsByCookie.get(event.cookieId);
        if (accounts === undefined) accountsByCookie.set(event.cookieId, (accounts = new Set()));
        accounts.add(event.accountId);
      }
    } else if (isFraudFeedback(event)) {
      if (!truth.firstFraudFeedbackAtMs.has(event.paymentId)) {
        truth.firstFraudFeedbackAtMs.set(event.paymentId, event.tsMs);
      }
    } else if (event.feedbackType === 'dispute_won') {
      truth.wonPayments.add(event.paymentId);
    }
  }
  for (const accounts of accountsByCookie.values()) {
    if (accounts.size < SHARED_DEVICE_MIN_ACCOUNTS) continue;
    for (const accountId of accounts) truth.supportTouchedAccounts.add(accountId);
  }
  return truth;
}

function scoreRun(sorted: readonly ReplayTimelineEvent[], mode: ReplayGraphMode, online: OnlineResult): ReplayModeReport {
  const { state, decisions, refunds, feedbackLog } = online;
  const config = state.config;
  const truth = readTimelineTruth(sorted);
  const measured = decisions.filter((decision) => decision.measured);

  // First refund recommendation per payment.
  const refundByPayment = new Map<string, PreemptiveRefundRecord>();
  for (const refund of refunds) {
    if (refund.recommendation !== 'SKIP' && !refundByPayment.has(refund.paymentId)) {
      refundByPayment.set(refund.paymentId, refund);
    }
  }

  // --- protection on eventually disputed fraud payments ---
  const byArchetype = Object.fromEntries(FRAUD_ARCHETYPES.map((a) => [a, emptyArchetype()])) as Record<
    FraudArchetype,
    ArchetypeProtection
  >;
  const byAction = emptyByAction();
  const missed = zero();
  let disputedTx = 0;
  let disputedCents = 0;
  let preventedCount = 0;
  let grossPreventedCents = 0;
  let savesCount = 0;
  let savesCents = 0;
  let savesNetCents = 0;
  let fraudDeclinedAttemptsStopped = 0;
  const reviewInTime = zero();
  const savedPayments = new Set<string>();

  for (const decision of measured) {
    const label = decision.groundTruthLabel;
    if (!isFraudLabel(label)) continue;
    if (decision.historicalOutcome === 'failed') {
      if (CARD_STOPPED.has(decision.disposition)) fraudDeclinedAttemptsStopped++;
      continue;
    }
    const disputeAtMs = truth.firstFraudFeedbackAtMs.get(decision.paymentId);
    if (disputeAtMs === undefined || truth.wonPayments.has(decision.paymentId)) continue;

    const bucket = byArchetype[label];
    const amount = decision.amountCents;
    disputedTx++;
    disputedCents += amount;
    bucket.disputedTx++;
    bucket.disputedCents += amount;
    if (decision.incentiveVerdict === 'DENY_INCENTIVE') {
      add(byAction.denyIncentive, amount);
      add(bucket.byAction.denyIncentive, amount);
    }

    if (CARD_STOPPED.has(decision.disposition) || decision.disposition === 'step_up_3ds_failed') {
      const key = decision.disposition === 'step_up_3ds_failed' ? 'stepUp3ds' : 'blockOrNonCardRail';
      add(byAction[key], amount);
      add(bucket.byAction[key], amount);
      preventedCount++;
      grossPreventedCents += amount;
      bucket.preventedCount++;
      bucket.grossPreventedCents += amount;
      continue;
    }

    const refund = refundByPayment.get(decision.paymentId);
    if (refund !== undefined && refund.recommendation === 'AUTO_PREEMPTIVE_REFUND' && refund.tsMs < disputeAtMs) {
      savesCount++;
      savesCents += amount;
      savesNetCents += config.ev.disputeFeeCents + config.ev.ratioPenaltyCents - refund.feeLossCents;
      bucket.preemptiveSavesCount++;
      bucket.preemptiveSavesCents += amount;
      savedPayments.add(decision.paymentId);
      continue;
    }
    if (
      refund !== undefined &&
      refund.recommendation === 'REVIEW_PREEMPTIVE_REFUND' &&
      refund.tsMs + config.reviewSlaMs < disputeAtMs
    ) {
      add(reviewInTime, amount);
    }
    add(missed, amount);
    bucket.missedCount++;
    bucket.missedCents += amount;
  }
  for (const bucket of Object.values(byArchetype)) {
    bucket.recallPct = pct(bucket.preventedCount, bucket.disputedTx);
    bucket.combinedProtectionPct = pct(bucket.preventedCount + bucket.preemptiveSavesCount, bucket.disputedTx);
  }

  // --- refund ledger ---
  const labelByPayment = new Map<string, GroundTruthLabel>();
  for (const decision of decisions) labelByPayment.set(decision.paymentId, decision.groundTruthLabel);
  const autoIssued = zero();
  const autoOnUndisputedFraud = zero();
  const autoOnLegit = zero();
  const reviewQueued = zero();
  const reviewOnLegit = zero();
  let unneededRefundCostCents = 0;
  for (const refund of refundByPayment.values()) {
    const label = labelByPayment.get(refund.paymentId);
    const legit = label !== undefined && !isFraudLabel(label);
    if (refund.recommendation === 'AUTO_PREEMPTIVE_REFUND') {
      add(autoIssued, refund.amountCents);
      if (savedPayments.has(refund.paymentId)) continue;
      unneededRefundCostCents += refund.amountCents + refund.feeLossCents;
      add(legit ? autoOnLegit : autoOnUndisputedFraud, refund.amountCents);
    } else {
      add(reviewQueued, refund.amountCents);
      if (legit) add(reviewOnLegit, refund.amountCents);
    }
  }
  const skippedCandidates = refunds.filter((refund) => refund.recommendation === 'SKIP').length;

  // --- false-positive audit ---
  const verdictMatrix: ReplayModeReport['verdictMatrix'] = {};
  const legitCardBlocked = zero();
  const legitCardBlockedByLabel: Partial<Record<GroundTruthLabel, number>> = {};
  let legitWhalesBlocked = 0;
  let legitAntidetectBuyersCardBlocked = 0;
  let legitStepUp3ds = 0;
  let legitIncentivesDenied = 0;
  let reissuedSeen = 0;
  let reissuedAllowed = 0;
  let reissuedBlocked = 0;
  let staffDecisions = 0;
  let staffNotAllowed = 0;
  let fraudAttempts = 0;
  let legitAttempts = 0;
  const crossPoisonedAccounts = new Set<string>();
  const crossPoisonedByFraud = new Set<string>();

  for (const decision of measured) {
    const label = decision.groundTruthLabel;
    const row = (verdictMatrix[label] ??= {});
    row[decision.verdict] = (row[decision.verdict] ?? 0) + 1;
    if (decision.crossPoisonHits > 0) {
      crossPoisonedAccounts.add(decision.accountId);
      if (
        !truth.fraudAccounts.has(decision.accountId) &&
        decision.poisonTargets.some((id) => id !== decision.accountId && truth.fraudAccounts.has(id))
      ) {
        crossPoisonedByFraud.add(decision.accountId);
      }
    }
    if (isFraudLabel(label)) {
      fraudAttempts++;
      continue;
    }
    legitAttempts++;
    const whale = label === 'legit_whale' || label === 'legit_rdp_whale';
    const cardStopped = CARD_STOPPED.has(decision.disposition);
    if (cardStopped) {
      add(legitCardBlocked, decision.amountCents);
      legitCardBlockedByLabel[label] = (legitCardBlockedByLabel[label] ?? 0) + 1;
      if (whale) legitWhalesBlocked++;
      if (label === 'legit_antidetect_buyer') legitAntidetectBuyersCardBlocked++;
    }
    if (decision.verdict === 'STEP_UP_3DS') legitStepUp3ds++;
    if (decision.incentiveVerdict === 'DENY_INCENTIVE') legitIncentivesDenied++;
    if (whale && decision.instrumentReissueContinuityMatch) {
      reissuedSeen++;
      if (decision.verdict === 'ALLOW') reissuedAllowed++;
      if (cardStopped) reissuedBlocked++;
    }
    if (decision.isStaffSession) {
      staffDecisions++;
      if (decision.verdict !== 'ALLOW') staffNotAllowed++;
    }
  }

  const accountsWithLabel = (label: GroundTruthLabel): string[] =>
    [...truth.labelsByAccount].filter(([, labels]) => labels.has(label)).map(([accountId]) => accountId);
  const falseMerged = (label: GroundTruthLabel): number => {
    let count = 0;
    for (const accountId of accountsWithLabel(label)) {
      if (truth.fraudAccounts.has(accountId)) continue;
      let merged = crossPoisonedAccounts.has(accountId);
      if (!merged) {
        for (const linkedId of state.linkedAccounts(accountId).keys()) {
          if (truth.fraudAccounts.has(linkedId)) {
            merged = true;
            break;
          }
        }
      }
      if (merged) count++;
    }
    return count;
  };

  const hubs = state.quarantinedHubs();
  let supportTouchedHonest = 0;
  let supportCrossPoisoned = 0;
  for (const accountId of truth.supportTouchedAccounts) {
    if (truth.fraudAccounts.has(accountId)) continue;
    supportTouchedHonest++;
    if (crossPoisonedAccounts.has(accountId)) supportCrossPoisoned++;
  }

  // dispute_won: once a win leaves an account with no active dispute, that
  // account's poison must be invisible to every decision from the win onwards
  // (until it is poisoned again). A win that leaves another dispute active
  // legitimately keeps the account poisoned and is not held to the rule.
  let poisonLifted = 0;
  let poisonedBeforeWin = 0;
  let stillPoisonedAfterWin = 0;
  const activeDisputes = new Map<string, { payments: Set<string>; sinceMs: number }>();
  for (let i = 0; i < feedbackLog.length; i++) {
    const entry = feedbackLog[i]!;
    if (entry.status === 'poisoned') {
      let active = activeDisputes.get(entry.accountId);
      if (active === undefined || active.payments.size === 0) {
        activeDisputes.set(entry.accountId, (active = { payments: new Set(), sinceMs: entry.tsMs }));
      }
      active.payments.add(entry.paymentId);
      continue;
    }
    if (entry.status !== 'lifted') continue;
    const active = activeDisputes.get(entry.accountId);
    if (active === undefined) continue;
    active.payments.delete(entry.paymentId);
    if (active.payments.size > 0) continue;
    poisonLifted++;
    let repoisonedAtMs = Number.POSITIVE_INFINITY;
    for (let j = i + 1; j < feedbackLog.length; j++) {
      const later = feedbackLog[j]!;
      if (later.accountId === entry.accountId && later.status === 'poisoned') {
        repoisonedAtMs = later.tsMs;
        break;
      }
    }
    for (const decision of decisions) {
      if (!decision.poisonTargets.includes(entry.accountId)) continue;
      if (decision.tsMs >= active.sinceMs && decision.tsMs < entry.tsMs) poisonedBeforeWin++;
      else if (decision.tsMs >= entry.tsMs && decision.tsMs < repoisonedAtMs) stillPoisonedAfterWin++;
    }
  }
  const disputeWonUnpoisonedCleanly = poisonLifted === 0 ? null : stillPoisonedAfterWin === 0;

  const legitRdpWhalesFalseMerged = falseMerged('legit_rdp_whale');
  const violations: string[] = [];
  if (legitWhalesBlocked > 0) violations.push(`legitWhalesBlocked=${legitWhalesBlocked}`);
  if (legitRdpWhalesFalseMerged > 0) violations.push(`legitRdpWhalesFalseMerged=${legitRdpWhalesFalseMerged}`);
  if (legitAntidetectBuyersCardBlocked > 0) {
    violations.push(`legitAntidetectBuyersCardBlocked=${legitAntidetectBuyersCardBlocked}`);
  }
  if (supportCrossPoisoned > 0) violations.push(`supportImpersonatedCustomersCrossPoisoned=${supportCrossPoisoned}`);
  if (reissuedBlocked > 0) violations.push(`reissuedWhaleCardsBlocked=${reissuedBlocked}`);
  if (disputeWonUnpoisonedCleanly === false) violations.push('disputeWonUnpoisonedCleanly=false');

  const feedbackSuppressed = feedbackLog.filter((entry) => entry.status.startsWith('suppressed')).length;
  const elapsedMs = Math.round(online.elapsedMs * 100) / 100;

  return {
    mode,
    totals: {
      decisions: decisions.length,
      measuredDecisions: measured.length,
      fraudAttempts,
      legitAttempts,
      eventualDisputedFraudTx: disputedTx,
      eventualDisputedFraudCents: disputedCents,
      feedbackApplied: feedbackLog.length - feedbackSuppressed,
      feedbackSuppressed,
    },
    prePayment: {
      preventedCount,
      recallPct: pct(preventedCount, disputedTx),
      grossPreventedCents,
      byAction,
      byArchetype,
      fraudDeclinedAttemptsStopped,
    },
    preemptive: {
      preemptiveSavesCount: savesCount,
      preemptiveSavesCents: savesCents,
      netEvSavedCents: savesNetCents - unneededRefundCostCents,
      autoRefundsIssued: autoIssued,
      autoRefundsOnUndisputedFraud: autoOnUndisputedFraud,
      autoRefundsOnLegit: autoOnLegit,
      reviewQueued,
      reviewQueuedInTimeOnDisputedFraud: reviewInTime,
      reviewQueuedOnLegit: reviewOnLegit,
      skippedCandidates,
    },
    combinedOnlineProtectionRatePct: pct(preventedCount + savesCount, disputedTx),
    missed,
    falsePositiveAudit: {
      legitWhalesBlocked,
      legitRdpWhalesFalseMerged,
      legitAntidetectBuyersCardBlocked,
      supportImpersonatedCustomersCrossPoisoned: supportCrossPoisoned,
      reissuedWhaleCardsBlocked: reissuedBlocked,
      disputeWonUnpoisonedCleanly,
      supportTouchedHonestAccounts: supportTouchedHonest,
      legitAccountsCrossPoisonedByFraud: crossPoisonedByFraud.size,
      legitMobileSafariFalseMerged: falseMerged('legit_mobile_safari'),
      reissuedWhaleCardsSeen: reissuedSeen,
      reissuedWhaleCardsAllowed: reissuedAllowed,
      staffSessionDecisions: staffDecisions,
      staffSessionDecisionsNotAllowed: staffNotAllowed,
      quarantinedHubs: hubs.length,
      disputeWon: {
        poisonLifted,
        decisionsPoisonedBeforeWin: poisonedBeforeWin,
        decisionsStillPoisonedAfterWin: stillPoisonedAfterWin,
      },
      legitCardBlocked,
      legitCardBlockedByLabel,
      legitStepUp3ds,
      legitIncentivesDenied,
      hardTargetsMet: violations.length === 0,
      hardTargetViolations: violations,
    },
    verdictMatrix,
    performance: {
      elapsedMs,
      decisionsPerSecond: online.elapsedMs > 0 ? Math.round((decisions.length / online.elapsedMs) * 1000) : 0,
      avgMicrosPerDecision:
        decisions.length > 0 ? Math.round((online.elapsedMs / decisions.length) * 1000 * 10) / 10 : 0,
    },
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/** Replays a timeline under one graph mode. The input is sorted internally and never mutated. */
export function runReplay(
  events: readonly ReplayTimelineEvent[],
  mode: ReplayGraphMode,
  options: ReplayOptions = {},
): ReplayRunResult {
  const config = resolveReplayConfig(options.config);
  const sorted = sortTimeline(events);
  const online = runOnlinePhase(sorted, mode, config, options.engine ?? CORE_ENGINE);
  return {
    mode,
    config,
    decisions: online.decisions,
    refunds: online.refunds,
    feedbackLog: online.feedbackLog,
    quarantinedHubs: online.state.quarantinedHubs(),
    report: scoreRun(sorted, mode, online),
  };
}

const ASSUMPTIONS_COUNTERFACTUAL: readonly string[] = [
  'Every decision sees only events and feedback whose timestamp is not later than its own.',
  'Counterfactual world: a payment stopped pre-payment leaves no history and its dispute never arrives as a signal.',
  'STEP_UP_3DS is enforced before capture: an honest buyer authenticates, a fraud-labelled payment does not complete unless it historically authenticated.',
  'Only automatic preemptive refunds issued strictly before the payment\'s own first fraud feedback count as saves; refunds queued for manual review are reported separately.',
  'DENY_INCENTIVE leaves the purchase open at full price and is not counted as prevention.',
  'Recall denominators are fraud-labelled payments that succeeded historically and received fraud feedback that was not later won.',
];

const ASSUMPTIONS_OBSERVATION: readonly string[] = [
  'Every decision sees only events and feedback whose timestamp is not later than its own.',
  'Observation mode: history is ingested exactly as it happened; verdicts are scored but change nothing.',
  'Only automatic preemptive refund recommendations made strictly before the payment\'s own first fraud feedback count as saves.',
  'DENY_INCENTIVE leaves the purchase open at full price and is not counted as prevention.',
  'Recall denominators are fraud-labelled payments that succeeded historically and received fraud feedback that was not later won.',
];

/** Replays a timeline under all three graph modes and assembles the comparison report. */
export function runReplayComparison(
  events: readonly ReplayTimelineEvent[],
  options: ReplayOptions = {},
): ReplayComparisonResult {
  const sorted = sortTimeline(events);
  const runs = Object.fromEntries(
    REPLAY_GRAPH_MODES.map((mode) => [mode, runReplay(sorted, mode, options)]),
  ) as Record<ReplayGraphMode, ReplayRunResult>;
  const config = runs.local_only.config;

  const attemptsByLabel: Partial<Record<GroundTruthLabel, number>> = {};
  let checkoutAttempts = 0;
  for (const event of sorted) {
    if (event.kind !== 'checkout_attempt') continue;
    checkoutAttempts++;
    attemptsByLabel[event.groundTruthLabel] = (attemptsByLabel[event.groundTruthLabel] ?? 0) + 1;
  }

  const perMode = <T>(read: (report: ReplayModeReport) => T): Record<ReplayGraphMode, T> =>
    Object.fromEntries(REPLAY_GRAPH_MODES.map((mode) => [mode, read(runs[mode].report)])) as Record<
      ReplayGraphMode,
      T
    >;
  const ring = perMode((report) => report.prePayment.byArchetype.fraud_ring.recallPct);
  const combined = perMode((report) => report.combinedOnlineProtectionRatePct);

  const report: ReplayComparisonReport = {
    generatedBy: 'checkout-doorman point-in-time replay',
    dataset: {
      name: options.datasetName ?? 'unnamed',
      events: sorted.length,
      checkoutAttempts,
      feedbackArrivals: sorted.length - checkoutAttempts,
      firstTsMs: sorted.length > 0 ? sorted[0]!.tsMs : null,
      lastTsMs: sorted.length > 0 ? sorted[sorted.length - 1]!.tsMs : null,
      attemptsByLabel,
    },
    config,
    assumptions: [...(config.counterfactual ? ASSUMPTIONS_COUNTERFACTUAL : ASSUMPTIONS_OBSERVATION)],
    modes: perMode((modeReport) => modeReport),
    monotonicity: {
      prePaymentRecallPct: perMode((modeReport) => modeReport.prePayment.recallPct),
      combinedProtectionPct: combined,
      fraudRingPrePaymentRecallPct: ring,
      fraudRingRecallStrictlyIncreasing:
        ring.local_only < ring.graph_1hop && ring.graph_1hop < ring.graph_2hop_typed,
      combinedProtectionNonDecreasing:
        combined.local_only <= combined.graph_1hop && combined.graph_1hop <= combined.graph_2hop_typed,
    },
    hardTargetsMet: REPLAY_GRAPH_MODES.every((mode) => runs[mode].report.falsePositiveAudit.hardTargetsMet),
  };
  return { report, runs };
}

// ---------------------------------------------------------------------------
// Markdown rendering
// ---------------------------------------------------------------------------

function usd(cents: number): string {
  const sign = cents < 0 ? '-' : '';
  return `${sign}$${(Math.abs(cents) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function countUsd(value: CountAndCents): string {
  return `${value.count} (${usd(value.cents)})`;
}

function target(value: number | boolean | null, ok: boolean): string {
  return `${value === null ? 'n/a' : String(value)} ${ok ? '✓' : '✗'}`;
}

/** Renders the comparison as a Markdown document: one column per graph mode. */
export function renderComparisonMarkdown(report: ReplayComparisonReport): string {
  const modes = REPLAY_GRAPH_MODES;
  const lines: string[] = [];
  const row = (label: string, read: (modeReport: ReplayModeReport) => string): void => {
    lines.push(`| ${label} | ${modes.map((mode) => read(report.modes[mode])).join(' | ')} |`);
  };
  const header = (title: string): void => {
    lines.push('', `### ${title}`, '', `| Metric | ${modes.map((mode) => `\`${mode}\``).join(' | ')} |`, '|---|---:|---:|---:|');
  };

  const { dataset } = report;
  const days =
    dataset.firstTsMs !== null && dataset.lastTsMs !== null
      ? Math.round(((dataset.lastTsMs - dataset.firstTsMs) / 86_400_000) * 10) / 10
      : 0;
  lines.push(
    '## Point-in-Time Replay: graph ablation',
    '',
    `Dataset \`${dataset.name}\`: ${dataset.checkoutAttempts} checkout attempts and ${dataset.feedbackArrivals} feedback arrivals over ${days} days; ` +
      `${report.config.counterfactual ? 'counterfactual' : 'observation'} replay.`,
  );

  header('Pre-payment fraud prevention (eventually disputed fraud payments)');
  row('Eventually disputed fraud tx', (m) => `${m.totals.eventualDisputedFraudTx} (${usd(m.totals.eventualDisputedFraudCents)})`);
  row('**Prevented pre-payment**', (m) => `**${m.prePayment.preventedCount}** (${usd(m.prePayment.grossPreventedCents)})`);
  row('**Pre-payment recall**', (m) => `**${m.prePayment.recallPct}%**`);
  row('… via `BLOCK` / `NON_CARD_RAIL_ONLY`', (m) => countUsd(m.prePayment.byAction.blockOrNonCardRail));
  row('… via `STEP_UP_3DS`', (m) => countUsd(m.prePayment.byAction.stepUp3ds));
  row('`DENY_INCENTIVE` on disputed tx (not additive)', (m) => countUsd(m.prePayment.byAction.denyIncentive));
  for (const archetype of FRAUD_ARCHETYPES) {
    row(`\`${archetype}\` recall`, (m) => {
      const a = m.prePayment.byArchetype[archetype];
      return `${a.preventedCount}/${a.disputedTx} (${a.recallPct}%)`;
    });
  }
  row('Declined fraud attempts stopped before the PSP', (m) => String(m.prePayment.fraudDeclinedAttemptsStopped));

  header('Post-payment preemptive refunds (unexploded sibling payments)');
  row('**Saves before own dispute (auto)**', (m) => `**${m.preemptive.preemptiveSavesCount}** (${usd(m.preemptive.preemptiveSavesCents)})`);
  row('Net EV saved', (m) => usd(m.preemptive.netEvSavedCents));
  row('Auto refunds issued', (m) => countUsd(m.preemptive.autoRefundsIssued));
  row('… on fraud that was never disputed', (m) => countUsd(m.preemptive.autoRefundsOnUndisputedFraud));
  row('… on honest payments', (m) => countUsd(m.preemptive.autoRefundsOnLegit));
  row('Queued for manual review', (m) => countUsd(m.preemptive.reviewQueued));
  row('… in time to beat a real dispute (not counted)', (m) => countUsd(m.preemptive.reviewQueuedInTimeOnDisputedFraud));
  for (const archetype of FRAUD_ARCHETYPES) {
    row(`\`${archetype}\` saves`, (m) => {
      const a = m.prePayment.byArchetype[archetype];
      return `${a.preemptiveSavesCount} (${usd(a.preemptiveSavesCents)})`;
    });
  }

  header('Combined online protection');
  row('**Combined protection rate**', (m) => `**${m.combinedOnlineProtectionRatePct}%**`);
  row('Missed disputed fraud tx', (m) => countUsd(m.missed));
  for (const archetype of FRAUD_ARCHETYPES) {
    row(`\`${archetype}\` combined`, (m) => `${m.prePayment.byArchetype[archetype].combinedProtectionPct}%`);
  }

  header('False-positive / revenue self-harm audit');
  row('Legit whales blocked (target 0)', (m) => target(m.falsePositiveAudit.legitWhalesBlocked, m.falsePositiveAudit.legitWhalesBlocked === 0));
  row('RDP whales false-merged (target 0)', (m) => target(m.falsePositiveAudit.legitRdpWhalesFalseMerged, m.falsePositiveAudit.legitRdpWhalesFalseMerged === 0));
  row('Antidetect buyers card-blocked (target 0)', (m) => target(m.falsePositiveAudit.legitAntidetectBuyersCardBlocked, m.falsePositiveAudit.legitAntidetectBuyersCardBlocked === 0));
  row('Support-touched customers cross-poisoned (target 0)', (m) => `${target(m.falsePositiveAudit.supportImpersonatedCustomersCrossPoisoned, m.falsePositiveAudit.supportImpersonatedCustomersCrossPoisoned === 0)} of ${m.falsePositiveAudit.supportTouchedHonestAccounts}`);
  row('Reissued whale cards blocked (target 0)', (m) => target(m.falsePositiveAudit.reissuedWhaleCardsBlocked, m.falsePositiveAudit.reissuedWhaleCardsBlocked === 0));
  row('`dispute_won` un-poisoned cleanly (target true)', (m) => target(m.falsePositiveAudit.disputeWonUnpoisonedCleanly, m.falsePositiveAudit.disputeWonUnpoisonedCleanly !== false));
  row('Reissued whale cards allowed without friction', (m) => `${m.falsePositiveAudit.reissuedWhaleCardsAllowed}/${m.falsePositiveAudit.reissuedWhaleCardsSeen}`);
  row('Honest accounts hit by a fraud account\'s poison', (m) => String(m.falsePositiveAudit.legitAccountsCrossPoisonedByFraud));
  row('Mobile Safari buyers false-merged', (m) => String(m.falsePositiveAudit.legitMobileSafariFalseMerged));
  row('Quarantined hubs', (m) => String(m.falsePositiveAudit.quarantinedHubs));
  row('All honest payments card-blocked', (m) => countUsd(m.falsePositiveAudit.legitCardBlocked));
  row('Honest payments stepped up to 3DS', (m) => String(m.falsePositiveAudit.legitStepUp3ds));
  row('Honest incentives denied', (m) => String(m.falsePositiveAudit.legitIncentivesDenied));
  row('Replay speed', (m) => `${m.performance.avgMicrosPerDecision} µs/decision`);

  lines.push(
    '',
    `Hard targets: ${report.hardTargetsMet ? 'all met' : 'VIOLATED'}` +
      (report.hardTargetsMet
        ? ''
        : ` (${modes.flatMap((mode) => report.modes[mode].falsePositiveAudit.hardTargetViolations.map((v) => `${mode}: ${v}`)).join('; ')})`) +
      `. \`fraud_ring\` pre-payment recall strictly increasing across modes: ${report.monotonicity.fraudRingRecallStrictlyIncreasing ? 'yes' : 'no'}.`,
    '',
    'Assumptions:',
    ...report.assumptions.map((assumption) => `- ${assumption}`),
    '',
  );
  return lines.join('\n');
}
