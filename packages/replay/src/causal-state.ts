/**
 * Point-in-time state for the replay: an in-memory mirror of what the decision
 * service would know at each instant of a historical timeline.
 *
 * Causality is structural here:
 *  - the state is only ever advanced by {@link CausalState.observe},
 *    {@link CausalState.recordOutcome}, {@link CausalState.applyFeedback} and
 *    the refund markers, called by the replay loop in timestamp order;
 *  - a decision is built from a {@link DecisionView}, a projection of the
 *    checkout event that does not contain the payment outcome, its 3DS result
 *    or the ground-truth label;
 *  - ground-truth labels never enter this module at all.
 *
 * The graph mirrors the production provenance graph: accounts are connected
 * through typed anchors. Hard anchors: cookie, same session, canonical e-mail,
 * PSP card fingerprint. Soft anchors: stable hardware fingerprint, weak card
 * tuple, checkout subnet. Distance is counted in account-to-account steps
 * (two accounts sharing an anchor are one step apart).
 */

import type {
  CanonicalEmailResult,
  DecisionContextInput,
  DoormanAction,
  GraphEdgeExplanation,
  HardwareTaxonomyResult,
  HardwareTelemetryInput,
  PaymentRail,
} from '../../core/src/engine/types.ts';
import type {
  CheckoutAttemptEvent,
  FeedbackArrivalEvent,
  FundingType,
  ReplayCheckoutAction,
  ThreeDsStatus,
} from './events.ts';

// ---------------------------------------------------------------------------
// Modes and configuration
// ---------------------------------------------------------------------------

export type ReplayGraphMode = 'local_only' | 'graph_1hop' | 'graph_2hop_typed';

export const REPLAY_GRAPH_MODES: readonly ReplayGraphMode[] = ['local_only', 'graph_1hop', 'graph_2hop_typed'];

const DAY_MS = 86_400_000;

export interface ReplayEvConfig {
  /** Dispute probability of another payment on the very instrument that was just disputed. */
  pDisputeSameInstrument: number;
  /** Dispute probability of another payment on the disputed account, different instrument. */
  pDisputeSameAccount: number;
  /** Dispute probability of a payment on an account one hard step away. */
  pDisputeHardSibling: number;
  /** Dispute probability of a payment on an account two hard steps away. */
  pDisputeHardSibling2: number;
  disputeFeeCents: number;
  /** Modelled cost of one more dispute towards the PSP dispute-ratio programme. */
  ratioPenaltyCents: number;
  autoRefundMaxCents: number;
  /** Non-returned PSP fee estimate when the event carries none: `rate * amount + fixed`. */
  feeLossRate: number;
  feeLossFixedCents: number;
}

export interface ReplayConfig {
  siteId: string;
  /**
   * When true (default) the replay is counterfactual: a payment the engine
   * would have stopped never happens, so it leaves no payment history and its
   * later dispute never arrives as a signal. When false every historical fact
   * is ingested as it happened (shadow-mode observation).
   */
  counterfactual: boolean;
  /** Decisions before this instant only warm the state up and are not scored. */
  measureFromMs: number | null;
  /** Hub quarantine: independent pre-existing accounts on one device before transit is cut. */
  hubQuarantineMinAccounts: number;
  /** An account counts as pre-existing for the hub rule when created this long before the hub saw it. */
  hubPreexistingAgeMs: number;
  /** Fan-out guard per anchor, same bound as the SQL traversal. */
  maxAccountsPerAnchor: number;
  /** Link accounts on the same corroboration-eligible subnet with a soft `checkout_ip` edge. */
  useCheckoutIpSoftAnchor: boolean;
  /**
   * Mailbox domains that are never treated as a "new domain" by the
   * signup-surge counter. Values passed to `resolveReplayConfig` are added to
   * the built-in list of large public mailbox providers.
   */
  establishedEmailDomains: readonly string[];
  mxSurgeWindowMs: number;
  mxNewDomainAgeMs: number;
  /** Silence-based maturity: minimum account age and age of the first clean payment. */
  verifiedGoodMinAgeMs: number;
  verifiedGoodMinCleanPayments: number;
  /** Clean lifetime value from which a verified account is treated as a whale by the refund rule. */
  whaleLtvCents: number;
  siblingLookbackMs: number;
  /** A refund queued for manual review is assumed actionable only after this delay. */
  reviewSlaMs: number;
  manualVipAccounts: readonly string[];
  staffAllowlistedCookies: readonly string[];
  ev: ReplayEvConfig;
}

export const DEFAULT_REPLAY_CONFIG: ReplayConfig = {
  siteId: 'replay-site',
  counterfactual: true,
  measureFromMs: null,
  hubQuarantineMinAccounts: 5,
  hubPreexistingAgeMs: DAY_MS,
  maxAccountsPerAnchor: 256,
  useCheckoutIpSoftAnchor: true,
  establishedEmailDomains: [
    'gmail.com',
    'googlemail.com',
    'outlook.com',
    'hotmail.com',
    'live.com',
    'msn.com',
    'yahoo.com',
    'icloud.com',
    'me.com',
    'proton.me',
    'protonmail.com',
    'fastmail.com',
    'aol.com',
    'gmx.com',
    'mail.com',
    'zoho.com',
  ],
  mxSurgeWindowMs: 7 * DAY_MS,
  mxNewDomainAgeMs: 30 * DAY_MS,
  verifiedGoodMinAgeMs: 45 * DAY_MS,
  verifiedGoodMinCleanPayments: 2,
  whaleLtvCents: 50_000,
  siblingLookbackMs: 120 * DAY_MS,
  reviewSlaMs: 2 * DAY_MS,
  manualVipAccounts: [],
  staffAllowlistedCookies: [],
  ev: {
    pDisputeSameInstrument: 0.85,
    pDisputeSameAccount: 0.5,
    pDisputeHardSibling: 0.2,
    pDisputeHardSibling2: 0.15,
    disputeFeeCents: 1500,
    ratioPenaltyCents: 7500,
    autoRefundMaxCents: 10_000,
    feeLossRate: 0.029,
    feeLossFixedCents: 30,
  },
};

export type ReplayConfigInput = Partial<Omit<ReplayConfig, 'ev'>> & { ev?: Partial<ReplayEvConfig> };

export function resolveReplayConfig(input: ReplayConfigInput = {}): ReplayConfig {
  const { ev, ...rest } = input;
  const defined = Object.fromEntries(Object.entries(rest).filter(([, value]) => value !== undefined));
  const definedEv = Object.fromEntries(Object.entries(ev ?? {}).filter(([, value]) => value !== undefined));
  return {
    ...DEFAULT_REPLAY_CONFIG,
    ...defined,
    // Extends, never replaces, the built-in list of large public mailbox providers.
    establishedEmailDomains: [
      ...new Set(
        [...DEFAULT_REPLAY_CONFIG.establishedEmailDomains, ...(rest.establishedEmailDomains ?? [])].map((domain) =>
          domain.toLowerCase(),
        ),
      ),
    ],
    ev: { ...DEFAULT_REPLAY_CONFIG.ev, ...definedEv },
  };
}

/** The two classifiers of the decision engine the state needs to derive anchors. */
export interface CausalStateDeps {
  classifyHardwareTelemetry(input: HardwareTelemetryInput): HardwareTaxonomyResult;
  analyzeEmail(email: string): CanonicalEmailResult;
}

// ---------------------------------------------------------------------------
// Decision view: what a decision is allowed to see of a checkout event
// ---------------------------------------------------------------------------

export interface DecisionViewCard {
  pspCardFp?: string;
  weakTuple?: string;
  brand?: string;
  last4?: string;
  expYm?: string;
  country?: string;
  fundingType?: FundingType;
  cardholderHash?: string;
}

export interface DecisionView {
  tsMs: number;
  paymentId: string;
  accountId: string;
  accountCreatedAtMs: number;
  pageOpenedAtMs: number | null;
  action: ReplayCheckoutAction;
  rail: PaymentRail;
  amountCents: number;
  feeLossCents: number | null;
  email: string | null;
  cookieId: string | null;
  sessionToken: string | null;
  sessionRole: 'customer' | 'staff';
  telemetry: HardwareTelemetryInput | null;
  ipInfo: NonNullable<DecisionContextInput['ipInfo']> | null;
  card: DecisionViewCard | null;
}

/**
 * Projects a checkout event onto its pre-payment facts. Fields are copied one
 * by one on purpose: `paymentOutcome`, `declineCode`, `card.threeDsStatus` and
 * `groundTruthLabel` are outcomes and must not reach a decision.
 */
export function toDecisionView(event: CheckoutAttemptEvent): DecisionView {
  const card = event.card;
  return {
    tsMs: event.tsMs,
    paymentId: event.paymentId,
    accountId: event.accountId,
    accountCreatedAtMs: event.accountCreatedAtMs,
    pageOpenedAtMs: event.pageOpenedAtMs ?? null,
    action: event.action ?? 'checkout',
    rail: event.rail,
    amountCents: event.amountCents,
    feeLossCents: event.feeLossCents ?? null,
    email: event.email ?? null,
    cookieId: event.cookieId ?? null,
    sessionToken: event.sessionToken ?? null,
    sessionRole: event.sessionRole === 'staff' ? 'staff' : 'customer',
    telemetry: event.telemetry ?? null,
    ipInfo: event.ipInfo ?? null,
    card:
      card === undefined
        ? null
        : {
            pspCardFp: card.pspCardFp,
            weakTuple: card.weakTuple,
            brand: card.brand,
            last4: card.last4,
            expYm: card.expYm,
            country: card.country,
            fundingType: card.fundingType,
            cardholderHash: card.cardholderHash,
          },
  };
}

// ---------------------------------------------------------------------------
// Internal records
// ---------------------------------------------------------------------------

type LinkClass = 'hard' | 'soft';

type AnchorLinkType =
  | 'cookie'
  | 'same_session'
  | 'canonical_email'
  | 'psp_card_fingerprint'
  | 'fp_stable_hw'
  | 'weak_card_tuple'
  | 'checkout_ip';

interface AnchorSpec {
  entityType: string;
  linkClass: LinkClass;
  /** Device-like anchors are the ones the hub-quarantine rule watches. */
  hubCandidate: boolean;
}

const ANCHOR_SPECS: Record<AnchorLinkType, AnchorSpec> = {
  cookie: { entityType: 'cookie', linkClass: 'hard', hubCandidate: true },
  same_session: { entityType: 'session', linkClass: 'hard', hubCandidate: true },
  canonical_email: { entityType: 'canonical_email', linkClass: 'hard', hubCandidate: false },
  psp_card_fingerprint: { entityType: 'psp_card_fp', linkClass: 'hard', hubCandidate: false },
  fp_stable_hw: { entityType: 'fp_stable_hw', linkClass: 'soft', hubCandidate: true },
  weak_card_tuple: { entityType: 'weak_card_tuple', linkClass: 'soft', hubCandidate: false },
  checkout_ip: { entityType: 'ip_subnet', linkClass: 'soft', hubCandidate: false },
};

/** One account <-> anchor edge with its provenance. */
interface EdgeState {
  firstSeenMs: number;
  /**
   * Device contexts (cookie, else fingerprint, else `''`) the edge was observed
   * in. An edge seen only from quarantined hub devices is hub transit.
   */
  contexts: Set<string>;
}

interface AnchorState {
  key: string;
  linkType: AnchorLinkType;
  entityType: string;
  linkClass: LinkClass;
  /** Account id -> the edge to that account. */
  accounts: Map<string, EdgeState>;
  quarantineHub: boolean;
  quarantinedAtMs: number | null;
}

interface PoisonRecord {
  sourcePaymentId: string;
  feedbackId: string;
  category: string;
  arrivedAtMs: number;
  active: boolean;
}

interface InstrumentState {
  key: string;
  brand: string | null;
  country: string | null;
  cardholderHash: string | null;
  irreversible: boolean;
  firstSuccessMs: number | null;
  successCount: number;
  authenticated3ds: boolean;
  lastThreeDsStatus: ThreeDsStatus | null;
}

interface AccountState {
  id: string;
  createdAtMs: number;
  /** Anchor key -> first seen. */
  anchors: Map<string, number>;
  /** Device keys (cookie, fingerprint) this account has been seen on. */
  devices: Set<string>;
  payments: PaymentRecord[];
  declines: { tsMs: number; cardholderHash: string | null }[];
  attemptTimes: number[];
  poison: PoisonRecord[];
  instruments: Map<string, InstrumentState>;
  ipCountries: Map<string, number>;
  /** Incentive scope -> claim status. */
  claims: Map<string, 'settled'>;
}

/** A card transaction that was actually created (in the counterfactual world of this replay). */
export interface PaymentRecord {
  paymentId: string;
  accountId: string;
  tsMs: number;
  amountCents: number;
  feeLossCents: number;
  rail: PaymentRail;
  instrumentKey: string | null;
  cardholderHash: string | null;
  succeeded: boolean;
  threeDsAuthenticated: boolean;
  irreversible: boolean;
  /** Arrival time of the first fraud feedback; stays set after a later win. */
  fraudFeedbackAtMs: number | null;
  wonAtMs: number | null;
  refundedAtMs: number | null;
  reviewQueuedAtMs: number | null;
}

interface NeighborPath {
  accountId: string;
  steps: 1 | 2;
  strength: LinkClass;
  via: AnchorLinkType[];
  entry: AnchorState;
}

/** Everything `observe` learned about one checkout event, consumed by `buildContext` / `recordOutcome`. */
export interface Observation {
  readonly view: DecisionView;
  readonly isStaffSession: boolean;
  readonly taxonomy: HardwareTaxonomyResult | null;
  readonly emailInfo: CanonicalEmailResult | null;
  readonly instrumentKey: string | null;
  readonly instrumentKnownToAccount: boolean;
  readonly instrumentVerifiedGood: boolean;
  readonly instrumentReissueContinuityMatch: boolean;
  readonly accountVerifiedGood: boolean;
  readonly accountCleanLtvCents: number;
  readonly isQuarantinedHubDevice: boolean;
  readonly boundAccountMismatchInSameSession: boolean;
  readonly parallelCheckoutTabsCount1m: number;
  readonly historicalPrimaryCountry: string | null;
  readonly priorThreeDsStatus: ThreeDsStatus | null;
  readonly hardPoisonHits: GraphEdgeExplanation[];
  readonly softPoisonHits: GraphEdgeExplanation[];
  /** Poison hits that come from OTHER accounts (excludes the account's own dispute). */
  readonly crossPoisonHitCount: number;
}

export interface AttemptOutcome {
  /** False when the engine's verdict meant no card transaction was created. */
  transactionCreated: boolean;
  succeeded: boolean;
  threeDsStatus: ThreeDsStatus | null;
  /** For incentive actions: whether the incentive was granted by the decision. */
  incentiveGranted: boolean;
}

export type SiblingRelation = 'same_instrument' | 'same_account' | 'graph_sibling';

export interface SiblingCandidate {
  payment: PaymentRecord;
  relation: SiblingRelation;
  steps: 0 | 1 | 2;
  linkStrength: LinkClass;
  viaLinkTypes: string[];
  cardholderMismatch: boolean;
  siblingIsVerifiedWhale: boolean;
  pDispute: number;
}

export type FeedbackStatus =
  /** Fraud feedback accepted: the account is now poisoned. */
  | 'poisoned'
  /** A second fraud signal about a payment that already poisoned (alert followed by dispute). */
  | 'already_poisoned'
  /** `dispute_won`: the poison raised by this payment was lifted. */
  | 'lifted'
  /** `dispute_won` about a payment that never poisoned. */
  | 'won_without_poison'
  /** Service dispute or non-fraud reason: recorded, never poisons. */
  | 'service_ignored'
  /** The payment does not exist in this replay's world (it was stopped pre-payment, or is unknown). */
  | 'suppressed_no_payment'
  /** The payment was already refunded preemptively, so no dispute can arrive. */
  | 'suppressed_refunded';

export interface FeedbackEffect {
  status: FeedbackStatus;
  /** Undisputed payments that should be evaluated for a preemptive refund. */
  siblings: SiblingCandidate[];
}

const HARD_REACH_BY_MODE: Record<ReplayGraphMode, 0 | 1 | 2> = {
  local_only: 0,
  graph_1hop: 1,
  graph_2hop_typed: 2,
};

const INCENTIVE_SCOPES: Partial<Record<DoormanAction, string>> = {
  promo_apply: 'first_purchase_promo',
  trial_claim: 'trial_default',
};

function isIrreversibleRail(rail: PaymentRail): boolean {
  return rail === 'crypto' || rail === 'bank_transfer';
}

/** `/24` for IPv4, `/48` for IPv6. */
export function subnetKeyOf(ip: string): string {
  if (ip.includes(':')) {
    const [head = '', tail = ''] = ip.split('::');
    const headParts = head.length > 0 ? head.split(':') : [];
    const tailParts = tail.length > 0 ? tail.split(':') : [];
    const missing = ip.includes('::') ? Math.max(0, 8 - headParts.length - tailParts.length) : 0;
    const full = [...headParts, ...new Array<string>(missing).fill('0'), ...tailParts];
    return `${full
      .slice(0, 3)
      .map((part) => part.toLowerCase().replace(/^0+(?=.)/, ''))
      .join(':')}::/48`;
  }
  return `${ip.split('.').slice(0, 3).join('.')}.0/24`;
}

function preview(key: string): string {
  const body = key.slice(key.indexOf(':') + 1);
  return body.length <= 10 ? body : `${body.slice(0, 10)}…`;
}

// ---------------------------------------------------------------------------
// The state
// ---------------------------------------------------------------------------

export class CausalState {
  readonly mode: ReplayGraphMode;
  readonly config: ReplayConfig;

  private readonly deps: CausalStateDeps;
  private readonly reach: 0 | 1 | 2;
  private readonly accounts = new Map<string, AccountState>();
  private readonly anchors = new Map<string, AnchorState>();
  private readonly payments = new Map<string, PaymentRecord>();
  /** Card anchor key -> account id -> cardholder hash used with that card. */
  private readonly cardholdersByCard = new Map<string, Map<string, string>>();
  /** Raw mailbox domain -> account id -> account creation time. */
  private readonly emailDomains = new Map<string, Map<string, number>>();
  private readonly establishedDomains: ReadonlySet<string>;
  private readonly manualVip: ReadonlySet<string>;
  private readonly staffCookies: ReadonlySet<string>;
  private readonly taxonomyCache = new WeakMap<object, HardwareTaxonomyResult>();
  private readonly taxonomyByContent = new Map<string, HardwareTaxonomyResult>();
  private readonly emailCache = new Map<string, CanonicalEmailResult>();
  private hubCount = 0;
  private lastTsMs = Number.NEGATIVE_INFINITY;

  constructor(mode: ReplayGraphMode, config: ReplayConfig, deps: CausalStateDeps) {
    this.mode = mode;
    this.config = config;
    this.deps = deps;
    this.reach = HARD_REACH_BY_MODE[mode];
    this.establishedDomains = new Set(config.establishedEmailDomains.map((domain) => domain.toLowerCase()));
    this.manualVip = new Set(config.manualVipAccounts);
    this.staffCookies = new Set(config.staffAllowlistedCookies);
  }

  // -------------------------------------------------------------------------
  // Clock guard
  // -------------------------------------------------------------------------

  /** The state only moves forward: feeding an event from the past is a programming error. */
  private advanceClock(tsMs: number): void {
    if (tsMs < this.lastTsMs) {
      throw new Error(`causal state received an event at ${tsMs} after ${this.lastTsMs}: timeline is not sorted`);
    }
    this.lastTsMs = tsMs;
  }

  // -------------------------------------------------------------------------
  // Accounts, anchors, hub quarantine
  // -------------------------------------------------------------------------

  private account(id: string, createdAtMs: number): AccountState {
    let account = this.accounts.get(id);
    if (account === undefined) {
      account = {
        id,
        createdAtMs,
        anchors: new Map(),
        devices: new Set(),
        payments: [],
        declines: [],
        attemptTimes: [],
        poison: [],
        instruments: new Map(),
        ipCountries: new Map(),
        claims: new Map(),
      };
      this.accounts.set(id, account);
    }
    return account;
  }

  private link(
    account: AccountState,
    key: string,
    linkType: AnchorLinkType,
    nowMs: number,
    deviceContext: string,
  ): AnchorState {
    let anchor = this.anchors.get(key);
    if (anchor === undefined) {
      const spec = ANCHOR_SPECS[linkType];
      anchor = {
        key,
        linkType,
        entityType: spec.entityType,
        linkClass: spec.linkClass,
        accounts: new Map(),
        quarantineHub: false,
        quarantinedAtMs: null,
      };
      this.anchors.set(key, anchor);
    }
    const edge = anchor.accounts.get(account.id);
    if (edge === undefined) {
      anchor.accounts.set(account.id, { firstSeenMs: nowMs, contexts: new Set([deviceContext]) });
      account.anchors.set(key, nowMs);
      this.maybeQuarantineHub(anchor, nowMs);
    } else {
      edge.contexts.add(deviceContext);
    }
    return anchor;
  }

  /**
   * Whether an edge may carry graph transit. A quarantined hub carries none,
   * and neither does any edge that was only ever observed from a quarantined
   * hub device (the office subnet or the card a support desk typed in for
   * several customers would otherwise re-create the link the quarantine cut).
   */
  private isEdgeLive(anchor: AnchorState, edge: EdgeState): boolean {
    if (anchor.quarantineHub) return false;
    if (this.hubCount === 0) return true;
    for (const context of edge.contexts) {
      if (context === '') return true;
      const device = this.anchors.get(context);
      if (device === undefined || !device.quarantineHub) return true;
    }
    return false;
  }

  /**
   * Hub transit quarantine. A device-like anchor becomes a quarantined hub once
   * it has been seen on at least `hubQuarantineMinAccounts` accounts that are
   *   (a) pre-existing: created well before the device first touched them,
   *   (b) established elsewhere: already seen on a cookie of their own, and
   *   (c) mutually independent: no two of them shared a hard anchor before the
   *       device touched them.
   * That is the footprint of a support desk or an account-takeover station.
   * A fraud farm does not qualify: its accounts are born on the device or are
   * tied to each other through the farm's other stations and cards, so the
   * rule cannot be used to buy transit immunity. Quarantine is sticky.
   */
  private maybeQuarantineHub(anchor: AnchorState, nowMs: number): void {
    const min = this.config.hubQuarantineMinAccounts;
    if (anchor.quarantineHub || !ANCHOR_SPECS[anchor.linkType].hubCandidate || anchor.accounts.size < min) return;

    const parent = new Map<string, string>();
    const find = (id: string): string => {
      let root = id;
      while (parent.get(root) !== root) root = parent.get(root)!;
      parent.set(id, root);
      return root;
    };
    const ownerOfHomeAnchor = new Map<string, string>();

    for (const [accountId, edge] of anchor.accounts) {
      const seenOnHubMs = edge.firstSeenMs;
      const account = this.accounts.get(accountId)!;
      if (account.createdAtMs > seenOnHubMs - this.config.hubPreexistingAgeMs) continue;
      const homeAnchors: string[] = [];
      let hasOwnDevice = false;
      for (const [key, firstSeenMs] of account.anchors) {
        if (key === anchor.key || firstSeenMs >= seenOnHubMs) continue;
        const home = this.anchors.get(key)!;
        if (home.linkClass !== 'hard' || home.quarantineHub) continue;
        homeAnchors.push(key);
        if (home.linkType === 'cookie') hasOwnDevice = true;
      }
      if (!hasOwnDevice) continue;
      parent.set(accountId, accountId);
      for (const key of homeAnchors) {
        const owner = ownerOfHomeAnchor.get(key);
        if (owner === undefined) ownerOfHomeAnchor.set(key, accountId);
        else parent.set(find(accountId), find(owner));
      }
    }

    const components = new Set<string>();
    for (const id of parent.keys()) components.add(find(id));
    if (components.size >= min) {
      anchor.quarantineHub = true;
      anchor.quarantinedAtMs = nowMs;
      this.hubCount++;
    }
  }

  private isActivelyPoisoned(account: AccountState): boolean {
    for (const record of account.poison) if (record.active) return true;
    return false;
  }

  private activePoisonCategory(account: AccountState): string {
    for (const record of account.poison) if (record.active) return record.category;
    return 'fraud_dispute';
  }

  /**
   * Accounts reachable from `account` within `maxSteps` account-to-account
   * steps. Typed traversal: any number of hard steps up to the limit, at most
   * one soft step on a path (never soft -> soft), and no transit through a
   * quarantined hub. For every neighbour the strongest, then shortest, path is
   * kept.
   */
  private neighborhood(account: AccountState, maxSteps: 0 | 1 | 2): Map<string, NeighborPath> {
    const out = new Map<string, NeighborPath>();
    if (maxSteps === 0) return out;
    const cap = this.config.maxAccountsPerAnchor;

    const consider = (path: NeighborPath): void => {
      const existing = out.get(path.accountId);
      if (
        existing === undefined ||
        (existing.strength === 'soft' && path.strength === 'hard') ||
        (existing.strength === path.strength && path.steps < existing.steps)
      ) {
        out.set(path.accountId, path);
      }
    };

    for (const key of account.anchors.keys()) {
      const anchor = this.anchors.get(key)!;
      if (!this.isEdgeLive(anchor, anchor.accounts.get(account.id)!)) continue;
      let seen = 0;
      for (const [otherId, edge] of anchor.accounts) {
        if (otherId === account.id || !this.isEdgeLive(anchor, edge)) continue;
        if (++seen > cap) break;
        consider({ accountId: otherId, steps: 1, strength: anchor.linkClass, via: [anchor.linkType], entry: anchor });
      }
    }
    if (maxSteps === 1) return out;

    for (const first of [...out.values()]) {
      const middle = this.accounts.get(first.accountId)!;
      for (const key of middle.anchors.keys()) {
        const anchor = this.anchors.get(key)!;
        if (anchor === first.entry || !this.isEdgeLive(anchor, anchor.accounts.get(middle.id)!)) continue;
        if (first.strength === 'soft' && anchor.linkClass === 'soft') continue;
        const strength: LinkClass = first.strength === 'hard' && anchor.linkClass === 'hard' ? 'hard' : 'soft';
        let seen = 0;
        for (const [otherId, edge] of anchor.accounts) {
          if (otherId === account.id || otherId === middle.id || !this.isEdgeLive(anchor, edge)) continue;
          if (++seen > cap) break;
          consider({
            accountId: otherId,
            steps: 2,
            strength,
            via: [first.via[0]!, anchor.linkType],
            entry: first.entry,
          });
        }
      }
    }
    return out;
  }

  // -------------------------------------------------------------------------
  // Maturity
  // -------------------------------------------------------------------------

  private hasActiveFraudFeedback(payment: PaymentRecord): boolean {
    return payment.fraudFeedbackAtMs !== null && payment.wonAtMs === null;
  }

  /**
   * Positive maturity, never silence alone: an authenticated 3DS payment, a
   * payment on an irreversible rail, a manual VIP mark, or an old account whose
   * first clean payment is itself old and was followed by more clean payments.
   */
  private isAccountVerifiedGood(account: AccountState, nowMs: number): boolean {
    if (this.isActivelyPoisoned(account)) return false;
    if (this.manualVip.has(account.id)) return true;
    let cleanCount = 0;
    let firstCleanMs = Number.POSITIVE_INFINITY;
    for (const payment of account.payments) {
      if (!payment.succeeded || payment.refundedAtMs !== null || this.hasActiveFraudFeedback(payment)) continue;
      if (payment.threeDsAuthenticated || payment.irreversible) return true;
      cleanCount++;
      if (payment.tsMs < firstCleanMs) firstCleanMs = payment.tsMs;
    }
    const minAge = this.config.verifiedGoodMinAgeMs;
    return (
      cleanCount >= this.config.verifiedGoodMinCleanPayments &&
      nowMs - account.createdAtMs >= minAge &&
      nowMs - firstCleanMs >= minAge
    );
  }

  private instrumentHasActiveFraud(account: AccountState, instrumentKey: string): boolean {
    for (const payment of account.payments) {
      if (payment.instrumentKey === instrumentKey && this.hasActiveFraudFeedback(payment)) return true;
    }
    return false;
  }

  private isInstrumentVerifiedGood(account: AccountState, instrument: InstrumentState, nowMs: number): boolean {
    if (instrument.successCount === 0 || this.instrumentHasActiveFraud(account, instrument.key)) return false;
    if (instrument.authenticated3ds || instrument.irreversible) return true;
    return (
      instrument.successCount >= this.config.verifiedGoodMinCleanPayments &&
      instrument.firstSuccessMs !== null &&
      nowMs - instrument.firstSuccessMs >= this.config.verifiedGoodMinAgeMs
    );
  }

  /** Lifetime value that cannot be clawed back cheaply: authenticated, irreversible or long-settled payments. */
  private cleanLtvCents(account: AccountState, nowMs: number): number {
    let total = 0;
    for (const payment of account.payments) {
      if (!payment.succeeded || payment.refundedAtMs !== null || this.hasActiveFraudFeedback(payment)) continue;
      if (
        payment.threeDsAuthenticated ||
        payment.irreversible ||
        nowMs - payment.tsMs >= this.config.verifiedGoodMinAgeMs
      ) {
        total += payment.amountCents;
      }
    }
    return total;
  }

  // -------------------------------------------------------------------------
  // Observation of a checkout event (the only mutation before a decision)
  // -------------------------------------------------------------------------

  private taxonomyOf(telemetry: HardwareTelemetryInput | null): HardwareTaxonomyResult | null {
    if (telemetry === null) return null;
    let taxonomy = this.taxonomyCache.get(telemetry);
    if (taxonomy === undefined) {
      // Events parsed from NDJSON never share objects, so fall back to content.
      const content = JSON.stringify(telemetry);
      taxonomy = this.taxonomyByContent.get(content);
      if (taxonomy === undefined) {
        taxonomy = this.deps.classifyHardwareTelemetry(telemetry);
        this.taxonomyByContent.set(content, taxonomy);
      }
      this.taxonomyCache.set(telemetry, taxonomy);
    }
    return taxonomy;
  }

  private emailInfoOf(email: string | null): CanonicalEmailResult | null {
    if (email === null) return null;
    let info = this.emailCache.get(email);
    if (info === undefined) {
      info = this.deps.analyzeEmail(email);
      this.emailCache.set(email, info);
    }
    return info;
  }

  private instrumentKeyOf(view: DecisionView): string | null {
    const card = view.card;
    if (card?.pspCardFp) return `card:${card.pspCardFp}`;
    if (card?.weakTuple) return `tuple:${card.weakTuple}`;
    if (card?.brand && card.last4 && card.expYm) return `tuple:${card.brand}:${card.last4}:${card.expYm}`;
    if (isIrreversibleRail(view.rail)) return `rail:${view.rail}`;
    return null;
  }

  private isSubnetEligible(ipInfo: DecisionView['ipInfo']): boolean {
    return (
      ipInfo !== null &&
      ipInfo.isCorroborationEligibleSubnet &&
      !ipInfo.isHosting &&
      !ipInfo.isMobileCgnat &&
      !ipInfo.isVpn &&
      !ipInfo.isProxy &&
      !ipInfo.isTor &&
      !ipInfo.isRelay
    );
  }

  /**
   * Ingests the pre-payment facts of a checkout event: links the account to
   * the anchors it presents (the decision call does this in production too)
   * and snapshots everything a decision about this event may use.
   *
   * Staff sessions never create edges to the customer account.
   */
  observe(view: DecisionView): Observation {
    this.advanceClock(view.tsMs);
    const nowMs = view.tsMs;
    const account = this.account(view.accountId, view.accountCreatedAtMs);
    const isStaffSession = view.sessionRole === 'staff';
    const taxonomy = this.taxonomyOf(view.telemetry);
    const emailInfo = this.emailInfoOf(view.email);
    const instrumentKey = this.instrumentKeyOf(view);

    // --- facts that must reflect the state BEFORE this event is linked in ---
    const cookieDeviceKey = view.cookieId === null ? null : `cookie:${view.cookieId}`;
    const fpDeviceKey = taxonomy === null ? null : `fp:${taxonomy.fpStableHw}`;
    const familiarDevice =
      (cookieDeviceKey !== null && account.devices.has(cookieDeviceKey)) ||
      (fpDeviceKey !== null && account.devices.has(fpDeviceKey));

    const accountVerifiedGood = this.isAccountVerifiedGood(account, nowMs);
    const instrument = instrumentKey === null ? undefined : account.instruments.get(instrumentKey);
    const instrumentKnownToAccount = instrument !== undefined && instrument.successCount > 0;
    const instrumentVerifiedGood =
      instrument !== undefined
        ? this.isInstrumentVerifiedGood(account, instrument, nowMs)
        : // An irreversible rail carries no chargeback risk whatever its history.
          isIrreversibleRail(view.rail);
    let instrumentReissueContinuityMatch = false;
    if (accountVerifiedGood && !instrumentKnownToAccount && familiarDevice && view.card?.cardholderHash) {
      for (const known of account.instruments.values()) {
        if (
          known.key !== instrumentKey &&
          known.cardholderHash === view.card.cardholderHash &&
          known.brand !== null &&
          known.brand === (view.card.brand ?? null) &&
          known.country === (view.card.country ?? null) &&
          this.isInstrumentVerifiedGood(account, known, nowMs)
        ) {
          instrumentReissueContinuityMatch = true;
          break;
        }
      }
    }

    let historicalPrimaryCountry: string | null = null;
    let bestCount = 0;
    for (const [country, count] of account.ipCountries) {
      if (count > bestCount) {
        bestCount = count;
        historicalPrimaryCountry = country;
      }
    }

    let parallel = 1;
    for (let i = account.attemptTimes.length - 1; i >= 0 && nowMs - account.attemptTimes[i]! < 60_000; i--) parallel++;

    // --- link the presented anchors ---
    let isQuarantinedHubDevice = false;
    let boundAccountMismatchInSameSession = false;
    if (!isStaffSession) {
      const subnetEligible = this.isSubnetEligible(view.ipInfo);
      const subnet = view.ipInfo === null ? null : subnetKeyOf(view.ipInfo.ip);
      // A fingerprint links on its own only for a dedicated desktop. Every
      // other tier needs a second anchor: accounts that share a cookie, card
      // or e-mail are already hard-linked, so the one corroboration that adds
      // an edge is an eligible subnet, folded into the anchor key.
      let fpAnchorKey: string | null = null;
      if (taxonomy !== null) {
        if (taxonomy.collisionTier === 'TIER_DEDICATED_DESKTOP') fpAnchorKey = `fphw:${taxonomy.fpStableHw}`;
        else if (subnetEligible && subnet !== null) fpAnchorKey = `fphw:${taxonomy.fpStableHw}@${subnet}`;
      }
      const ctxKey = view.cookieId !== null ? `cookie:${view.cookieId}` : (fpAnchorKey ?? '');
      const link = (key: string, linkType: AnchorLinkType): AnchorState =>
        this.link(account, key, linkType, nowMs, ctxKey);

      const deviceAnchors: AnchorState[] = [];
      if (view.cookieId !== null) deviceAnchors.push(link(`cookie:${view.cookieId}`, 'cookie'));
      if (view.sessionToken !== null) {
        const session = link(`session:${view.sessionToken}`, 'same_session');
        deviceAnchors.push(session);
        boundAccountMismatchInSameSession = session.accounts.size > 1;
      }
      if (emailInfo !== null) {
        link(`email:${emailInfo.canonicalHash}`, 'canonical_email');
        let domain = this.emailDomains.get(emailInfo.rawDomain);
        if (domain === undefined) this.emailDomains.set(emailInfo.rawDomain, (domain = new Map()));
        if (!domain.has(account.id)) domain.set(account.id, account.createdAtMs);
      }
      if (view.card?.pspCardFp) {
        const key = `card:${view.card.pspCardFp}`;
        link(key, 'psp_card_fingerprint');
        if (view.card.cardholderHash) {
          let holders = this.cardholdersByCard.get(key);
          if (holders === undefined) this.cardholdersByCard.set(key, (holders = new Map()));
          holders.set(account.id, view.card.cardholderHash);
        }
      } else if (instrumentKey !== null && instrumentKey.startsWith('tuple:')) {
        link(instrumentKey, 'weak_card_tuple');
      }
      if (fpAnchorKey !== null) deviceAnchors.push(link(fpAnchorKey, 'fp_stable_hw'));
      if (this.config.useCheckoutIpSoftAnchor && subnetEligible && subnet !== null) {
        link(`ipnet:${subnet}`, 'checkout_ip');
      }
      if (cookieDeviceKey !== null) account.devices.add(cookieDeviceKey);
      if (fpDeviceKey !== null) account.devices.add(fpDeviceKey);
      isQuarantinedHubDevice = deviceAnchors.some((anchor) => anchor.quarantineHub);
    }

    // --- poison visible from here, by mode ---
    const hardPoisonHits: GraphEdgeExplanation[] = [];
    const softPoisonHits: GraphEdgeExplanation[] = [];
    let crossPoisonHitCount = 0;
    if (this.isActivelyPoisoned(account)) {
      hardPoisonHits.push({
        targetAccountId: account.id,
        entityType: 'account',
        entityKeyPreview: preview(`account:${account.id}`),
        minHops: 0,
        pathStrength: 'hard',
        viaLinkTypes: [],
        bindingSource: 'server_signed',
        hasPoison: true,
        poisonStrength: 'hard',
        poisonCategory: this.activePoisonCategory(account),
      });
    }
    for (const path of this.neighborhood(account, this.reach).values()) {
      const neighbor = this.accounts.get(path.accountId)!;
      if (!this.isActivelyPoisoned(neighbor)) continue;
      crossPoisonHitCount++;
      // Poison is never stronger than the weakest anchor on the path to it.
      (path.strength === 'hard' ? hardPoisonHits : softPoisonHits).push({
        targetAccountId: neighbor.id,
        entityType: path.entry.entityType,
        entityKeyPreview: preview(path.entry.key),
        minHops: path.steps,
        pathStrength: path.strength,
        viaLinkTypes: path.via,
        bindingSource: 'server_signed',
        hasPoison: true,
        poisonStrength: path.strength,
        poisonCategory: this.activePoisonCategory(neighbor),
      });
    }

    return {
      view,
      isStaffSession,
      taxonomy,
      emailInfo,
      instrumentKey,
      instrumentKnownToAccount,
      instrumentVerifiedGood,
      instrumentReissueContinuityMatch,
      accountVerifiedGood,
      accountCleanLtvCents: this.cleanLtvCents(account, nowMs),
      isQuarantinedHubDevice: this.reach > 0 && isQuarantinedHubDevice,
      boundAccountMismatchInSameSession: this.reach > 0 && boundAccountMismatchInSameSession,
      parallelCheckoutTabsCount1m: parallel,
      historicalPrimaryCountry,
      priorThreeDsStatus: instrument?.lastThreeDsStatus ?? null,
      hardPoisonHits,
      softPoisonHits,
      crossPoisonHitCount,
    };
  }

  // -------------------------------------------------------------------------
  // Decision context (pure: reads the state, never changes it)
  // -------------------------------------------------------------------------

  buildContext(obs: Observation, action: DoormanAction): DecisionContextInput {
    const view = obs.view;
    const nowMs = view.tsMs;
    const account = this.accounts.get(view.accountId)!;
    const graphEnabled = this.reach > 0;

    let declines24h = 0;
    const declinedHolders = new Set<string>();
    for (let i = account.declines.length - 1; i >= 0; i--) {
      const decline = account.declines[i]!;
      if (nowMs - decline.tsMs >= DAY_MS) break;
      declines24h++;
      if (decline.cardholderHash !== null) declinedHolders.add(decline.cardholderHash);
    }

    // Cross-account identity and payment facts exist only when the graph does.
    let canonicalEmailCollision = false;
    let cardholderMismatchAcrossAccounts = false;
    if (graphEnabled && !obs.isStaffSession) {
      if (obs.emailInfo !== null) {
        const anchor = this.anchors.get(`email:${obs.emailInfo.canonicalHash}`);
        canonicalEmailCollision = anchor !== undefined && anchor.accounts.size > 1;
      }
      const ownHolder = view.card?.cardholderHash;
      if (view.card?.pspCardFp && ownHolder) {
        const holders = this.cardholdersByCard.get(`card:${view.card.pspCardFp}`);
        if (holders !== undefined) {
          for (const [otherId, holder] of holders) {
            if (otherId !== account.id && holder !== ownHolder) {
              cardholderMismatchAcrossAccounts = true;
              break;
            }
          }
        }
      }
    }

    // Signup surge on a young mailbox domain: a site-wide counter, not a graph edge.
    let mxDomainSignupSurgeCount = 0;
    if (obs.emailInfo !== null && !obs.emailInfo.isPrivacyRelayDomain) {
      const domain = obs.emailInfo.rawDomain;
      const members = this.emailDomains.get(domain);
      if (members !== undefined && !this.establishedDomains.has(domain)) {
        let oldest = Number.POSITIVE_INFINITY;
        let recent = 0;
        for (const createdAtMs of members.values()) {
          if (createdAtMs < oldest) oldest = createdAtMs;
          if (nowMs - createdAtMs < this.config.mxSurgeWindowMs) recent++;
        }
        if (nowMs - oldest < this.config.mxNewDomainAgeMs) mxDomainSignupSurgeCount = recent;
      }
    }

    // One-per-human incentive: consumed by this account, or by anyone the mode can see.
    const incentiveScope = INCENTIVE_SCOPES[action] ?? null;
    let priorIncentiveClaimOnGraph = false;
    const edgeExplanations: GraphEdgeExplanation[] = [...obs.hardPoisonHits, ...obs.softPoisonHits];
    if (incentiveScope !== null) {
      priorIncentiveClaimOnGraph = account.claims.has(incentiveScope);
      if (!obs.isStaffSession) {
        for (const path of this.neighborhood(account, this.reach).values()) {
          if (!this.accounts.get(path.accountId)!.claims.has(incentiveScope)) continue;
          priorIncentiveClaimOnGraph = true;
          edgeExplanations.push({
            targetAccountId: path.accountId,
            entityType: path.entry.entityType,
            entityKeyPreview: preview(path.entry.key),
            minHops: path.steps,
            pathStrength: path.strength,
            viaLinkTypes: path.via,
            bindingSource: 'server_signed',
            hasPoison: false,
            hasPriorIncentiveClaim: true,
          });
        }
      }
    }

    return {
      siteId: this.config.siteId,
      action,
      mode: 'enforce',
      holdoutPct: 0,
      holdoutSeedKey: view.paymentId,
      nowMs,

      sessionCompleteness: view.telemetry === null ? 'no_data' : 'complete',
      sessionRole: view.sessionRole,
      impersonatedBy: null,
      cookieId: view.cookieId,
      boundAccountMismatchInSameSession: obs.boundAccountMismatchInSameSession,
      isQuarantinedHubDevice: obs.isQuarantinedHubDevice,
      isStaffAllowlistedDevice: view.cookieId !== null && this.staffCookies.has(view.cookieId),
      picassoPassed: null,
      taxonomy: obs.taxonomy,
      tcpSynOs: null,
      ja4: null,
      ipInfo: view.ipInfo,

      accountId: view.accountId,
      accountCreatedAtMs: view.accountCreatedAtMs,
      emailInfo: obs.emailInfo,
      canonicalEmailCollisionWithOtherAccount: canonicalEmailCollision,
      mxDomainSignupSurgeCount,

      accountVerifiedGood: obs.accountVerifiedGood,
      accountManualVip: this.manualVip.has(view.accountId),
      accountCleanLtvCents: obs.accountCleanLtvCents,
      accountCardsFrozen: this.isActivelyPoisoned(account),
      instrumentKnownToAccount: obs.instrumentKnownToAccount,
      instrumentVerifiedGood: obs.instrumentVerifiedGood,
      instrumentReissueContinuityMatch: obs.instrumentReissueContinuityMatch,
      rail: view.rail,
      amountCents: view.amountCents,
      currency: 'USD',
      cardCountry: view.card?.country ?? null,
      fundingType: view.card?.fundingType,
      walletType: 'none',
      // The 3DS result of THIS payment does not exist yet; only the result of
      // the previous attempt with the same instrument is known.
      threeDsStatus: obs.priorThreeDsStatus ?? undefined,
      declines24hOnAccount: declines24h,
      distinctDeclinedCardholderHashes24h: declinedHolders.size,
      cardholderMismatchAcrossAccounts,

      hardPoisonHits: obs.hardPoisonHits,
      softPoisonHits: obs.softPoisonHits,
      priorIncentiveClaimOnGraph,
      incentiveClaimContention: false,
      incentiveScope,
      isDeferredBonus: false,
      collisionBucketSurgeExceeded: false,
      edgeExplanations,

      pageOpenedAtMs: view.pageOpenedAtMs,
      parallelCheckoutTabsCount1m: obs.parallelCheckoutTabsCount1m,
      historicalPrimaryCountry: obs.historicalPrimaryCountry,
    };
  }

  // -------------------------------------------------------------------------
  // Outcome of the attempt (after the decision)
  // -------------------------------------------------------------------------

  estimateFeeLossCents(view: DecisionView): number {
    if (view.feeLossCents !== null) return view.feeLossCents;
    const ev = this.config.ev;
    return Math.round(view.amountCents * ev.feeLossRate) + ev.feeLossFixedCents;
  }

  recordOutcome(obs: Observation, outcome: AttemptOutcome): void {
    const view = obs.view;
    const account = this.accounts.get(view.accountId)!;
    account.attemptTimes.push(view.tsMs);
    // Geo history is built from the account's own networks only: the exit
    // country of a proxy, VPN, relay or rented server says nothing about it.
    const ip = view.ipInfo;
    if (
      !obs.isStaffSession &&
      ip !== null &&
      ip.country &&
      !(ip.isHosting || ip.isVpn || ip.isProxy || ip.isTor || ip.isRelay)
    ) {
      account.ipCountries.set(ip.country, (account.ipCountries.get(ip.country) ?? 0) + 1);
    }

    const scope = INCENTIVE_SCOPES[view.action];
    if (scope !== undefined && outcome.incentiveGranted && outcome.transactionCreated && outcome.succeeded) {
      account.claims.set(scope, 'settled');
    }
    if (!outcome.transactionCreated) return;

    const irreversible = isIrreversibleRail(view.rail);
    const cardholderHash = view.card?.cardholderHash ?? null;
    const payment: PaymentRecord = {
      paymentId: view.paymentId,
      accountId: account.id,
      tsMs: view.tsMs,
      amountCents: view.amountCents,
      feeLossCents: this.estimateFeeLossCents(view),
      rail: view.rail,
      instrumentKey: obs.instrumentKey,
      cardholderHash,
      succeeded: outcome.succeeded,
      threeDsAuthenticated: outcome.succeeded && outcome.threeDsStatus === 'authenticated',
      irreversible,
      fraudFeedbackAtMs: null,
      wonAtMs: null,
      refundedAtMs: null,
      reviewQueuedAtMs: null,
    };
    account.payments.push(payment);
    this.payments.set(payment.paymentId, payment);

    if (!outcome.succeeded) account.declines.push({ tsMs: view.tsMs, cardholderHash });

    if (obs.instrumentKey !== null) {
      let instrument = account.instruments.get(obs.instrumentKey);
      if (instrument === undefined) {
        instrument = {
          key: obs.instrumentKey,
          brand: view.card?.brand ?? null,
          country: view.card?.country ?? null,
          cardholderHash,
          irreversible,
          firstSuccessMs: null,
          successCount: 0,
          authenticated3ds: false,
          lastThreeDsStatus: null,
        };
        account.instruments.set(obs.instrumentKey, instrument);
      }
      instrument.lastThreeDsStatus = outcome.threeDsStatus;
      if (outcome.succeeded) {
        instrument.successCount++;
        if (instrument.firstSuccessMs === null) instrument.firstSuccessMs = view.tsMs;
        if (outcome.threeDsStatus === 'authenticated') instrument.authenticated3ds = true;
      }
    }
  }

  // -------------------------------------------------------------------------
  // Feedback arrival
  // -------------------------------------------------------------------------

  /**
   * Applies feedback at the moment it arrives. Fraud feedback poisons the
   * account and returns the still-undisputed payments the mode can reach, to
   * be evaluated for a preemptive refund. A service dispute never poisons.
   * `dispute_won` lifts exactly the poison its payment raised.
   */
  applyFeedback(event: FeedbackArrivalEvent): FeedbackEffect {
    this.advanceClock(event.tsMs);
    const payment = this.payments.get(event.paymentId);
    if (payment === undefined || !payment.succeeded) return { status: 'suppressed_no_payment', siblings: [] };
    if (payment.refundedAtMs !== null) return { status: 'suppressed_refunded', siblings: [] };
    const account = this.accounts.get(payment.accountId)!;

    if (event.feedbackType === 'dispute_won') {
      let lifted = false;
      for (const record of account.poison) {
        if (record.active && record.sourcePaymentId === payment.paymentId) {
          record.active = false;
          lifted = true;
        }
      }
      if (payment.fraudFeedbackAtMs !== null) payment.wonAtMs = event.tsMs;
      return { status: lifted ? 'lifted' : 'won_without_poison', siblings: [] };
    }

    const isFraud =
      (event.feedbackType === 'dispute_opened' || event.feedbackType === 'early_fraud_alert') && event.isFraudReason;
    if (!isFraud) return { status: 'service_ignored', siblings: [] };

    if (payment.fraudFeedbackAtMs !== null && payment.wonAtMs === null) {
      return { status: 'already_poisoned', siblings: [] };
    }
    payment.fraudFeedbackAtMs = event.tsMs;
    payment.wonAtMs = null;
    account.poison.push({
      sourcePaymentId: payment.paymentId,
      feedbackId: event.feedbackId,
      category: event.feedbackType === 'early_fraud_alert' ? 'early_fraud_alert' : 'fraud_dispute',
      arrivedAtMs: event.tsMs,
      active: true,
    });
    return { status: 'poisoned', siblings: this.siblingCandidates(account, payment, event.tsMs) };
  }

  private isRefundCandidate(payment: PaymentRecord, nowMs: number): boolean {
    return (
      payment.succeeded &&
      !payment.irreversible &&
      payment.fraudFeedbackAtMs === null &&
      payment.refundedAtMs === null &&
      payment.reviewQueuedAtMs === null &&
      nowMs - payment.tsMs <= this.config.siblingLookbackMs
    );
  }

  private isVerifiedWhale(account: AccountState, nowMs: number): boolean {
    if (this.manualVip.has(account.id)) return true;
    return (
      this.isAccountVerifiedGood(account, nowMs) && this.cleanLtvCents(account, nowMs) >= this.config.whaleLtvCents
    );
  }

  private siblingCandidates(account: AccountState, disputed: PaymentRecord, nowMs: number): SiblingCandidate[] {
    const ev = this.config.ev;
    const out: SiblingCandidate[] = [];
    const neighbors = this.neighborhood(account, this.reach);

    // "Someone else's name": theft is treated as established when the cluster
    // around a confirmed fraud pays under three or more cardholder names, or
    // when one account pays under two names and one of them was just disputed.
    const clusterHolders = new Set<string>();
    for (const payment of account.payments) if (payment.cardholderHash !== null) clusterHolders.add(payment.cardholderHash);
    for (const path of neighbors.values()) {
      if (path.strength !== 'hard') continue;
      for (const payment of this.accounts.get(path.accountId)!.payments) {
        if (payment.cardholderHash !== null) clusterHolders.add(payment.cardholderHash);
      }
    }
    const differsFromDisputed = (payment: PaymentRecord): boolean =>
      payment.cardholderHash !== null &&
      disputed.cardholderHash !== null &&
      payment.cardholderHash !== disputed.cardholderHash;

    for (const payment of account.payments) {
      if (payment === disputed || !this.isRefundCandidate(payment, nowMs)) continue;
      const sameInstrument = payment.instrumentKey !== null && payment.instrumentKey === disputed.instrumentKey;
      out.push({
        payment,
        relation: sameInstrument ? 'same_instrument' : 'same_account',
        steps: 0,
        linkStrength: 'hard',
        viaLinkTypes: [],
        cardholderMismatch: differsFromDisputed(payment),
        // The disputed account is poisoned right now, so it cannot be a verified whale.
        siblingIsVerifiedWhale: this.manualVip.has(account.id),
        pDispute: sameInstrument ? ev.pDisputeSameInstrument : ev.pDisputeSameAccount,
      });
    }

    for (const path of neighbors.values()) {
      const neighbor = this.accounts.get(path.accountId)!;
      const whale = this.isVerifiedWhale(neighbor, nowMs);
      for (const payment of neighbor.payments) {
        if (!this.isRefundCandidate(payment, nowMs)) continue;
        out.push({
          payment,
          relation: 'graph_sibling',
          steps: path.steps,
          linkStrength: path.strength,
          viaLinkTypes: path.via,
          cardholderMismatch: path.strength === 'hard' && clusterHolders.size >= 3 && differsFromDisputed(payment),
          siblingIsVerifiedWhale: whale,
          // The very card that was just reported stolen, used on another account.
          pDispute:
            payment.instrumentKey !== null && payment.instrumentKey === disputed.instrumentKey
              ? ev.pDisputeSameInstrument
              : path.steps === 1
                ? ev.pDisputeHardSibling
                : ev.pDisputeHardSibling2,
        });
      }
    }
    return out;
  }

  /** An automatic preemptive refund was issued: the payment can no longer be disputed. */
  markRefunded(paymentId: string, tsMs: number): void {
    const payment = this.payments.get(paymentId);
    if (payment !== undefined && payment.refundedAtMs === null) payment.refundedAtMs = tsMs;
  }

  /** The payment went to the manual refund queue; it is not evaluated again. */
  markReviewQueued(paymentId: string, tsMs: number): void {
    const payment = this.payments.get(paymentId);
    if (payment !== undefined && payment.reviewQueuedAtMs === null) payment.reviewQueuedAtMs = tsMs;
  }

  // -------------------------------------------------------------------------
  // Read-only views for scoring (after the replay)
  // -------------------------------------------------------------------------

  /** Accounts the mode links to `accountId` at the current state, with path strength. */
  linkedAccounts(accountId: string): Map<string, { steps: number; strength: LinkClass }> {
    const out = new Map<string, { steps: number; strength: LinkClass }>();
    const account = this.accounts.get(accountId);
    if (account === undefined) return out;
    for (const path of this.neighborhood(account, this.reach).values()) {
      out.set(path.accountId, { steps: path.steps, strength: path.strength });
    }
    return out;
  }

  /** Device-like anchors that were quarantined as hubs, with the accounts seen on them. */
  quarantinedHubs(): { key: string; entityType: string; quarantinedAtMs: number; accountIds: string[] }[] {
    const out: { key: string; entityType: string; quarantinedAtMs: number; accountIds: string[] }[] = [];
    for (const anchor of this.anchors.values()) {
      if (!anchor.quarantineHub) continue;
      out.push({
        key: anchor.key,
        entityType: anchor.entityType,
        quarantinedAtMs: anchor.quarantinedAtMs ?? 0,
        accountIds: [...anchor.accounts.keys()],
      });
    }
    return out;
  }

}
