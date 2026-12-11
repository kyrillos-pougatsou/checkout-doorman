import { createHmac, timingSafeEqual } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { deriveSiteAeadKey, verifySealedToken } from '../../core/src/engine/index.ts';
import type { DoormanAction, DoormanVerdict, PaymentRail, SealedTokenPayload } from '../../core/src/engine/index.ts';

/**
 * Checkout Doorman server SDK for Node.js.
 *
 * ```ts
 * const doorman = new DoormanClient({
 *   apiKey: process.env.DOORMAN_SECRET_KEY!,
 *   baseUrl: process.env.DOORMAN_URL!,
 * });
 * await doorman.init();                       // once at boot: fetches the sealed-token key
 * doorman.startOutboxSync();                  // keeps the local poison / freeze set current
 *
 * const { verdict } = await doorman.checkOrDecide({
 *   action: 'checkout',
 *   accountId: user.id,
 *   eventToken: req.body.dm_event_token,
 *   sealedToken: req.body.dm_sealed_token,
 * });
 * ```
 *
 * `checkOrDecide` never throws for transport reasons: when the service cannot
 * be reached within the timeout it answers with the deterministic fail-mode
 * verdict for the action.
 */

export type { DoormanAction, DoormanVerdict, PaymentRail, SealedTokenPayload };

export const DEFAULT_TIMEOUT_MS = 350;

/** Actions a clean sealed token may answer locally, without a network round trip. */
const LOCAL_FAST_ALLOW_ACTIONS: ReadonlySet<string> = new Set([
  'signup',
  'login',
  'pricing_tier_check',
  'session_heartbeat',
]);

const INCENTIVE_ACTIONS: ReadonlySet<string> = new Set(['trial_claim', 'promo_apply', 'bonus_claim', 'credit_grant']);

export interface DoormanCardInput {
  pspCardFingerprint?: string;
  pspAccountId?: string;
  payerId?: string;
  brand?: string;
  last4?: string;
  expYm?: string;
  country?: string;
  funding?: 'credit' | 'debit' | 'prepaid' | 'virtual' | 'unknown';
  walletType?: 'none' | 'apple_pay' | 'google_pay' | 'paypal_wallet' | 'other';
  cardholderName?: string;
  threeDsStatus?: 'authenticated' | 'attempted' | 'not_supported' | 'failed' | 'none';
}

export interface DecideRequest {
  action: DoormanAction;
  /** `ev_...` session handle posted by the browser SDK. */
  eventToken?: string | null;
  /** Sealed token posted by the browser SDK; enables the local fast path. */
  sealedToken?: string | null;
  accountId?: string | null;
  accountCreatedAt?: string | number | Date;
  email?: string | null;
  rail?: PaymentRail;
  amountCents?: number;
  currency?: string;
  card?: DoormanCardInput;
  incentiveScope?: string;
  isDeferredBonus?: boolean;
  externalOrderId?: string;
  idempotencyKey?: string;
  sessionRole?: 'customer' | 'staff';
  impersonatedBy?: string | null;
  requestedPricingCountry?: string;
  smsPhoneCountry?: string;
  teamSeatLimit?: number;
  paywallMeterLimit?: number;
  paywallSubjectKey?: string;
  /** The merchant's own record says this account is verified good. */
  knownVerifiedGoodAccount?: boolean;
  /** The merchant's own record says this exact instrument was used by the account before and is verified good. */
  knownVerifiedGoodInstrument?: boolean;
}

export type DecisionSource = 'local_fast_allow' | 'remote' | 'fail_mode_fallback';

export interface RemoteDecision {
  decision_id: string;
  verdict: DoormanVerdict;
  computed_verdict: DoormanVerdict;
  is_shadow: boolean;
  is_holdout: boolean;
  signal_families: string[];
  reason_codes: string[];
  risk_score: number;
  session_completeness: string;
  incentive_claim_id: string | null;
  rail_instruction: {
    rail: string;
    allow_card_transaction_create: boolean;
    require_three_d_secure_authenticated_before_capture: boolean;
    reroute_to_rail: string | null;
    apply_incentive: boolean;
    summary: string;
  };
  edge_reasons: Record<string, unknown>[];
  diagnostics: Record<string, unknown>[];
  idempotent_replay: boolean;
  latency_us: number;
}

export interface DecisionOutcome {
  verdict: DoormanVerdict;
  source: DecisionSource;
  /** Wall time spent inside `checkOrDecide`, in microseconds. */
  latencyUs: number;
  reasonCodes: string[];
  /** Full server response; present only for `source: 'remote'`. */
  decision?: RemoteDecision;
  /** Why the remote call was not used; present only for `source: 'fail_mode_fallback'`. */
  failure?: string;
}

export interface OutboxEvent {
  cursor: number;
  event_id: string;
  type: string;
  created_at: string;
  payload: Record<string, unknown>;
}

export interface DoormanClientOptions {
  /** Secret server key, `dm_sk_...`. */
  apiKey: string;
  /** Base URL of the Doorman API, e.g. `https://doorman.internal.example:3100`. */
  baseUrl: string;
  /** Deadline of one `/v1/decide` call (default 350 ms). */
  timeoutMs?: number;
  /** Site id and sealed-token secret; fetched by `init()` when omitted. */
  siteId?: string;
  sealedTokenSecret?: string;
  /**
   * `fetch` implementation. The default global `fetch` keeps connections
   * alive between calls; pass `dispatcher` to pin a dedicated keep-alive pool.
   */
  fetch?: typeof fetch;
  /** Forwarded to `fetch` as its `dispatcher` (an undici `Agent` or `Pool`). */
  dispatcher?: unknown;
  /** What to answer for incentives while the service is unreachable (default `DENY_INCENTIVE`). */
  incentiveFailMode?: 'DENY_INCENTIVE' | 'ALLOW';
  /**
   * After a local fast-allow, report the action in the background so the
   * session-to-account binding still reaches the graph (default true).
   */
  reportLocalFastAllow?: boolean;
  /** First cursor for `syncOutboxEvents`, e.g. restored from storage (default 0). */
  initialCursor?: number;
  /** Called for every event pulled by `syncOutboxEvents`, in cursor order. */
  onEvent?: (event: OutboxEvent) => void;
  /** Called after each sync that advanced the cursor; persist it to resume after a restart. */
  onCursor?: (cursor: number) => void;
  onError?: (context: string, err: unknown) => void;
}

function toWireCard(card: DoormanCardInput | undefined): Record<string, unknown> | undefined {
  if (!card) return undefined;
  return {
    psp_card_fingerprint: card.pspCardFingerprint,
    psp_account_id: card.pspAccountId,
    payer_id: card.payerId,
    brand: card.brand,
    last4: card.last4,
    exp_ym: card.expYm,
    country: card.country,
    funding: card.funding,
    wallet_type: card.walletType,
    cardholder_name: card.cardholderName,
    three_ds_status: card.threeDsStatus,
  };
}

function toWireRequest(req: DecideRequest, localFastAllow: boolean): Record<string, unknown> {
  const createdAt = req.accountCreatedAt;
  return {
    idempotency_key: req.idempotencyKey,
    action: req.action,
    event_token: req.eventToken ?? undefined,
    account_id: req.accountId ?? undefined,
    account_created_at: createdAt instanceof Date ? createdAt.toISOString() : createdAt,
    email: req.email ?? undefined,
    rail: req.rail,
    amount_cents: req.amountCents,
    currency: req.currency,
    card: toWireCard(req.card),
    incentive_scope: req.incentiveScope,
    is_deferred_bonus: req.isDeferredBonus,
    external_order_id: req.externalOrderId,
    session_role: req.sessionRole,
    impersonated_by: req.impersonatedBy ?? undefined,
    requested_pricing_country: req.requestedPricingCountry,
    sms_phone_country: req.smsPhoneCountry,
    team_seat_limit: req.teamSeatLimit,
    paywall_meter_limit: req.paywallMeterLimit,
    paywall_subject_key: req.paywallSubjectKey,
    local_fast_allow: localFastAllow ? true : undefined,
  };
}

/**
 * Verifies an `X-Doorman-Signature: t=<unix>,v1=<hex>` webhook header over the
 * raw request body. Returns false for a wrong secret, an altered body or a
 * timestamp older than `toleranceSeconds`.
 */
export function verifyWebhookSignature(
  rawBody: string | Buffer,
  signatureHeader: string | null | undefined,
  webhookSecret: string,
  toleranceSeconds = 300,
  nowMs: number = Date.now(),
): boolean {
  if (typeof signatureHeader !== 'string' || !webhookSecret) return false;
  let timestamp: string | null = null;
  const candidates: string[] = [];
  for (const part of signatureHeader.split(',')) {
    const at = part.indexOf('=');
    if (at === -1) continue;
    const name = part.slice(0, at).trim();
    const value = part.slice(at + 1).trim();
    if (name === 't') timestamp = value;
    else if (name === 'v1') candidates.push(value);
  }
  if (timestamp === null || !/^\d{1,12}$/.test(timestamp) || candidates.length === 0) return false;
  if (toleranceSeconds > 0 && Math.abs(nowMs / 1000 - Number(timestamp)) > toleranceSeconds) return false;
  const body = typeof rawBody === 'string' ? rawBody : rawBody.toString('utf8');
  const expected = Buffer.from(createHmac('sha256', webhookSecret).update(`${timestamp}.${body}`).digest('hex'));
  return candidates.some((candidate) => {
    const presented = Buffer.from(candidate.toLowerCase());
    return presented.length === expected.length && timingSafeEqual(presented, expected);
  });
}

/**
 * The verdict to apply when the service cannot be reached: fewer signals
 * never produce a softer answer on money-losing actions, and an outage never
 * blocks an honest sign-in.
 */
export function failModeVerdict(
  req: Pick<DecideRequest, 'action' | 'knownVerifiedGoodAccount' | 'knownVerifiedGoodInstrument'>,
  locallyPoisoned: boolean,
  incentiveFailMode: 'DENY_INCENTIVE' | 'ALLOW' = 'DENY_INCENTIVE',
): { verdict: DoormanVerdict; reason: string } {
  switch (req.action) {
    case 'signup':
    case 'login':
      return { verdict: 'ALLOW', reason: 'FAIL_MODE_ALLOW_LOCAL_RATE_LIMIT' };
    case 'trial_claim':
    case 'promo_apply':
    case 'bonus_claim':
    case 'credit_grant':
      return { verdict: incentiveFailMode, reason: 'FAIL_MODE_INCENTIVE' };
    case 'card_save':
    case 'atu_enable':
      // A zero-amount card setup is the card-testing entry point.
      return { verdict: 'BLOCK', reason: 'FAIL_MODE_ZERO_AMOUNT_SETUP_BLOCK' };
    case 'checkout':
      if (locallyPoisoned) return { verdict: 'NON_CARD_RAIL_ONLY', reason: 'FAIL_MODE_LOCAL_POISON' };
      return req.knownVerifiedGoodAccount === true && req.knownVerifiedGoodInstrument === true
        ? { verdict: 'ALLOW', reason: 'FAIL_MODE_VERIFIED_GOOD' }
        : { verdict: 'STEP_UP_3DS', reason: 'FAIL_MODE_NEW_CHECKOUT_STEP_UP' };
    case 'atu_charge':
      return locallyPoisoned
        ? { verdict: 'BLOCK', reason: 'FAIL_MODE_LOCAL_POISON' }
        : { verdict: 'ALLOW', reason: 'FAIL_MODE_RECONCILE_LATER' };
    case 'refund_request':
      return locallyPoisoned
        ? { verdict: 'HOLD_MANUAL_REVIEW', reason: 'FAIL_MODE_LOCAL_POISON' }
        : { verdict: 'ALLOW', reason: 'FAIL_MODE_RECONCILE_LATER' };
    case 'sms_otp_send':
      return { verdict: 'STEP_UP_VERIFY', reason: 'FAIL_MODE_SMS_VERIFY' };
    case 'sensitive_action':
      return { verdict: 'STEP_UP_MFA', reason: 'FAIL_MODE_SENSITIVE_MFA' };
    case 'pricing_tier_check':
      return { verdict: 'STANDARD_PRICE_ONLY', reason: 'FAIL_MODE_STANDARD_PRICE' };
    default:
      return { verdict: 'ALLOW', reason: 'FAIL_MODE_ALLOW' };
  }
}

export class DoormanClient {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly apiKey: string;
  private readonly fetchImpl: typeof fetch;
  private readonly dispatcher: unknown;
  private readonly incentiveFailMode: 'DENY_INCENTIVE' | 'ALLOW';
  private readonly reportLocalFastAllow: boolean;
  private readonly onEvent: ((event: OutboxEvent) => void) | undefined;
  private readonly onCursor: ((cursor: number) => void) | undefined;
  private readonly onError: (context: string, err: unknown) => void;
  private readonly authHeader: string;

  private siteId: string | null;
  private aeadKey: Buffer | null;
  private cursor: number;
  private readonly poisonedAccounts = new Set<string>();
  private syncTimer: NodeJS.Timeout | null = null;
  private syncInFlight: Promise<number> | null = null;

  constructor(options: DoormanClientOptions) {
    if (!options.apiKey) throw new TypeError('DoormanClient: apiKey is required');
    this.apiKey = options.apiKey;
    this.authHeader = `Bearer ${this.apiKey}`;
    if (!options.baseUrl) throw new TypeError('DoormanClient: baseUrl is required');
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetch ?? fetch;
    this.dispatcher = options.dispatcher;
    this.incentiveFailMode = options.incentiveFailMode ?? 'DENY_INCENTIVE';
    this.reportLocalFastAllow = options.reportLocalFastAllow !== false;
    this.onEvent = options.onEvent;
    this.onCursor = options.onCursor;
    this.onError = options.onError ?? (() => undefined);
    this.siteId = options.siteId ?? null;
    this.aeadKey = options.sealedTokenSecret ? deriveSiteAeadKey(options.sealedTokenSecret) : null;
    this.cursor = options.initialCursor ?? 0;
  }

  /** True once sealed tokens can be verified locally. */
  get localVerificationReady(): boolean {
    return this.siteId !== null && this.aeadKey !== null;
  }

  /** Cursor of the last outbox event applied by `syncOutboxEvents`. */
  get outboxCursor(): number {
    return this.cursor;
  }

  private request(method: 'GET' | 'POST', path: string, body: unknown, timeoutMs: number): Promise<Response> {
    const init: Record<string, unknown> = {
      method,
      headers:
        body === undefined
          ? { authorization: this.authHeader }
          : { authorization: this.authHeader, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    };
    // `dispatcher` is a Node (undici) extension of the fetch options.
    if (this.dispatcher !== undefined) init.dispatcher = this.dispatcher;
    return this.fetchImpl(`${this.baseUrl}${path}`, init as RequestInit);
  }

  /**
   * Fetches the site id and sealed-token secret over the authenticated API.
   * Call once at boot (it also opens the keep-alive connection); without it
   * every decision takes the remote path.
   */
  async init(): Promise<void> {
    const response = await this.request('GET', '/v1/sdk-config', undefined, Math.max(this.timeoutMs, 5_000));
    if (!response.ok) throw new Error(`Doorman sdk-config failed: HTTP ${response.status}`);
    const config = (await response.json()) as { site_id: string; sealed_token_secret: string };
    this.siteId = config.site_id;
    this.aeadKey = deriveSiteAeadKey(config.sealed_token_secret);
  }

  /** Decrypts and validates a sealed token locally; null when absent, forged, expired or from another site. */
  inspectSealedToken(sealedToken: string | null | undefined, nowMs: number = Date.now()): SealedTokenPayload | null {
    if (!sealedToken || this.aeadKey === null || this.siteId === null) return null;
    const payload = verifySealedToken(sealedToken, this.aeadKey, nowMs);
    return payload !== null && payload.siteId === this.siteId ? payload : null;
  }

  /** Whether the outbox has announced poison or a card freeze for this account. */
  isLocallyPoisoned(accountId: string | null | undefined): boolean {
    return typeof accountId === 'string' && this.poisonedAccounts.has(accountId);
  }

  /** Accounts currently poisoned or frozen according to the synced outbox. */
  get locallyPoisonedAccounts(): ReadonlySet<string> {
    return this.poisonedAccounts;
  }

  private mayFastAllow(req: DecideRequest, payload: SealedTokenPayload): boolean {
    if (!payload.fastAllow) return false;
    // The token must belong to the session the action is reported for.
    if (req.eventToken && req.eventToken !== payload.sessionToken) return false;
    if (req.sessionRole === 'staff') return false;
    if (LOCAL_FAST_ALLOW_ACTIONS.has(req.action)) return !this.isLocallyPoisoned(req.accountId);
    return (
      req.action === 'checkout' &&
      req.knownVerifiedGoodAccount === true &&
      req.knownVerifiedGoodInstrument === true &&
      !this.isLocallyPoisoned(req.accountId)
    );
  }

  /**
   * Answers locally from a clean sealed token when the action allows it,
   * otherwise asks `/v1/decide`, and falls back to the fail-mode verdict when
   * the service does not answer in time.
   */
  async checkOrDecide(req: DecideRequest): Promise<DecisionOutcome> {
    const startMs = performance.now();
    const payload = this.inspectSealedToken(req.sealedToken);
    if (payload !== null && this.mayFastAllow(req, payload)) {
      const outcome: DecisionOutcome = {
        verdict: 'ALLOW',
        source: 'local_fast_allow',
        latencyUs: Math.round((performance.now() - startMs) * 1000),
        reasonCodes: ['LOCAL_FAST_ALLOW'],
      };
      if (this.reportLocalFastAllow) this.reportInBackground(req, payload);
      return outcome;
    }

    let failure: string;
    try {
      const response = await this.request('POST', '/v1/decide', toWireRequest(req, false), this.timeoutMs);
      if (response.ok) {
        const decision = (await response.json()) as RemoteDecision;
        return {
          verdict: decision.verdict,
          source: 'remote',
          latencyUs: Math.round((performance.now() - startMs) * 1000),
          reasonCodes: decision.reason_codes,
          decision,
        };
      }
      await response.arrayBuffer().catch(() => undefined);
      if (response.status >= 400 && response.status < 500 && response.status !== 408 && response.status !== 429) {
        // A request the service rejects is an integration error, not an outage.
        throw new DoormanRequestError(response.status, `Doorman rejected the decide request: HTTP ${response.status}`);
      }
      failure = `HTTP ${response.status}`;
    } catch (err) {
      if (err instanceof DoormanRequestError) throw err;
      failure = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    }

    const fallback = failModeVerdict(req, this.isLocallyPoisoned(req.accountId), this.incentiveFailMode);
    if (INCENTIVE_ACTIONS.has(req.action) || req.action === 'checkout') this.onError('decide unavailable', failure);
    return {
      verdict: fallback.verdict,
      source: 'fail_mode_fallback',
      latencyUs: Math.round((performance.now() - startMs) * 1000),
      reasonCodes: [fallback.reason],
      failure,
    };
  }

  /** Always asks the service; throws on transport errors instead of falling back. */
  async decide(req: DecideRequest): Promise<RemoteDecision> {
    const response = await this.request('POST', '/v1/decide', toWireRequest(req, false), this.timeoutMs);
    if (!response.ok) {
      await response.arrayBuffer().catch(() => undefined);
      throw new DoormanRequestError(response.status, `Doorman decide failed: HTTP ${response.status}`);
    }
    return (await response.json()) as RemoteDecision;
  }

  private reportInBackground(req: DecideRequest, payload: SealedTokenPayload): void {
    const wire = toWireRequest({ ...req, eventToken: req.eventToken ?? payload.sessionToken }, true);
    this.request('POST', '/v1/decide', wire, Math.max(this.timeoutMs, 2_000))
      .then((response) => response.arrayBuffer())
      .catch((err: unknown) => this.onError('local fast-allow report', err));
  }

  private applyEvent(event: OutboxEvent): void {
    const payload = event.payload;
    const accounts = (value: unknown): string[] =>
      Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : [];
    const one = typeof payload.account_id === 'string' ? [payload.account_id] : [];
    switch (event.type) {
      case 'ring.poisoned':
        for (const id of [...one, ...accounts(payload.frozen_accounts)]) this.poisonedAccounts.add(id);
        break;
      case 'account.cards_frozen':
        for (const id of one) this.poisonedAccounts.add(id);
        break;
      case 'poison.lifted':
        for (const id of [...accounts(payload.cleared_accounts), ...accounts(payload.unfrozen_accounts)]) {
          this.poisonedAccounts.delete(id);
        }
        break;
      default:
        break;
    }
  }

  /**
   * Pulls every outbox event after the current cursor and applies it to the
   * local poison / freeze set, which backs the offline `atu_charge` cron and
   * the checkout fast path. Returns the number of events applied.
   */
  syncOutboxEvents(): Promise<number> {
    if (this.syncInFlight) return this.syncInFlight;
    this.syncInFlight = (async () => {
      let applied = 0;
      for (;;) {
        const response = await this.request(
          'GET',
          `/v1/events?after_cursor=${this.cursor}&limit=200`,
          undefined,
          Math.max(this.timeoutMs, 5_000),
        );
        if (!response.ok) {
          await response.arrayBuffer().catch(() => undefined);
          throw new DoormanRequestError(response.status, `Doorman events sync failed: HTTP ${response.status}`);
        }
        const page = (await response.json()) as { events: OutboxEvent[]; next_cursor: number; has_more: boolean };
        for (const event of page.events) {
          this.applyEvent(event);
          this.onEvent?.(event);
          applied += 1;
        }
        const advanced = page.next_cursor > this.cursor;
        if (advanced) {
          this.cursor = page.next_cursor;
          this.onCursor?.(this.cursor);
        }
        // `has_more` without progress means the next event is still settling.
        if (!page.has_more || !advanced) return applied;
      }
    })().finally(() => {
      this.syncInFlight = null;
    });
    return this.syncInFlight;
  }

  /** Runs `syncOutboxEvents` on an interval (default 5 s) until `stop()`. */
  startOutboxSync(intervalMs = 5_000): void {
    if (this.syncTimer) return;
    const tick = (): void => {
      this.syncOutboxEvents().catch((err: unknown) => this.onError('outbox sync', err));
    };
    tick();
    this.syncTimer = setInterval(tick, intervalMs);
    this.syncTimer.unref();
  }

  stop(): void {
    if (this.syncTimer) clearInterval(this.syncTimer);
    this.syncTimer = null;
  }

  /** See {@link verifyWebhookSignature}. */
  verifyWebhookSignature(rawBody: string | Buffer, signatureHeader: string | null | undefined, webhookSecret: string): boolean {
    return verifyWebhookSignature(rawBody, signatureHeader, webhookSecret);
  }
}

/** The service answered with a client error: the request itself is wrong. */
export class DoormanRequestError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'DoormanRequestError';
    this.status = status;
  }
}
