import type { HardwareTaxonomyDetail, TelemetryIntegrityProbes } from './taxonomy.ts';
import { localeToRegion, timezoneToCountry } from './timezone-country.ts';
import type {
  DecisionContextInput,
  DecisionEvaluationResult,
  DoormanAction,
  DoormanVerdict,
  ExpectedVsReceivedDiagnostic,
  GraphEdgeExplanation,
  HardwareTaxonomyResult,
  PaymentRail,
  RailExecutionInstruction,
  SignalFamily,
} from './types.ts';

/**
 * Pure decision rules: no I/O, no clock, no randomness. Everything the verdict
 * depends on is in the context, so the same context always yields the same
 * result (which is what makes point-in-time replay exact).
 */

/**
 * Raw telemetry values the rules read in addition to `DecisionContextInput`.
 * Field names match `HardwareTelemetryInput`, so the stored telemetry object
 * can be passed as is.
 */
export interface DecisionTelemetryHints extends Partial<TelemetryIntegrityProbes> {
  intlTimezone?: string;
  intlLocale?: string;
  /** The collector identified a headless browser build. */
  headlessDetected?: boolean;
  /** No human input cadence (pointer / key / scroll timing) was observed. */
  behavioralCadenceMissing?: boolean;
}

/**
 * Input of `decideAction`: the shared `DecisionContextInput` plus an optional
 * `telemetry` object.
 *
 * The integrity probes (`webdriver`, `cdpDetected`, ...) and the device region
 * (`intlTimezone`, `intlLocale`) are not fields of `DecisionContextInput`.
 * `decideAction` reads them from either of:
 *
 * 1. `ctx.taxonomy`, when it is the object returned by
 *    `classifyHardwareTelemetry` (which carries `probes`, `timezoneCountry`
 *    and `localeRegion` beyond the base `HardwareTaxonomyResult`), or
 * 2. `ctx.telemetry`, for callers that rebuild the taxonomy from storage.
 *
 * Without either, those rules simply have no evidence and do not fire.
 */
export type DecisionContext = DecisionContextInput & { telemetry?: DecisionTelemetryHints | null };

type TaxonomyWithExtras = HardwareTaxonomyResult & Partial<Omit<HardwareTaxonomyDetail, keyof HardwareTaxonomyResult>>;

const FAST_COMPLETION_MS = 15_000;

const RISK_WEIGHTS: Readonly<Record<SignalFamily, number>> = {
  ENV: 15,
  ID: 15,
  PAY: 25,
  GRAPH: 25,
  BEHAVIOR: 10,
  POISON: 60,
};

function sameCountry(a: string, b: string): boolean {
  return a === b || a.toUpperCase() === b.toUpperCase();
}

/** TCP stacks only reveal the kernel family, so the comparison is made at that level. */
function kernelFamilyOfTcpOs(tcpSynOs: string): 'windows' | 'linux' | 'darwin' | null {
  const value = tcpSynOs.toLowerCase();
  // "darwin" contains "win", so the Apple check has to come first.
  if (value.includes('darwin') || value.includes('mac') || value.includes('ios') || value.includes('os x')) {
    return 'darwin';
  }
  if (value.includes('linux') || value.includes('android') || value.includes('chrome')) return 'linux';
  if (value.includes('win')) return 'windows';
  return null;
}

function kernelFamilyOfUaOs(uaOs: HardwareTaxonomyResult['uaOs']): 'windows' | 'linux' | 'darwin' | null {
  switch (uaOs) {
    case 'windows':
      return 'windows';
    case 'macos':
    case 'ios':
      return 'darwin';
    case 'linux':
    case 'android':
    case 'chromeos':
      return 'linux';
    default:
      return null;
  }
}

/** Deterministic hash of a string into [0, 1): FNV-1a with a murmur3 finalizer. */
function unitIntervalHash(key: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return (h >>> 0) / 4294967296;
}

function isIncentiveAction(action: DoormanAction): boolean {
  return action === 'promo_apply' || action === 'bonus_claim' || action === 'trial_claim' || action === 'credit_grant';
}

function suspicious(probe: string, expected: string, received: string): ExpectedVsReceivedDiagnostic {
  return { probe, expected, received, severity: 'suspicious' };
}

function info(probe: string, expected: string, received: string): ExpectedVsReceivedDiagnostic {
  return { probe, expected, received, severity: 'info' };
}

/**
 * Translates a verdict into what the merchant backend may do on a given rail.
 * `familyCount` is the number of fired signal families.
 */
function buildRailInstruction(
  verdict: DoormanVerdict,
  rail: PaymentRail,
  familyCount: number,
  poisoned: boolean,
): RailExecutionInstruction {
  switch (verdict) {
    case 'ALLOW':
      return {
        rail,
        allowCardTransactionCreate: true,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: true,
        summary: 'Proceed normally.',
      };
    case 'STEP_UP_3DS':
      if (rail === 'stripe') {
        return {
          rail,
          allowCardTransactionCreate: true,
          requireThreeDSecureAuthenticatedBeforeCapture: true,
          applyIncentive: true,
          summary:
            "Create the PaymentIntent with request_three_d_secure: 'any' and capture_method: 'manual'; capture only " +
            "when three_d_secure.result === 'authenticated', otherwise cancel and offer a non-card rail.",
        };
      }
      if (rail === 'paddle') {
        if (familyCount >= 2) {
          return {
            rail,
            allowCardTransactionCreate: false,
            requireThreeDSecureAuthenticatedBeforeCapture: true,
            rerouteToRail: 'stripe_3ds_manual_capture',
            applyIncentive: true,
            summary:
              'Elevated risk and Paddle cannot enforce 3DS through its API: do not create the Paddle transaction; ' +
              'route to Stripe with mandatory 3DS and manual capture, or to a non-card rail.',
          };
        }
        return {
          rail,
          allowCardTransactionCreate: true,
          requireThreeDSecureAuthenticatedBeforeCapture: false,
          applyIncentive: true,
          summary: 'Single mild signal: proceed on Paddle, which applies bank 3DS itself; it cannot be forced via API.',
        };
      }
      if (rail === 'other') {
        return {
          rail,
          allowCardTransactionCreate: true,
          requireThreeDSecureAuthenticatedBeforeCapture: true,
          applyIncentive: true,
          summary: 'Require an authenticated 3DS result before capture if this processor takes cards.',
        };
      }
      return {
        rail,
        allowCardTransactionCreate: true,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: true,
        summary: 'Not a card rail: 3DS does not apply, proceed.',
      };
    case 'NON_CARD_RAIL_ONLY':
      return {
        rail,
        allowCardTransactionCreate: false,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        rerouteToRail: 'crypto_or_bank_transfer',
        applyIncentive: !poisoned,
        summary:
          rail === 'crypto' || rail === 'bank_transfer'
            ? 'Already on an irreversible rail: proceed, and do not offer card payment.'
            : 'Do not create a card transaction; offer only crypto or bank transfer.',
      };
    case 'DENY_INCENTIVE':
      return {
        rail,
        allowCardTransactionCreate: true,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: false,
        summary: 'Do not apply the discount, trial, bonus or free quota; purchase at full price stays open.',
      };
    case 'BLOCK':
      return {
        rail,
        allowCardTransactionCreate: false,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: false,
        summary: 'Refuse the action.',
      };
    case 'HOLD_MANUAL_REVIEW':
      return {
        rail,
        allowCardTransactionCreate: false,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: false,
        summary: 'Hold the action and queue it for manual review.',
      };
    case 'STEP_UP_VERIFY':
      return {
        rail,
        allowCardTransactionCreate: true,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: false,
        summary: 'Require identity verification (OAuth, phone or a zero-amount 3DS card check) before granting.',
      };
    case 'DEGRADED_TRIAL':
      return {
        rail,
        allowCardTransactionCreate: true,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: true,
        summary: 'Grant the trial with reduced limits.',
      };
    case 'STEP_UP_MFA':
      return {
        rail,
        allowCardTransactionCreate: true,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: true,
        summary: 'Require a second authentication factor before continuing.',
      };
    case 'UPSELL_TEAM_SEATS':
      return {
        rail,
        allowCardTransactionCreate: true,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: true,
        summary: 'Keep the session; offer a team plan for the additional devices.',
      };
    case 'STANDARD_PRICE_ONLY':
      return {
        rail,
        allowCardTransactionCreate: true,
        requireThreeDSecureAuthenticatedBeforeCapture: false,
        applyIncentive: false,
        summary: 'Show the standard price; do not apply the regional discount.',
      };
  }
}

/** Everything the per-action rules need to know about the fired signals. */
interface Signals {
  families: SignalFamily[];
  reasons: string[];
  env: boolean;
  /** ENV fired on an integrity / automation probe, not only on network or TCP evidence. */
  envIntegrity: boolean;
  webdriver: boolean;
  id: boolean;
  disposableEmail: boolean;
  emailCollision: boolean;
  pay: boolean;
  graph: boolean;
  /** GRAPH has a cause other than a soft (fingerprint-only) poison match. */
  graphBeyondSoftPoison: boolean;
  softPoison: boolean;
  quarantinedHub: boolean;
  poison: boolean;
  accountVerified: boolean;
  noData: boolean;
}

function decidePayment(ctx: DecisionContext, s: Signals, rail: PaymentRail): DoormanVerdict {
  const action = ctx.action;
  const reasons = s.reasons;
  const declines = ctx.declines24hOnAccount ?? 0;
  const distinctDeclinedNames = ctx.distinctDeclinedCardholderHashes24h ?? 0;
  const isRefund = action === 'refund_request';
  const isCheckout = action === 'checkout';

  // Severe card-testing brute force overrides every form of trust.
  if (declines >= 8 || (declines >= 4 && distinctDeclinedNames >= 2)) {
    reasons.push('PAY_SEVERE_CARD_TESTING');
    return isRefund ? 'HOLD_MANUAL_REVIEW' : 'BLOCK';
  }

  if (s.poison) {
    if (ctx.accountManualVip === true) {
      reasons.push('POISON_VIP_MANUAL_REVIEW');
      return 'HOLD_MANUAL_REVIEW';
    }
    if (isRefund) {
      reasons.push('POISON_REFUND_MANUAL_REVIEW');
      return 'HOLD_MANUAL_REVIEW';
    }
    if (isCheckout) {
      reasons.push('POISON_NON_CARD_RAIL');
      return 'NON_CARD_RAIL_ONLY';
    }
    reasons.push('POISON_CARD_ACTION_BLOCK');
    return 'BLOCK';
  }

  // A zero-amount card setup without browser telemetry is the card-testing entry point.
  if (s.noData && (action === 'card_save' || action === 'atu_enable')) {
    reasons.push('NO_DATA_ZERO_DOLLAR_SETUP_BLOCK');
    return 'BLOCK';
  }

  const familyCount = s.families.length;
  // A soft poison match alone never costs a verified account its card rail.
  const payOrGraph = s.pay || (s.accountVerified ? s.graphBeyondSoftPoison : s.graph);
  const ironRule = familyCount >= 2 && payOrGraph;

  if (isRefund) {
    if (ironRule) {
      reasons.push('REFUND_MULTI_FAMILY_MANUAL_REVIEW');
      return 'HOLD_MANUAL_REVIEW';
    }
    return 'ALLOW';
  }

  const effectivelyVerifiedGood =
    s.accountVerified && (ctx.instrumentVerifiedGood === true || ctx.instrumentReissueContinuityMatch === true);
  const newInstrument = ctx.instrumentKnownToAccount !== true;

  if (effectivelyVerifiedGood) {
    // Trust is inherited by a new card only where the device itself is vouched for.
    if (newInstrument) {
      if (isCheckout && s.noData) {
        reasons.push('NO_DATA_NEW_INSTRUMENT_STEP_UP');
        return 'STEP_UP_3DS';
      }
      if (s.quarantinedHub) {
        reasons.push('HUB_QUARANTINE_NEW_INSTRUMENT_STEP_UP');
        return 'STEP_UP_3DS';
      }
      if (s.softPoison) {
        reasons.push('SOFT_POISON_NEW_INSTRUMENT_STEP_UP');
        return 'STEP_UP_3DS';
      }
    }
    reasons.push(familyCount > 0 ? 'VERIFIED_GOOD_OVERRIDE' : 'VERIFIED_GOOD');
    return 'ALLOW';
  }

  if (ironRule) {
    reasons.push('IRON_RULE_MULTI_FAMILY');
    return isCheckout ? 'NON_CARD_RAIL_ONLY' : 'BLOCK';
  }

  if (isCheckout && s.noData) {
    if (rail === 'paddle' && (s.id || s.pay)) {
      reasons.push('NO_DATA_PADDLE_RISK_NON_CARD_RAIL');
      return 'NON_CARD_RAIL_ONLY';
    }
    reasons.push('NO_DATA_CHECKOUT_STEP_UP');
    return 'STEP_UP_3DS';
  }

  if (familyCount > 0) {
    reasons.push(familyCount === 1 ? 'SINGLE_FAMILY_STEP_UP' : 'MULTI_FAMILY_WITHOUT_PAY_OR_GRAPH_STEP_UP');
    return 'STEP_UP_3DS';
  }
  return 'ALLOW';
}

/** Conditions that deny any incentive outright; the signal reason codes already name them. */
function incentiveDenied(ctx: DecisionContext, s: Signals): boolean {
  return (
    s.poison ||
    s.softPoison ||
    ctx.priorIncentiveClaimOnGraph === true ||
    ctx.incentiveClaimContention === true ||
    s.emailCollision ||
    s.disposableEmail ||
    s.quarantinedHub
  );
}

function decidePromo(ctx: DecisionContext, s: Signals): DoormanVerdict {
  const reasons = s.reasons;
  const deferred = ctx.isDeferredBonus === true;
  let deny = incentiveDenied(ctx, s);

  // A deferred bonus is credited only after a successful payment, so it cannot be farmed blind.
  if (ctx.sessionCompleteness !== 'complete' && !deferred) {
    reasons.push('INCENTIVE_INCOMPLETE_SESSION');
    deny = true;
  }
  if (
    !deferred &&
    ctx.taxonomy?.collisionTier === 'TIER_HIGH_COLLISION' &&
    !ctx.cookieId &&
    ctx.instrumentVerifiedGood !== true &&
    (ctx.collisionBucketSurgeExceeded === true || ctx.fundingType === 'prepaid' || ctx.fundingType === 'virtual')
  ) {
    reasons.push('INCENTIVE_HIGH_COLLISION_UNANCHORED');
    deny = true;
  }
  if (!deny && s.families.length >= 2) {
    reasons.push('INCENTIVE_MULTI_FAMILY_RISK');
    deny = true;
  }
  return deny ? 'DENY_INCENTIVE' : 'ALLOW';
}

function decideTrial(ctx: DecisionContext, s: Signals): DoormanVerdict {
  const reasons = s.reasons;
  if (incentiveDenied(ctx, s)) return 'DENY_INCENTIVE';

  let verify = false;
  if (ctx.sessionCompleteness !== 'complete') {
    reasons.push('TRIAL_INCOMPLETE_SESSION');
    verify = true;
  }
  if (
    ctx.taxonomy?.collisionTier === 'TIER_HIGH_COLLISION' &&
    !ctx.cookieId &&
    ctx.collisionBucketSurgeExceeded === true
  ) {
    reasons.push('TRIAL_HIGH_COLLISION_SURGE');
    verify = true;
  }
  const familyCount = s.families.length;
  const onlyMildEnv = familyCount === 1 && s.env && !s.envIntegrity;
  if (familyCount > 0 && !onlyMildEnv) {
    reasons.push('TRIAL_RISK_SIGNALS');
    verify = true;
  }
  if (verify) return 'STEP_UP_VERIFY';
  if (onlyMildEnv) {
    reasons.push('TRIAL_MILD_ENV_DEGRADED');
    return 'DEGRADED_TRIAL';
  }
  return 'ALLOW';
}

interface DeviceRegion {
  timezoneCountry: string | null;
  localeRegion: string | null;
}

function deviceRegion(ctx: DecisionContext): DeviceRegion {
  const hints = ctx.telemetry;
  const tax = ctx.taxonomy as TaxonomyWithExtras | null | undefined;
  return {
    timezoneCountry: hints?.intlTimezone ? timezoneToCountry(hints.intlTimezone) : (tax?.timezoneCountry ?? null),
    localeRegion: hints?.intlLocale ? localeToRegion(hints.intlLocale) : (tax?.localeRegion ?? null),
  };
}

function decidePricingTier(ctx: DecisionContext, s: Signals): DoormanVerdict {
  const requested = ctx.requestedPricingCountry;
  if (!requested) return 'ALLOW';
  const reasons = s.reasons;
  let standard = false;

  const region = deviceRegion(ctx);
  // The timezone is the device's region; the locale only stands in when the zone is unknown.
  const deviceCountry = region.timezoneCountry ?? region.localeRegion;
  if (deviceCountry !== null && !sameCountry(deviceCountry, requested)) {
    reasons.push(region.timezoneCountry !== null ? 'PPP_TIMEZONE_REGION_MISMATCH' : 'PPP_LOCALE_REGION_MISMATCH');
    standard = true;
  }

  const ip = ctx.ipInfo;
  if (ip && (ip.isVpn || ip.isProxy || ip.isHosting || ip.isTor || ip.isRelay)) {
    reasons.push('PPP_ANONYMIZED_IP');
    standard = true;
  }

  const history = ctx.historicalPrimaryCountry;
  const historyMatches = !!history && sameCountry(history, requested);
  if (history && !historyMatches) {
    reasons.push('PPP_HISTORICAL_COUNTRY_MISMATCH');
    standard = true;
  }

  const cardCountry = ctx.cardCountry;
  const cardMatches = !!cardCountry && sameCountry(cardCountry, requested);
  if (cardCountry && !cardMatches) {
    reasons.push('PPP_CARD_COUNTRY_MISMATCH');
    standard = true;
  }

  // Fewer signals never soften the verdict: with the collector stripped, the
  // regional price needs the account history or the card to vouch for the country.
  if (!standard && s.noData && deviceCountry === null && !historyMatches && !cardMatches) {
    reasons.push('PPP_REGION_UNCORROBORATED');
    standard = true;
  }
  return standard ? 'STANDARD_PRICE_ONLY' : 'ALLOW';
}

function decideSmsOtp(ctx: DecisionContext, s: Signals): DoormanVerdict {
  const reasons = s.reasons;
  let block = false;
  if (ctx.sessionCompleteness !== 'complete') {
    reasons.push('SMS_INCOMPLETE_SESSION');
    block = true;
  }
  if (ctx.picassoPassed === false) {
    reasons.push('SMS_RENDER_CHALLENGE_FAILED');
    block = true;
  }
  if ((ctx.smsDeviceOtpCount1h ?? 0) >= 4) {
    reasons.push('SMS_DEVICE_OTP_VELOCITY');
    block = true;
  }
  if ((ctx.smsSubnetOtpCount1h ?? 0) >= 10) {
    reasons.push('SMS_SUBNET_OTP_VELOCITY');
    block = true;
  }
  if (block) return 'BLOCK';

  const phoneCountry = ctx.smsPhoneCountry;
  if (phoneCountry && s.env) {
    const ipCountry = ctx.ipInfo?.country || null;
    const timezoneCountry = deviceRegion(ctx).timezoneCountry;
    const hasEvidence = ipCountry !== null || timezoneCountry !== null;
    const matchesIp = ipCountry !== null && sameCountry(phoneCountry, ipCountry);
    const matchesTimezone = timezoneCountry !== null && sameCountry(phoneCountry, timezoneCountry);
    if (hasEvidence && !matchesIp && !matchesTimezone) {
      reasons.push('SMS_PHONE_COUNTRY_MISMATCH');
      return 'STEP_UP_VERIFY';
    }
  }
  return 'ALLOW';
}

function decideLogin(ctx: DecisionContext, s: Signals): DoormanVerdict {
  const reasons = s.reasons;
  const allowlisted = ctx.isStaffAllowlistedDevice === true;
  const distinctAccounts = ctx.loginDistinctAccountsOnDevice1h ?? 0;
  if (!allowlisted && distinctAccounts >= 6) {
    reasons.push('LOGIN_CREDENTIAL_STUFFING_BLOCK');
    return 'BLOCK';
  }

  let mfa = false;
  if (!allowlisted && distinctAccounts >= 3) {
    reasons.push('LOGIN_MULTI_ACCOUNT_DEVICE');
    mfa = true;
  }
  if (s.quarantinedHub) {
    reasons.push('HUB_QUARANTINE_MFA');
    mfa = true;
  }
  const paidOrVerified = (ctx.accountCleanLtvCents ?? 0) > 0 || s.accountVerified;
  if (paidOrVerified) {
    if (ctx.isNewDeviceForPaidAccount === true && ctx.isUnusualCountryOrAsnForAccount === true) {
      reasons.push('ATO_NEW_DEVICE_UNUSUAL_NETWORK');
      mfa = true;
    }
    // Without telemetry the device cannot be recognized at all.
    if (ctx.action === 'sensitive_action' && s.noData) {
      reasons.push('NO_DATA_SENSITIVE_ACTION');
      mfa = true;
    }
  }
  if (mfa) return 'STEP_UP_MFA';
  if (s.noData) reasons.push('UNVERIFIED_ENV');
  return 'ALLOW';
}

function decideSignup(ctx: DecisionContext, s: Signals): DoormanVerdict {
  const reasons = s.reasons;
  if (ctx.picassoPassed === false && s.webdriver) {
    reasons.push('SIGNUP_BOT_FLOOD');
    return 'BLOCK';
  }
  if (s.disposableEmail && (ctx.mxDomainSignupSurgeCount ?? 0) >= 5) {
    reasons.push('SIGNUP_DISPOSABLE_DOMAIN_SURGE');
    return 'STEP_UP_VERIFY';
  }
  if (s.noData) reasons.push('UNVERIFIED_ENV');
  return 'ALLOW';
}

function collectEdgeReasons(ctx: DecisionContext): GraphEdgeExplanation[] {
  const hard = ctx.hardPoisonHits;
  const soft = ctx.softPoisonHits;
  const edges = ctx.edgeExplanations;
  const out: GraphEdgeExplanation[] = [];
  if (hard) for (const edge of hard) out.push(edge);
  if (soft) for (const edge of soft) out.push(edge);
  if (edges) {
    const poisonEdgeCount = out.length;
    for (const edge of edges) {
      let alreadyListed = false;
      for (let i = 0; i < poisonEdgeCount; i++) {
        if (out[i] === edge) {
          alreadyListed = true;
          break;
        }
      }
      if (!alreadyListed) out.push(edge);
    }
  }
  return out;
}

export function decideAction(ctx: DecisionContext): DecisionEvaluationResult {
  const action = ctx.action;
  const rail: PaymentRail = ctx.rail ?? 'other';
  const isShadow = ctx.mode === 'shadow';

  // Staff sessions are authenticated server-side by the merchant and are never scored.
  if (ctx.sessionRole === 'staff') {
    return {
      computedVerdict: 'ALLOW',
      returnedVerdict: 'ALLOW',
      isShadow,
      isHoldout: false,
      signalFamilies: [],
      reasonCodes: ['STAFF_SESSION_BYPASS'],
      riskScore: 0,
      railInstruction: buildRailInstruction('ALLOW', rail, 0, false),
      diagnostics: [],
      edgeReasons: [],
    };
  }

  const families: SignalFamily[] = [];
  const reasons: string[] = [];
  const diagnostics: ExpectedVsReceivedDiagnostic[] = [];

  const tax = ctx.taxonomy as TaxonomyWithExtras | null | undefined;
  const probes = tax?.probes;
  const hints = ctx.telemetry;
  const ip = ctx.ipInfo;
  const completeness = ctx.sessionCompleteness;
  const noData = completeness === 'no_data' || completeness === 'boot_only';
  const accountVerified = ctx.accountVerifiedGood === true || ctx.accountManualVip === true;

  // ---- ENV: one vote for the whole family, however many probes fire --------
  const webdriver = hints?.webdriver === true || probes?.webdriver === true;
  const automationGlobals = hints?.automationGlobals === true || probes?.automationGlobals === true;
  const cdpDetected = hints?.cdpDetected === true || probes?.cdpDetected === true;
  const picassoFailed = ctx.picassoPassed === false;
  let envIntegrity = false;
  let envNetwork = false;

  if (webdriver) {
    envIntegrity = true;
    reasons.push('ENV_WEBDRIVER');
    diagnostics.push(suspicious('navigator.webdriver', 'false', 'true'));
  }
  if (automationGlobals) {
    envIntegrity = true;
    reasons.push('ENV_AUTOMATION_GLOBALS');
    diagnostics.push(suspicious('automation_globals', 'absent', 'present'));
  }
  if (cdpDetected) {
    // An attached debugger alone is a developer with DevTools open. It counts
    // only next to automation, a headless renderer or absent human input cadence.
    const corroborated =
      webdriver ||
      automationGlobals ||
      picassoFailed ||
      tax?.isSoftwareOrVirtualGpu === true ||
      hints?.headlessDetected === true ||
      hints?.behavioralCadenceMissing === true ||
      completeness === 'partial_downgrade';
    if (corroborated) {
      envIntegrity = true;
      reasons.push('ENV_CDP_AUTOMATION');
      diagnostics.push(suspicious('cdp_runtime', 'no debugger protocol client', 'attached alongside automation or headless evidence'));
    } else {
      diagnostics.push(info('cdp_runtime', 'no debugger protocol client', 'attached without automation evidence (developer tools)'));
    }
  }
  if (hints?.workerMismatch === true || probes?.workerMismatch === true) {
    envIntegrity = true;
    reasons.push('ENV_WORKER_MISMATCH');
    diagnostics.push(suspicious('worker_scope', 'worker values equal to window values', 'mismatch'));
  }
  if (hints?.oopifViewportMismatch === true || probes?.oopifViewportMismatch === true) {
    envIntegrity = true;
    reasons.push('ENV_OOPIF_VIEWPORT_MISMATCH');
    diagnostics.push(suspicious('oopif_viewport', 'cross-origin frame metrics consistent with top frame', 'mismatch'));
  }
  if (hints?.canvasWebglMismatch === true || probes?.canvasWebglMismatch === true) {
    // Privacy browsers add canvas noise on purpose; only a standard browser is expected to be consistent.
    if (tax?.privacyBrowserFamily === 'standard') {
      envIntegrity = true;
      reasons.push('ENV_CANVAS_WEBGL_MISMATCH');
      diagnostics.push(suspicious('canvas_webgl', 'canvas output consistent with the WebGL renderer', 'mismatch'));
    } else {
      diagnostics.push(
        info('canvas_webgl', 'canvas output consistent with the WebGL renderer', `mismatch ignored (${tax?.privacyBrowserFamily ?? 'unclassified'} browser)`),
      );
    }
  }
  if (picassoFailed) {
    envIntegrity = true;
    reasons.push('ENV_RENDER_CHALLENGE_FAILED');
    diagnostics.push(suspicious('picasso_render', `trusted render hash for ${tax?.gpuClass ?? 'the reported GPU'}`, 'untrusted or missing hash'));
  }
  const tcpSynOs = ctx.tcpSynOs;
  if (tcpSynOs && tax && !(ip && (ip.isRelay || ip.isMobileCgnat || ip.isVpn || ip.isProxy))) {
    // Relays, carrier NAT, VPNs and proxies terminate TCP themselves, so their SYN says nothing about the device.
    const tcpFamily = kernelFamilyOfTcpOs(tcpSynOs);
    const uaFamily = kernelFamilyOfUaOs(tax.uaOs);
    if (tcpFamily !== null && uaFamily !== null && tcpFamily !== uaFamily) {
      envNetwork = true;
      reasons.push('ENV_TCP_OS_MISMATCH');
      diagnostics.push(suspicious('tcp_syn_os', tax.uaOs, tcpSynOs));
    }
  }
  if (ip) {
    if (ip.isHosting) {
      envNetwork = true;
      reasons.push('ENV_NETWORK_HOSTING');
    }
    if (ip.isVpn) {
      envNetwork = true;
      reasons.push('ENV_NETWORK_VPN');
    }
    if (ip.isProxy) {
      envNetwork = true;
      reasons.push('ENV_NETWORK_PROXY');
    }
    if (ip.isTor) {
      envNetwork = true;
      reasons.push('ENV_NETWORK_TOR');
    }
  }
  const env = envIntegrity || envNetwork;
  if (env) families.push('ENV');

  // ---- ID ---------------------------------------------------------------
  const email = ctx.emailInfo;
  const disposableEmail = email?.isDisposableDomain === true;
  const emailCollision = ctx.canonicalEmailCollisionWithOtherAccount === true;
  let id = false;
  if (disposableEmail) {
    id = true;
    reasons.push('ID_DISPOSABLE_EMAIL_DOMAIN');
  }
  if (emailCollision) {
    id = true;
    reasons.push('ID_CANONICAL_EMAIL_COLLISION');
  }
  if (email?.isGeneratedPattern === true && (ctx.mxDomainSignupSurgeCount ?? 0) >= 5) {
    id = true;
    reasons.push('ID_GENERATED_EMAIL_DOMAIN_SURGE');
  }
  if (id) families.push('ID');

  // ---- PAY --------------------------------------------------------------
  let pay = false;
  if ((ctx.declines24hOnAccount ?? 0) >= 3) {
    pay = true;
    reasons.push('PAY_DECLINE_STREAK');
  }
  if ((ctx.distinctDeclinedCardholderHashes24h ?? 0) >= 2) {
    pay = true;
    reasons.push('PAY_MULTIPLE_DECLINED_CARDHOLDERS');
  }
  if (ctx.cardholderMismatchAcrossAccounts === true) {
    pay = true;
    reasons.push('PAY_CARDHOLDER_MISMATCH_ACROSS_ACCOUNTS');
  }
  if (ctx.threeDsStatus === 'failed') {
    pay = true;
    reasons.push('PAY_3DS_FAILED');
  }
  const cardCountry = ctx.cardCountry;
  if (cardCountry) {
    const history = ctx.historicalPrimaryCountry;
    if (!(history && sameCountry(cardCountry, history))) {
      // The exit country of an anonymizing network is ENV evidence already and
      // must not count again here; fall back to the account's own history.
      const ipCountryUsable = !!ip && !!ip.country && !(ip.isVpn || ip.isProxy || ip.isHosting || ip.isTor || ip.isRelay);
      const mismatch = ipCountryUsable ? !sameCountry(cardCountry, ip!.country) : !!history;
      const knownTravelOrRelay = accountVerified && (ip?.isRelay === true || ctx.instrumentKnownToAccount === true);
      if (mismatch && !knownTravelOrRelay) {
        pay = true;
        reasons.push('PAY_CARD_COUNTRY_MISMATCH');
      }
    }
  }
  if (
    (ctx.fundingType === 'prepaid' ||
      ctx.fundingType === 'virtual' ||
      (ctx.walletType !== undefined && ctx.walletType !== 'none')) &&
    (isIncentiveAction(action) || !!ctx.incentiveScope) &&
    !(
      accountVerified ||
      ctx.instrumentVerifiedGood === true ||
      ctx.instrumentReissueContinuityMatch === true ||
      (ctx.accountCleanLtvCents ?? 0) > 0
    )
  ) {
    pay = true;
    reasons.push('PAY_UNANCHORED_INSTRUMENT_ON_INCENTIVE');
  }
  if (pay) families.push('PAY');

  // ---- GRAPH ------------------------------------------------------------
  const softPoison = (ctx.softPoisonHits?.length ?? 0) > 0;
  const quarantinedHub = ctx.isQuarantinedHubDevice === true && ctx.isStaffAllowlistedDevice !== true;
  const sameSessionMultiAccount = ctx.boundAccountMismatchInSameSession === true;
  let graphBeyondSoftPoison = false;
  if (ctx.priorIncentiveClaimOnGraph === true && (isIncentiveAction(action) || !!ctx.incentiveScope)) {
    graphBeyondSoftPoison = true;
    reasons.push('GRAPH_PRIOR_INCENTIVE_CLAIM');
  }
  if (ctx.incentiveClaimContention === true) {
    graphBeyondSoftPoison = true;
    reasons.push('GRAPH_INCENTIVE_CLAIM_CONTENTION');
  }
  if (sameSessionMultiAccount) {
    graphBeyondSoftPoison = true;
    reasons.push('GRAPH_SAME_SESSION_MULTI_ACCOUNT');
  }
  if (quarantinedHub) {
    graphBeyondSoftPoison = true;
    reasons.push('GRAPH_QUARANTINED_HUB_DEVICE');
  }
  if (softPoison) reasons.push('GRAPH_SOFT_POISON');
  const graph = graphBeyondSoftPoison || softPoison;
  if (graph) families.push('GRAPH');

  // ---- BEHAVIOR ---------------------------------------------------------
  let behavior = false;
  if (action === 'checkout' || action === 'card_save' || action === 'promo_apply') {
    const now = ctx.nowMs;
    const opened = ctx.pageOpenedAtMs;
    const created = ctx.accountCreatedAtMs;
    if ((opened != null && now - opened < FAST_COMPLETION_MS) || (created != null && now - created < FAST_COMPLETION_MS)) {
      behavior = true;
      reasons.push('BEHAVIOR_FAST_COMPLETION');
    }
  }
  if ((ctx.parallelCheckoutTabsCount1m ?? 0) >= 3) {
    behavior = true;
    reasons.push('BEHAVIOR_PARALLEL_CHECKOUT_TABS');
  }
  if (completeness === 'partial_downgrade') {
    behavior = true;
    reasons.push('BEHAVIOR_PARTIAL_DOWNGRADE');
  }
  if (behavior) families.push('BEHAVIOR');

  // ---- POISON -----------------------------------------------------------
  let poison = false;
  if ((ctx.hardPoisonHits?.length ?? 0) > 0) {
    poison = true;
    reasons.push('POISON_HARD_LINK');
  }
  if (ctx.accountCardsFrozen === true) {
    poison = true;
    reasons.push('POISON_ACCOUNT_CARDS_FROZEN');
  }
  if (poison) families.push('POISON');

  const signals: Signals = {
    families,
    reasons,
    env,
    envIntegrity,
    webdriver,
    id,
    disposableEmail,
    emailCollision,
    pay,
    graph,
    graphBeyondSoftPoison,
    softPoison,
    quarantinedHub,
    poison,
    accountVerified,
    noData,
  };

  let computedVerdict: DoormanVerdict;
  switch (action) {
    case 'checkout':
    case 'card_save':
    case 'atu_enable':
    case 'atu_charge':
    case 'refund_request':
      computedVerdict = decidePayment(ctx, signals, rail);
      break;
    case 'promo_apply':
    case 'bonus_claim':
      computedVerdict = decidePromo(ctx, signals);
      break;
    case 'trial_claim':
    case 'credit_grant':
      computedVerdict = decideTrial(ctx, signals);
      break;
    case 'pricing_tier_check':
      computedVerdict = decidePricingTier(ctx, signals);
      break;
    case 'sms_otp_send':
      computedVerdict = decideSmsOtp(ctx, signals);
      break;
    case 'login':
    case 'sensitive_action':
      computedVerdict = decideLogin(ctx, signals);
      break;
    case 'session_heartbeat':
      if (
        (ctx.distinctPhysicalDevices7d ?? 0) > (ctx.teamSeatLimit ?? 4) * 2 ||
        (ctx.concurrentDistantGeos7d ?? 0) >= 3
      ) {
        reasons.push('ACCOUNT_SHARING_SUSPECTED');
        computedVerdict = 'UPSELL_TEAM_SEATS';
      } else {
        computedVerdict = 'ALLOW';
      }
      break;
    case 'paywall_meter':
      if ((ctx.paywallMeterCount ?? 0) > (ctx.paywallMeterLimit ?? 3)) {
        reasons.push('PAYWALL_QUOTA_EXCEEDED');
        computedVerdict = 'DENY_INCENTIVE';
      } else {
        computedVerdict = 'ALLOW';
      }
      break;
    case 'signup':
      computedVerdict = decideSignup(ctx, signals);
      break;
    default:
      reasons.push('UNSUPPORTED_ACTION');
      computedVerdict = 'ALLOW';
  }

  // ---- Shadow & holdout ---------------------------------------------------
  let returnedVerdict = computedVerdict;
  let isHoldout = false;
  if (isShadow) {
    returnedVerdict = 'ALLOW';
  } else if (
    computedVerdict !== 'ALLOW' &&
    ctx.holdoutPct > 0 &&
    !poison &&
    isIncentiveAction(action) &&
    unitIntervalHash(ctx.holdoutSeedKey) < ctx.holdoutPct
  ) {
    isHoldout = true;
    returnedVerdict = 'ALLOW';
  }

  let riskScore = 0;
  for (const family of families) riskScore += RISK_WEIGHTS[family];
  if (riskScore > 100) riskScore = 100;

  // The instruction describes what the merchant is asked to execute, so it
  // follows the returned verdict: shadow and holdout traffic is never enforced.
  const railInstruction = buildRailInstruction(returnedVerdict, rail, families.length, poison);
  if (returnedVerdict !== computedVerdict) {
    railInstruction.summary = `${isShadow ? 'Shadow mode' : 'Holdout'}: not enforced (computed ${computedVerdict}). Proceed normally.`;
  }

  return {
    computedVerdict,
    returnedVerdict,
    isShadow,
    isHoldout,
    signalFamilies: families,
    reasonCodes: reasons,
    riskScore,
    railInstruction,
    diagnostics,
    edgeReasons: collectEdgeReasons(ctx),
  };
}
