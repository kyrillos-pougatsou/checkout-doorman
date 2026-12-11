/**
 * Shared immutable contract for Checkout Doorman Decision Engine (Stage 2).
 * Owned by Chief Architect — Track 2A implements `./index.ts` exporting functions
 * conforming to these exact types; Track 2B (Fastify Core API & Node SDK) and
 * Track 2C (Point-in-Time Replay) consume them directly.
 */

export type DoormanAction =
  | 'signup'
  | 'login'
  | 'sensitive_action'
  | 'sms_otp_send'
  | 'paywall_meter'
  | 'pricing_tier_check'
  | 'session_heartbeat'
  | 'trial_claim'
  | 'credit_grant'
  | 'promo_apply'
  | 'bonus_claim'
  | 'card_save'
  | 'atu_enable'
  | 'checkout'
  | 'atu_charge'
  | 'refund_request';

export type PaymentRail = 'stripe' | 'paddle' | 'paypal' | 'crypto' | 'bank_transfer' | 'other';

export type DoormanVerdict =
  | 'ALLOW'
  | 'DENY_INCENTIVE'
  | 'STEP_UP_VERIFY'
  | 'DEGRADED_TRIAL'
  | 'STEP_UP_3DS'
  | 'STEP_UP_MFA'
  | 'NON_CARD_RAIL_ONLY'
  | 'UPSELL_TEAM_SEATS'
  | 'STANDARD_PRICE_ONLY'
  | 'HOLD_MANUAL_REVIEW'
  | 'BLOCK';

export type SignalFamily = 'ENV' | 'ID' | 'PAY' | 'GRAPH' | 'BEHAVIOR' | 'POISON';

export type CollisionTier = 'TIER_HIGH_COLLISION' | 'TIER_DEDICATED_DESKTOP' | 'UNKNOWN';

export type PrivacyBrowserFamily = 'standard' | 'brave' | 'safari_afp' | 'firefox_rfp';

export type SessionCompleteness = 'no_data' | 'boot_only' | 'complete' | 'partial_downgrade';

export type BindingSource = 'server_signed' | 'client_unverified';

export interface ExpectedVsReceivedDiagnostic {
  probe: string;
  expected: string;
  received: string;
  severity: 'info' | 'suspicious';
}

export interface GraphEdgeExplanation {
  targetAccountId?: string;
  entityType: string;
  entityKeyPreview: string;
  minHops: number;
  pathStrength: 'hard' | 'soft';
  viaLinkTypes: string[];
  bindingSource: BindingSource;
  hasPoison: boolean;
  poisonStrength?: 'hard' | 'soft';
  poisonCategory?: string;
  hasPriorIncentiveClaim?: boolean;
}

export interface HardwareTelemetryInput {
  userAgent: string;
  platform?: string;
  gpuVendor?: string;
  gpuRenderer?: string;
  deviceMemoryGb?: number;
  hardwareConcurrency?: number;
  screenWidth?: number;
  screenHeight?: number;
  devicePixelRatio?: number;
  colorDepth?: number;
  intlTimezone?: string;
  intlLocale?: string;
  languages?: string[];
  maxTouchPoints?: number;
  braveDetected?: boolean;
  safariAfpDetected?: boolean;
  firefoxRfpDetected?: boolean;
  webdriver?: boolean;
  cdpDetected?: boolean;
  automationGlobals?: boolean;
  workerMismatch?: boolean;
  oopifViewportMismatch?: boolean;
  canvasWebglMismatch?: boolean;
  audioHash?: string;
  fontVectorHash?: string;
  fpuHash?: string;
  wasmCpuArch?: 'x86_64' | 'arm64' | 'unknown';
}

export interface HardwareTaxonomyResult {
  collisionTier: CollisionTier;
  privacyBrowserFamily: PrivacyBrowserFamily;
  gpuClass: string;
  uaOs: 'windows' | 'macos' | 'ios' | 'android' | 'linux' | 'chromeos' | 'unknown';
  isSoftwareOrVirtualGpu: boolean;
  isMobileOrStockApple: boolean;
  fpExact: string;
  fpStableHw: string;
}

export interface CanonicalEmailResult {
  rawDomain: string;
  canonicalEmail: string;
  canonicalHash: string;
  isDisposableDomain: boolean;
  isPrivacyRelayDomain: boolean;
  isGeneratedPattern: boolean;
}

export interface SealedTokenPayload {
  v: 1;
  siteId: string;
  sessionToken: string;
  cookieId: string | null;
  fastAllow: boolean;
  envClean: boolean;
  graphClean: boolean;
  collisionTier: CollisionTier;
  issuedAtMs: number;
  expMs: number;
}

export interface RailExecutionInstruction {
  rail: PaymentRail;
  allowCardTransactionCreate: boolean;
  requireThreeDSecureAuthenticatedBeforeCapture: boolean;
  rerouteToRail?: 'stripe_3ds_manual_capture' | 'crypto_or_bank_transfer';
  applyIncentive: boolean;
  summary: string;
}

export interface DecisionContextInput {
  siteId: string;
  action: DoormanAction;
  mode: 'shadow' | 'enforce';
  holdoutPct: number; // 0..1 (ignored when POISON fires)
  holdoutSeedKey: string;
  nowMs: number;

  // Session & network
  sessionCompleteness: SessionCompleteness;
  sessionRole?: 'customer' | 'staff';
  impersonatedBy?: string | null;
  cookieId?: string | null;
  boundAccountMismatchInSameSession?: boolean;
  isQuarantinedHubDevice?: boolean;
  isStaffAllowlistedDevice?: boolean;
  picassoPassed?: boolean | null; // null if not applicable / no_data
  taxonomy?: HardwareTaxonomyResult | null;
  tcpSynOs?: string | null;
  ja4?: string | null;
  ipInfo?: {
    ip: string;
    country: string;
    asn: number;
    isHosting: boolean;
    isVpn: boolean;
    isProxy: boolean;
    isTor: boolean;
    isRelay: boolean;
    isMobileCgnat: boolean;
    isCorroborationEligibleSubnet: boolean;
  } | null;

  // Identity
  accountId?: string | null;
  accountCreatedAtMs?: number | null;
  emailInfo?: CanonicalEmailResult | null;
  canonicalEmailCollisionWithOtherAccount?: boolean;
  mxDomainSignupSurgeCount?: number;
  smsPhoneCountry?: string | null;
  smsDeviceOtpCount1h?: number;
  smsSubnetOtpCount1h?: number;

  // Account & Instrument Maturity
  accountVerifiedGood?: boolean;
  accountManualVip?: boolean;
  accountCleanLtvCents?: number;
  accountCardsFrozen?: boolean;
  instrumentKnownToAccount?: boolean;
  instrumentVerifiedGood?: boolean;
  instrumentReissueContinuityMatch?: boolean;
  rail?: PaymentRail;
  amountCents?: number;
  currency?: string;
  cardCountry?: string | null;
  fundingType?: 'credit' | 'debit' | 'prepaid' | 'virtual' | 'unknown';
  walletType?: 'none' | 'apple_pay' | 'google_pay' | 'paypal_wallet' | 'other';
  threeDsStatus?: 'authenticated' | 'attempted' | 'not_supported' | 'failed' | 'none';
  declines24hOnAccount?: number;
  distinctDeclinedCardholderHashes24h?: number;
  cardholderMismatchAcrossAccounts?: boolean;

  // Graph & Poison & Quotas
  hardPoisonHits?: GraphEdgeExplanation[];
  softPoisonHits?: GraphEdgeExplanation[];
  priorIncentiveClaimOnGraph?: boolean;
  incentiveClaimContention?: boolean;
  incentiveScope?: string | null;
  isDeferredBonus?: boolean;
  collisionBucketSurgeExceeded?: boolean;
  edgeExplanations?: GraphEdgeExplanation[];

  // Behavior & Use-Case Specifics
  pageOpenedAtMs?: number | null;
  parallelCheckoutTabsCount1m?: number;
  loginDistinctAccountsOnDevice1h?: number;
  isNewDeviceForPaidAccount?: boolean;
  isUnusualCountryOrAsnForAccount?: boolean;
  distinctPhysicalDevices7d?: number;
  concurrentDistantGeos7d?: number;
  teamSeatLimit?: number;
  requestedPricingCountry?: string | null;
  historicalPrimaryCountry?: string | null;
  paywallMeterCount?: number;
  paywallMeterLimit?: number;
}

export interface DecisionEvaluationResult {
  computedVerdict: DoormanVerdict;
  returnedVerdict: DoormanVerdict;
  isShadow: boolean;
  isHoldout: boolean;
  signalFamilies: SignalFamily[];
  reasonCodes: string[];
  riskScore: number; // diagnostic only, NEVER used as a naive score > 70 cap
  railInstruction: RailExecutionInstruction;
  diagnostics: ExpectedVsReceivedDiagnostic[];
  edgeReasons: GraphEdgeExplanation[];
}

export interface PreemptiveRefundEvInput {
  amountCents: number;
  feeLossCents: number;
  pDispute: number;
  disputeFeeCents: number;
  ratioPenaltyCents: number;
  autoRefundMaxCents: number;
  linkStrength: 'hard' | 'soft';
  cardholderMismatch: boolean;
  siblingIsVerifiedWhale: boolean;
}

export interface PreemptiveRefundEvResult {
  shouldQueue: boolean;
  recommendation: 'AUTO_PREEMPTIVE_REFUND' | 'REVIEW_PREEMPTIVE_REFUND' | 'SKIP';
  refundCostCents: number;
  keepExpectedLossCents: number;
  rationale: string;
}
