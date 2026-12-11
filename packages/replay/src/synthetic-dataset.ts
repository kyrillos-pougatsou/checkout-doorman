/**
 * Deterministic synthetic benchmark: a 60-day SaaS checkout timeline with
 * every archetype the replay is meant to tell apart.
 *
 * Everything here is invented. Mailbox domains are `.test` names, addresses
 * come from documentation / shared address space (192.0.2.0/24,
 * 198.51.100.0/24, 203.0.113.0/24, 100.64.0.0/16) and amounts are generic
 * price points. The numeric range of an address carries no meaning by itself:
 * what the engine reads are the `ipInfo` flags next to it.
 *
 * Honest population
 *   legit_regular           desktop / Mac / Brave buyers, a shared-laptop household,
 *                           a false fraud dispute that is later won, a service dispute
 *   legit_whale             high-value repeat buyers: card reissues, service disputes,
 *                           one on an antidetect browser behind a proxy, a company team
 *   legit_antidetect_buyer  antidetect browser + proxy, nothing else wrong
 *   legit_rdp_whale         Windows servers over RDP: same software renderer, same
 *                           hosting subnet and same fingerprint as a card tester
 *   legit_mobile_safari     stock iPhones behind carrier NAT, identical fingerprints
 *   support                 a flagged staff rep in 7 accounts, and an unflagged support
 *                           desk in 6 accounts, one of which belongs to a fraudster
 *
 * Fraud population
 *   fraud_ring              four workstations chained by shared pool accounts; the
 *                           last one clears cookies, so only its fingerprint links
 *   fraud_card_tester       single accounts firing ~30 attempts in minutes
 *   fraud_antidetect_ring   fresh profile per account on rotating throwaway domains,
 *                           stolen cards reused across neighbouring accounts
 *   fraud_quiet_first_timer one clean-looking payment each: invisible before the dispute
 */

import type { HardwareTelemetryInput, PaymentRail } from '../../core/src/engine/types.ts';
import type { ReplayConfigInput } from './causal-state.ts';
import { sortTimeline } from './events.ts';
import type {
  CheckoutAttemptEvent,
  FeedbackType,
  GroundTruthLabel,
  ReplayCardInput,
  ReplayCheckoutAction,
  ReplayIpInfo,
  ReplayTimelineEvent,
  ThreeDsStatus,
} from './events.ts';

export const SYNTHETIC_SEED = 42;
/** Day 0 of the synthetic timeline. */
export const SYNTHETIC_T0_MS = Date.UTC(2026, 0, 5);
export const SYNTHETIC_WINDOW_DAYS = 60;

const DAY = 86_400_000;
const SECOND = 1000;

/** The synthetic "big mailbox provider": never a new-domain signup surge. */
export const SYNTHETIC_ESTABLISHED_EMAIL_DOMAINS: readonly string[] = ['example.test'];

export interface SyntheticScenario {
  ring: {
    /** Station index 4 is the oldest, 1 the newest; accounts that only ever used that station. */
    stationAccountIds: Record<1 | 2 | 3 | 4, string[]>;
    bridgeAccountIds: string[];
  };
  rdp: { whaleAccountIds: string[]; carderAccountId: string };
  staff: { cookieId: string; visitedAccountIds: string[] };
  supportHub: { cookieId: string; honestAccountIds: string[]; fraudAccountId: string };
  disputeWon: { accountId: string; partnerAccountId: string; paymentId: string; poisonedAtMs: number; wonAtMs: number };
  serviceDisputeAccountIds: string[];
  reissuedWhaleAccountIds: string[];
  cardTesterAccountIds: string[];
  antidetectRingAccountIds: string[];
  quietFirstTimerAccountIds: string[];
}

export interface SyntheticDataset {
  name: string;
  seed: number;
  t0Ms: number;
  /** Sorted for replay. */
  events: ReplayTimelineEvent[];
  /** Replay settings that belong to this dataset. */
  replayConfig: ReplayConfigInput;
  scenario: SyntheticScenario;
}

// ---------------------------------------------------------------------------
// Deterministic randomness
// ---------------------------------------------------------------------------

class Rng {
  private state: number;

  constructor(seed: number) {
    this.state = seed >>> 0;
  }

  /** mulberry32 */
  next(): number {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = this.state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  range(min: number, max: number): number {
    return min + this.next() * (max - min);
  }

  int(min: number, max: number): number {
    return Math.floor(this.range(min, max + 1));
  }

  chance(p: number): boolean {
    return this.next() < p;
  }

  pick<T>(items: readonly T[]): T {
    return items[Math.floor(this.next() * items.length)]!;
  }

  hex(length: number): string {
    let out = '';
    while (out.length < length) out += Math.floor(this.next() * 16).toString(16);
    return out;
  }
}

// ---------------------------------------------------------------------------
// Building blocks
// ---------------------------------------------------------------------------

const FIRST_NAMES = [
  'olivia', 'liam', 'emma', 'noah', 'ava', 'ethan', 'mia', 'lucas', 'isla', 'mason',
  'sofia', 'logan', 'amelia', 'elijah', 'harper', 'james', 'evelyn', 'aiden', 'abigail', 'jacob',
  'emily', 'daniel', 'ella', 'henry', 'avery', 'samuel', 'scarlett', 'david', 'grace', 'joseph',
  'chloe', 'carter', 'victoria', 'owen', 'riley', 'wyatt', 'aria', 'julian', 'lily', 'leo',
] as const;

const LAST_NAMES = [
  'martin', 'cooper', 'bailey', 'reed', 'morgan', 'bell', 'murphy', 'rivera', 'cook', 'rogers',
  'peterson', 'gray', 'ramirez', 'james', 'watson', 'brooks', 'kelly', 'sanders', 'price', 'bennett',
  'wood', 'barnes', 'ross', 'henderson', 'coleman', 'jenkins', 'perry', 'powell', 'long', 'patterson',
  'hughes', 'flores', 'butler', 'simmons', 'foster', 'gonzales', 'bryant', 'alexander', 'russell', 'hayes',
] as const;

interface Locale {
  country: string;
  timezone: string;
  locale: string;
}

const LOCALES: readonly Locale[] = [
  { country: 'US', timezone: 'America/New_York', locale: 'en-US' },
  { country: 'US', timezone: 'America/Chicago', locale: 'en-US' },
  { country: 'US', timezone: 'America/Los_Angeles', locale: 'en-US' },
  { country: 'US', timezone: 'America/New_York', locale: 'en-US' },
  { country: 'GB', timezone: 'Europe/London', locale: 'en-GB' },
  { country: 'DE', timezone: 'Europe/Berlin', locale: 'de-DE' },
  { country: 'CA', timezone: 'America/Toronto', locale: 'en-CA' },
];
const US_EAST: Locale = LOCALES[0]!;

const UA_WINDOWS =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36';
const UA_MAC =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36';
const UA_IPHONE =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1';

const DESKTOP_GPUS: readonly (readonly [vendor: string, renderer: string])[] = [
  ['Google Inc. (NVIDIA)', 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)'],
  ['Google Inc. (NVIDIA)', 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002503) Direct3D11 vs_5_0 ps_5_0, D3D11)'],
  ['Google Inc. (NVIDIA)', 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x000021C4) Direct3D11 vs_5_0 ps_5_0, D3D11)'],
  ['Google Inc. (AMD)', 'ANGLE (AMD, AMD Radeon RX 6600 XT (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)'],
  ['Google Inc. (AMD)', 'ANGLE (AMD, AMD Radeon RX 580 Series (0x000067DF) Direct3D11 vs_5_0 ps_5_0, D3D11)'],
  ['Google Inc. (Intel)', 'ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics (0x000056A1) Direct3D11 vs_5_0 ps_5_0, D3D11)'],
];

const DESKTOP_SCREENS: readonly (readonly [number, number])[] = [
  [1920, 1080],
  [2560, 1440],
  [3440, 1440],
  [1920, 1200],
];

/** Windows Server over RDP: the software renderer every such machine reports. */
const RDP_TELEMETRY: HardwareTelemetryInput = {
  userAgent: UA_WINDOWS,
  platform: 'Win32',
  gpuVendor: 'Google Inc. (Microsoft)',
  gpuRenderer: 'ANGLE (Microsoft, Microsoft Basic Render Driver (0x0000008C) Direct3D11 vs_5_0 ps_5_0, D3D11)',
  deviceMemoryGb: 8,
  hardwareConcurrency: 4,
  screenWidth: 1920,
  screenHeight: 1080,
  devicePixelRatio: 1,
  colorDepth: 24,
  intlTimezone: 'UTC',
  intlLocale: 'en-US',
  languages: ['en-US', 'en'],
  maxTouchPoints: 0,
  audioHash: 'aud_basic_render_server_image',
  fontVectorHash: 'fnt_windows_server_default',
  wasmCpuArch: 'x86_64',
};

interface Person {
  first: string;
  last: string;
  locale: Locale;
  cardholderHash: string;
}

interface Device {
  cookieId: string;
  telemetry: HardwareTelemetryInput | undefined;
  ip: () => ReplayIpInfo;
}

interface Account {
  accountId: string;
  createdAtMs: number;
  email: string;
  person: Person;
  label: GroundTruthLabel;
  device: Device;
  card: ReplayCardInput;
  rail: PaymentRail;
}

interface AttemptSpec {
  account: Account;
  tsMs: number;
  amountCents: number;
  outcome?: 'succeeded' | 'failed';
  declineCode?: string;
  action?: ReplayCheckoutAction;
  /** Seconds between opening the page and submitting. */
  dwellSeconds?: number;
  threeDs?: ThreeDsStatus;
  /** Overrides, e.g. for a support desk acting inside the customer's account. */
  device?: Device;
  card?: ReplayCardInput;
  sessionRole?: 'customer' | 'staff';
  sessionToken?: string;
  label?: GroundTruthLabel;
}

class Builder {
  readonly rng: Rng;
  readonly events: ReplayTimelineEvent[] = [];
  private accountSeq = 0;
  private paymentSeq = 0;
  private feedbackSeq = 0;
  private residentialSeq = 0;
  private proxySeq = 0;
  private readonly usedEmails = new Set<string>();

  constructor(seed: number) {
    this.rng = new Rng(seed);
  }

  at(day: number): number {
    return SYNTHETIC_T0_MS + Math.round(day * DAY);
  }

  // --- people and identities ---

  person(locale?: Locale): Person {
    return {
      first: this.rng.pick(FIRST_NAMES),
      last: this.rng.pick(LAST_NAMES),
      locale: locale ?? this.rng.pick(LOCALES),
      cardholderHash: `ch_${this.rng.hex(24)}`,
    };
  }

  /** A mailbox that looks like a person chose it. */
  humanEmail(person: Person, domain = 'example.test'): string {
    const styles = [
      `${person.first}.${person.last}`,
      `${person.first}${person.last}`,
      `${person.first[0]}.${person.last}`,
      `${person.first}.${person.last[0]}`,
      `${person.last}.${person.first}`,
    ];
    for (let attempt = 0; ; attempt++) {
      const base = styles[attempt % styles.length]!;
      const local = attempt < styles.length ? base : `${base}${this.rng.int(1, 99)}`;
      const email = `${local}@${domain}`;
      if (!this.usedEmails.has(email)) {
        this.usedEmails.add(email);
        return email;
      }
    }
  }

  /** A mailbox that a script generated. */
  generatedEmail(domain: string): string {
    const consonants = 'bcdfghjklmnpqrstvwxz';
    let local = '';
    for (let i = 0; i < 7; i++) local += consonants[this.rng.int(0, consonants.length - 1)];
    return `${local}${this.rng.int(100000, 999999)}@${domain}`;
  }

  // --- networks ---

  /** A new residential line: its own /24, eligible as a corroborating anchor. */
  private residentialSubnet(): number {
    // 100.64.0-15.x is kept for the carrier-NAT pools.
    const subnet = 16 + this.residentialSeq++;
    if (subnet > 255) throw new Error('synthetic dataset ran out of residential /24 subnets');
    return subnet;
  }

  private residentialIp(subnet: number, country: string): ReplayIpInfo {
    return {
      ip: `100.64.${subnet}.${this.rng.int(2, 250)}`,
      country,
      asn: 64496 + (subnet % 8),
      isHosting: false,
      isVpn: false,
      isProxy: false,
      isTor: false,
      isRelay: false,
      isMobileCgnat: false,
      isCorroborationEligibleSubnet: true,
    };
  }

  /** A household line with a fixed address. */
  stableResidential(country: string): () => ReplayIpInfo {
    const ip = this.residentialIp(this.residentialSubnet(), country);
    return () => ip;
  }

  /**
   * A sticky residential proxy exit the IP intelligence does not recognise:
   * one clean-looking /24 per profile, a different host on every request.
   */
  stickyResidentialExit(country: string): () => ReplayIpInfo {
    const subnet = this.residentialSubnet();
    return () => this.residentialIp(subnet, country);
  }

  /** A proxy exit the IP intelligence knows about. */
  detectedProxy(country: string): () => ReplayIpInfo {
    const host = 2 + (this.proxySeq++ % 250);
    const ip: ReplayIpInfo = {
      ip: `198.51.100.${host}`,
      country,
      asn: 64505,
      isHosting: false,
      isVpn: false,
      isProxy: true,
      isTor: false,
      isRelay: false,
      isMobileCgnat: false,
      isCorroborationEligibleSubnet: false,
    };
    return () => ip;
  }

  hosting(host: number, country: string): () => ReplayIpInfo {
    const ip: ReplayIpInfo = {
      ip: `203.0.113.${host}`,
      country,
      asn: 64510,
      isHosting: true,
      isVpn: false,
      isProxy: false,
      isTor: false,
      isRelay: false,
      isMobileCgnat: false,
      isCorroborationEligibleSubnet: false,
    };
    return () => ip;
  }

  carrierNat(pool: number, country: string): () => ReplayIpInfo {
    return () => ({
      ip: `100.64.${pool}.${this.rng.int(2, 14)}`,
      country,
      asn: 64511,
      isHosting: false,
      isVpn: false,
      isProxy: false,
      isTor: false,
      isRelay: false,
      isMobileCgnat: true,
      isCorroborationEligibleSubnet: false,
    });
  }

  office(host: number): () => ReplayIpInfo {
    const ip: ReplayIpInfo = {
      ip: `192.0.2.${host}`,
      country: 'US',
      asn: 64500,
      isHosting: false,
      isVpn: false,
      isProxy: false,
      isTor: false,
      isRelay: false,
      isMobileCgnat: false,
      isCorroborationEligibleSubnet: true,
    };
    return () => ip;
  }

  // --- devices ---

  cookie(): string {
    return `dm_ck_${this.rng.hex(32)}`;
  }

  desktopTelemetry(locale: Locale, extra: Partial<HardwareTelemetryInput> = {}): HardwareTelemetryInput {
    const [gpuVendor, gpuRenderer] = this.rng.pick(DESKTOP_GPUS);
    const [screenWidth, screenHeight] = this.rng.pick(DESKTOP_SCREENS);
    return {
      userAgent: UA_WINDOWS,
      platform: 'Win32',
      gpuVendor,
      gpuRenderer,
      deviceMemoryGb: this.rng.pick([8, 16, 32]),
      hardwareConcurrency: this.rng.pick([8, 12, 16, 24]),
      screenWidth,
      screenHeight,
      devicePixelRatio: 1,
      colorDepth: 24,
      intlTimezone: locale.timezone,
      intlLocale: locale.locale,
      languages: [locale.locale, 'en'],
      maxTouchPoints: 0,
      audioHash: `aud_${this.rng.hex(16)}`,
      fontVectorHash: `fnt_${this.rng.hex(16)}`,
      wasmCpuArch: 'x86_64',
      ...extra,
    };
  }

  /** Apple Silicon laptops of one model report the same hardware. */
  macTelemetry(locale: Locale): HardwareTelemetryInput {
    return {
      userAgent: UA_MAC,
      platform: 'MacIntel',
      gpuVendor: 'Google Inc. (Apple)',
      gpuRenderer: 'ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)',
      deviceMemoryGb: 8,
      hardwareConcurrency: 8,
      screenWidth: 1470,
      screenHeight: 956,
      devicePixelRatio: 2,
      colorDepth: 30,
      intlTimezone: locale.timezone,
      intlLocale: locale.locale,
      languages: [locale.locale, 'en'],
      maxTouchPoints: 0,
      audioHash: 'aud_apple_silicon_m2',
      fontVectorHash: 'fnt_macos_default',
      wasmCpuArch: 'arm64',
    };
  }

  iphoneTelemetry(locale: Locale, afp: boolean): HardwareTelemetryInput {
    return {
      userAgent: UA_IPHONE,
      platform: 'iPhone',
      gpuVendor: 'Apple Inc.',
      gpuRenderer: 'Apple GPU',
      hardwareConcurrency: 6,
      screenWidth: 393,
      screenHeight: 852,
      devicePixelRatio: 3,
      colorDepth: 24,
      intlTimezone: locale.timezone,
      intlLocale: locale.locale,
      languages: [locale.locale],
      maxTouchPoints: 5,
      safariAfpDetected: afp,
      audioHash: 'aud_ios_default',
      fontVectorHash: 'fnt_ios_default',
      wasmCpuArch: 'arm64',
    };
  }

  /** An antidetect profile the collector sees through. */
  antidetectTelemetry(locale: Locale): HardwareTelemetryInput {
    return this.desktopTelemetry(locale, { canvasWebglMismatch: true, workerMismatch: this.rng.chance(0.5) });
  }

  // --- accounts, cards, events ---

  card(person: Person, overrides: Partial<ReplayCardInput> = {}): ReplayCardInput {
    return {
      pspCardFp: `acct_synth:fp_${this.rng.hex(16)}`,
      brand: this.rng.pick(['visa', 'visa', 'mastercard', 'amex']),
      last4: String(this.rng.int(0, 9999)).padStart(4, '0'),
      expYm: `20${this.rng.int(27, 30)}-${String(this.rng.int(1, 12)).padStart(2, '0')}`,
      country: person.locale.country,
      fundingType: this.rng.chance(0.7) ? 'credit' : 'debit',
      cardholderHash: person.cardholderHash,
      ...overrides,
    };
  }

  /** The same cardholder's replacement card: new number and expiry, same brand and country. */
  reissuedCard(previous: ReplayCardInput): ReplayCardInput {
    return {
      ...previous,
      pspCardFp: `acct_synth:fp_${this.rng.hex(16)}`,
      last4: String(this.rng.int(0, 9999)).padStart(4, '0'),
      expYm: '2031-06',
    };
  }

  /** A rail without card fingerprints: only brand, last four and expiry are known. */
  weakTupleCard(person: Person): ReplayCardInput {
    const brand = this.rng.pick(['visa', 'mastercard']);
    const last4 = String(this.rng.int(0, 9999)).padStart(4, '0');
    const expYm = `20${this.rng.int(27, 30)}-${String(this.rng.int(1, 12)).padStart(2, '0')}`;
    return { weakTuple: `${brand}:${last4}:${expYm}`, brand, last4, expYm, cardholderHash: person.cardholderHash };
  }

  account(spec: {
    prefix: string;
    label: GroundTruthLabel;
    createdDay: number;
    person: Person;
    email: string;
    device: Device;
    card?: ReplayCardInput;
    rail?: PaymentRail;
  }): Account {
    const rail = spec.rail ?? 'stripe';
    return {
      accountId: `acct_${spec.prefix}_${String(++this.accountSeq).padStart(4, '0')}`,
      createdAtMs: this.at(spec.createdDay),
      email: spec.email,
      person: spec.person,
      label: spec.label,
      device: spec.device,
      card: spec.card ?? (rail === 'paddle' ? this.weakTupleCard(spec.person) : this.card(spec.person)),
      rail,
    };
  }

  attempt(spec: AttemptSpec): string {
    const { account } = spec;
    const device = spec.device ?? account.device;
    const outcome = spec.outcome ?? 'succeeded';
    const paymentId = `pay_${String(++this.paymentSeq).padStart(5, '0')}`;
    const irreversible = account.rail === 'crypto' || account.rail === 'bank_transfer';
    const card = irreversible ? undefined : { ...(spec.card ?? account.card), threeDsStatus: spec.threeDs ?? 'none' };
    const event: CheckoutAttemptEvent = {
      kind: 'checkout_attempt',
      tsMs: spec.tsMs,
      paymentId,
      accountId: account.accountId,
      accountCreatedAtMs: account.createdAtMs,
      pageOpenedAtMs: spec.tsMs - Math.round((spec.dwellSeconds ?? this.rng.range(45, 420)) * SECOND),
      action: spec.action ?? 'checkout',
      rail: account.rail,
      amountCents: spec.amountCents,
      email: account.email,
      cookieId: device.cookieId,
      sessionToken: spec.sessionToken ?? `ev_${this.rng.hex(32)}`,
      sessionRole: spec.sessionRole ?? 'customer',
      telemetry: device.telemetry,
      ipInfo: device.ip(),
      card,
      paymentOutcome: outcome,
      declineCode: outcome === 'failed' ? (spec.declineCode ?? 'card_declined') : undefined,
      groundTruthLabel: spec.label ?? account.label,
    };
    this.events.push(JSON.parse(JSON.stringify(event)) as CheckoutAttemptEvent);
    return paymentId;
  }

  feedback(
    paymentId: string,
    accountId: string,
    tsMs: number,
    feedbackType: FeedbackType,
    isFraudReason: boolean,
    reasonCode: string,
  ): void {
    this.events.push({
      kind: 'feedback_arrival',
      tsMs,
      feedbackId: `fb_${String(++this.feedbackSeq).padStart(5, '0')}`,
      paymentId,
      accountId,
      feedbackType,
      reasonCode,
      isFraudReason,
    });
  }

  /** A fraud chargeback `lagDays` after the payment, optionally preceded by an early fraud alert. */
  fraudDispute(paymentId: string, accountId: string, paidAtMs: number, lagDays: number, withEarlyAlert = false): void {
    if (withEarlyAlert && lagDays > 9) {
      const alertLag = this.rng.range(5, Math.min(9, lagDays - 2));
      this.feedback(paymentId, accountId, paidAtMs + Math.round(alertLag * DAY), 'early_fraud_alert', true, 'tc40');
    }
    this.feedback(paymentId, accountId, paidAtMs + Math.round(lagDays * DAY), 'dispute_opened', true, 'fraudulent');
  }
}

// ---------------------------------------------------------------------------
// Honest population
// ---------------------------------------------------------------------------

const REGULAR_PRICES = [900, 1900, 1900, 2900, 2900, 4900, 4900, 9900] as const;
const WHALE_PRICES = [25_000, 49_000, 49_000, 99_000, 150_000, 240_000] as const;

interface RegularOptions {
  preexisting?: boolean;
  firstPayDay?: number;
  deviceKind?: 'desktop' | 'mac' | 'brave' | 'none';
  rail?: PaymentRail;
  firstThreeDs?: ThreeDsStatus;
  allowPromo?: boolean;
  allowDeclines?: boolean;
  maxPayments?: number;
}

function regularDevice(b: Builder, person: Person, kind: 'desktop' | 'mac' | 'brave' | 'none'): Device {
  const telemetry =
    kind === 'none'
      ? undefined
      : kind === 'mac'
        ? b.macTelemetry(person.locale)
        : b.desktopTelemetry(person.locale, kind === 'brave' ? { braveDetected: true } : {});
  return { cookieId: b.cookie(), telemetry, ip: b.stableResidential(person.locale.country) };
}

/** A regular buyer with roughly monthly payments. Returns the account and its payment ids. */
function addRegular(b: Builder, options: RegularOptions = {}): { account: Account; paymentIds: string[] } {
  const rng = b.rng;
  const person = b.person();
  const preexisting = options.preexisting ?? rng.chance(0.55);
  const createdDay = preexisting ? -rng.int(20, 300) : rng.range(0, 54);
  const firstPayDay =
    options.firstPayDay ??
    (preexisting ? rng.range(0.2, 40) : createdDay + (rng.chance(0.6) ? rng.range(0.004, 0.2) : rng.range(0.2, 3)));
  const roll = rng.next();
  const deviceKind = options.deviceKind ?? (roll < 0.56 ? 'desktop' : roll < 0.8 ? 'mac' : roll < 0.95 ? 'brave' : 'none');
  const railRoll = rng.next();
  const rail = options.rail ?? (railRoll < 0.84 ? 'stripe' : railRoll < 0.94 ? 'paddle' : 'crypto');
  const account = b.account({
    prefix: 'reg',
    label: 'legit_regular',
    createdDay,
    person,
    email: b.humanEmail(person),
    device: regularDevice(b, person, deviceKind),
    rail,
  });
  const price = rng.pick(REGULAR_PRICES);
  const paymentIds: string[] = [];
  let day = firstPayDay;
  for (let n = 0; n < (options.maxPayments ?? 3) && day < SYNTHETIC_WINDOW_DAYS; n++) {
    const tsMs = b.at(day);
    if ((options.allowDeclines ?? true) && rng.chance(0.06)) {
      b.attempt({
        account,
        tsMs: tsMs - Math.round(rng.range(90, 200) * SECOND),
        amountCents: price,
        outcome: 'failed',
        declineCode: 'insufficient_funds',
      });
    }
    const promo = n === 0 && !preexisting && deviceKind !== 'none' && (options.allowPromo ?? true) && rng.chance(0.3);
    paymentIds.push(
      b.attempt({
        account,
        tsMs,
        amountCents: price,
        action: promo ? 'promo_apply' : 'checkout',
        threeDs: n === 0 && options.firstThreeDs ? options.firstThreeDs : rng.chance(0.15) ? 'authenticated' : 'none',
      }),
    );
    day += rng.range(28.5, 31);
  }
  return { account, paymentIds };
}

function addWhales(b: Builder): { whales: Account[]; reissued: string[]; serviceDisputed: string[] } {
  const rng = b.rng;
  const whales: Account[] = [];
  const reissued: string[] = [];
  const serviceDisputed: string[] = [];
  for (let i = 0; i < 12; i++) {
    const person = b.person(i === 10 ? US_EAST : undefined);
    const onTeamDomain = i >= 7 && i <= 9;
    let device: Device;
    if (i === 10) {
      // An honest whale who works from an antidetect browser behind a proxy.
      device = { cookieId: b.cookie(), telemetry: b.antidetectTelemetry(person.locale), ip: b.detectedProxy('US') };
    } else if (i === 4 || i === 5) {
      device = regularDevice(b, person, 'mac');
    } else {
      device = regularDevice(b, person, 'desktop');
    }
    const account = b.account({
      prefix: 'whale',
      label: 'legit_whale',
      createdDay: -rng.int(60, 400),
      person,
      email: b.humanEmail(person, onTeamDomain ? 'corp-buyer.test' : 'example.test'),
      device,
    });
    whales.push(account);

    const price = rng.pick(WHALE_PRICES);
    let card = account.card;
    let day = rng.range(0.5, 6);
    for (let n = 0; day < SYNTHETIC_WINDOW_DAYS; n++) {
      if (i < 4 && n === 2) {
        card = b.reissuedCard(card);
        reissued.push(account.accountId);
      }
      // Whales 8 and 9 never authenticate with 3DS: they mature by age alone.
      const threeDs: ThreeDsStatus = n === 0 && i !== 8 && i !== 9 ? 'authenticated' : 'none';
      // Whale 6 pays once with the collector blocked, on a card the account already used.
      const blindDevice: Device | undefined =
        i === 6 && n === 2 ? { ...account.device, telemetry: undefined } : undefined;
      const paymentId = b.attempt({ account, tsMs: b.at(day), amountCents: price, card, threeDs, device: blindDevice });
      if ((i === 4 || i === 5) && n === 0) {
        b.feedback(paymentId, account.accountId, b.at(day + 20), 'service_dispute', false, 'product_unacceptable');
        serviceDisputed.push(account.accountId);
      }
      day += rng.range(10, 14);
    }
  }
  return { whales, reissued, serviceDisputed };
}

function addRdpWhales(b: Builder): Account[] {
  const rng = b.rng;
  const whales: Account[] = [];
  for (let i = 0; i < 5; i++) {
    const person = b.person(US_EAST);
    const account = b.account({
      prefix: 'rdp',
      label: 'legit_rdp_whale',
      createdDay: -rng.int(30, 150),
      person,
      email: b.humanEmail(person),
      // Rented Windows servers in the same hosting /24, all on the same image.
      device: { cookieId: b.cookie(), telemetry: RDP_TELEMETRY, ip: b.hosting(10 + i, 'DE') },
    });
    whales.push(account);
    const price = rng.pick([30_000, 45_000, 60_000, 90_000]);
    let day = rng.range(1, 9);
    for (let n = 0; n < 4 && day < SYNTHETIC_WINDOW_DAYS; n++) {
      b.attempt({ account, tsMs: b.at(day), amountCents: price, threeDs: n === 0 && i < 3 ? 'authenticated' : 'none' });
      day += rng.range(13, 16);
    }
  }
  return whales;
}

function addAntidetectBuyers(b: Builder): void {
  const rng = b.rng;
  for (let i = 0; i < 24; i++) {
    const person = b.person(US_EAST);
    const createdDay = rng.range(0, 50);
    const account = b.account({
      prefix: 'adb',
      label: 'legit_antidetect_buyer',
      createdDay,
      person,
      email: b.humanEmail(person),
      device: { cookieId: b.cookie(), telemetry: b.antidetectTelemetry(person.locale), ip: b.detectedProxy('US') },
    });
    const price = rng.pick([1900, 2900, 4900, 9900, 19_900]);
    let day = createdDay + rng.range(0.01, 2);
    for (let n = 0; n < 2 && day < SYNTHETIC_WINDOW_DAYS; n++) {
      b.attempt({ account, tsMs: b.at(day), amountCents: price });
      day += rng.range(29, 31);
    }
  }
}

function addMobileSafariBuyers(b: Builder): void {
  const rng = b.rng;
  for (let i = 0; i < 28; i++) {
    const person = b.person(US_EAST);
    const createdDay = rng.chance(0.4) ? -rng.int(10, 200) : rng.range(0, 54);
    const account = b.account({
      prefix: 'ios',
      label: 'legit_mobile_safari',
      createdDay,
      person,
      email: b.humanEmail(person),
      // Many subscribers share each carrier-NAT pool, and every stock iPhone looks alike.
      device: { cookieId: b.cookie(), telemetry: b.iphoneTelemetry(person.locale, i % 2 === 0), ip: b.carrierNat(i % 3, 'US') },
    });
    const price = rng.pick([900, 1900, 2900, 4900]);
    let day = Math.max(createdDay, 0) + rng.range(0.01, 4);
    for (let n = 0; n < 2 && day < SYNTHETIC_WINDOW_DAYS; n++) {
      const promo = n === 0 && createdDay >= 0 && rng.chance(0.4);
      b.attempt({ account, tsMs: b.at(day), amountCents: price, action: promo ? 'promo_apply' : 'checkout' });
      day += rng.range(29, 31);
    }
  }
}

/** A shared-laptop household: two accounts, one cookie, two cardholders. */
function addHousehold(b: Builder): [Account, Account] {
  const rng = b.rng;
  const first = b.person(US_EAST);
  const second = b.person(US_EAST);
  const device = regularDevice(b, first, 'desktop');
  const make = (person: Person, createdDay: number): Account =>
    b.account({ prefix: 'reg', label: 'legit_regular', createdDay, person, email: b.humanEmail(person), device });
  const a = make(first, -rng.int(40, 200));
  const c = make(second, -rng.int(40, 200));
  return [a, c];
}

// ---------------------------------------------------------------------------
// Fraud population
// ---------------------------------------------------------------------------

const RING_PRICES = [1900, 1900, 1900, 2900, 2900, 2900, 4900, 4900, 4900, 9900, 9900, 19_900, 45_000] as const;

interface RingStation {
  index: 1 | 2 | 3 | 4;
  cookieId: string;
  telemetry: HardwareTelemetryInput;
  /** The newest station wipes cookies after every account. */
  clearsCookies: boolean;
  fromDay: number;
  toDay: number;
  /** The station's first account pays on `fromDay` and is disputed after this many days. */
  firstDisputeLagDays: number;
}

function addFraudRing(b: Builder): SyntheticScenario['ring'] {
  const rng = b.rng;
  const stations: Record<1 | 2 | 3 | 4, RingStation> = {
    4: { index: 4, cookieId: b.cookie(), telemetry: b.desktopTelemetry(US_EAST), clearsCookies: false, fromDay: 1, toDay: 14, firstDisputeLagDays: 12 },
    3: { index: 3, cookieId: b.cookie(), telemetry: b.desktopTelemetry(US_EAST), clearsCookies: false, fromDay: 6, toDay: 24, firstDisputeLagDays: 13 },
    2: { index: 2, cookieId: b.cookie(), telemetry: b.desktopTelemetry(US_EAST), clearsCookies: false, fromDay: 14, toDay: 36, firstDisputeLagDays: 14 },
    1: { index: 1, cookieId: b.cookie(), telemetry: b.desktopTelemetry(US_EAST), clearsCookies: true, fromDay: 26, toDay: 52, firstDisputeLagDays: 13 },
  };
  // Every account leaves through its own sticky residential proxy exit, so no
  // two accounts of the ring ever share a subnet.
  const deviceAt = (station: RingStation, exit: () => ReplayIpInfo): Device => ({
    cookieId: station.clearsCookies ? b.cookie() : station.cookieId,
    telemetry: station.telemetry,
    ip: exit,
  });
  const ringAccount = (createdDay: number, station: RingStation): Account => {
    const person = b.person(US_EAST);
    return b.account({
      prefix: 'ring',
      label: 'fraud_ring',
      createdDay,
      person,
      email: rng.chance(0.25) ? b.generatedEmail('example.test') : b.humanEmail(person),
      device: deviceAt(station, b.stickyResidentialExit('US')),
    });
  };

  const stationAccountIds: Record<1 | 2 | 3 | 4, string[]> = { 1: [], 2: [], 3: [], 4: [] };
  for (const index of [4, 3, 2, 1] as const) {
    const station = stations[index];
    for (let i = 0; i < 9; i++) {
      const createdDay = i === 0 ? station.fromDay : rng.range(station.fromDay, station.toDay);
      const account = ringAccount(createdDay, station);
      stationAccountIds[index].push(account.accountId);
      let card = account.card;
      let day = createdDay + rng.range(5, 60) / 1440;
      const payments = i === 0 ? 2 : rng.int(1, 4);
      for (let n = 0; n < payments && day < SYNTHETIC_WINDOW_DAYS; n++) {
        if (n > 0 && rng.chance(0.3)) card = b.card(b.person(US_EAST));
        const forced = i === 0 && n === 0;
        const failed = !forced && rng.chance(0.08);
        const tsMs = b.at(day);
        const paymentId = b.attempt({
          account,
          tsMs,
          amountCents: forced ? 2900 : rng.pick(RING_PRICES),
          card,
          outcome: failed ? 'failed' : 'succeeded',
          action: n === 0 && !forced && rng.chance(0.35) ? 'promo_apply' : 'checkout',
          dwellSeconds: !forced && rng.chance(0.2) ? rng.range(5, 12) : rng.range(50, 240),
        });
        // Roughly half of the stolen-card payments are ever charged back, 12 to 40 days later.
        if (forced) b.fraudDispute(paymentId, account.accountId, tsMs, station.firstDisputeLagDays);
        else if (!failed && rng.chance(0.55)) {
          b.fraudDispute(paymentId, account.accountId, tsMs, rng.range(12, 40), rng.chance(0.15));
        }
        day += rng.range(1, 4);
      }
    }
  }

  // Pool accounts are opened on one station and reused on the next: the only
  // thing that ties two stations together. They are never charged back.
  const bridge = (home: RingStation, away: RingStation, homeDay: number, awayDays: number[]): string => {
    const account = ringAccount(homeDay, home);
    b.attempt({ account, tsMs: b.at(homeDay + 0.02), amountCents: 2900, dwellSeconds: rng.range(60, 200) });
    const awayDevice = deviceAt(away, account.device.ip);
    for (const day of awayDays) {
      b.attempt({ account, tsMs: b.at(day), amountCents: 2900, device: awayDevice, dwellSeconds: rng.range(60, 200) });
    }
    return account.accountId;
  };
  const bridgeAccountIds = [
    bridge(stations[4], stations[3], 3, [8.3, 15.4]),
    bridge(stations[3], stations[2], 9, [16.2, 22.6]),
    bridge(stations[2], stations[1], 18, [28.1, 35.7]),
  ];
  return { stationAccountIds, bridgeAccountIds };
}

function addCardTester(
  b: Builder,
  spec: {
    startDay: number;
    device: Device;
    action: ReplayCheckoutAction;
    attempts: number;
    hits: number[];
    /**
     * The opening attempt is made with a fully compromised card that passes
     * 3DS. No chargeback reaches the merchant, but the issuer's early fraud
     * alert does, so this account ends up poisoned in every replay mode.
     */
    opensWithAuthenticatedHit?: boolean;
  },
): string {
  const rng = b.rng;
  const person = b.person(US_EAST);
  const account = b.account({
    prefix: 'tester',
    label: 'fraud_card_tester',
    createdDay: spec.startDay - 4 / 1440,
    person,
    email: b.generatedEmail('example.test'),
    device: spec.device,
  });
  let tsMs = b.at(spec.startDay);
  for (let n = 1; n <= spec.attempts; n++) {
    if (n === 1 && spec.opensWithAuthenticatedHit === true) {
      const paymentId = b.attempt({
        account,
        tsMs,
        amountCents: 200,
        card: b.card(b.person(US_EAST)),
        threeDs: 'authenticated',
        dwellSeconds: rng.range(3, 9),
      });
      b.feedback(paymentId, account.accountId, tsMs + 9 * DAY, 'early_fraud_alert', true, 'tc40');
      tsMs += Math.round(rng.range(15, 40) * SECOND);
      continue;
    }
    const hit = spec.hits.includes(n);
    const setup = spec.action === 'card_save' && n <= 11;
    const paymentId = b.attempt({
      account,
      tsMs,
      amountCents: setup ? 0 : rng.pick([100, 200, 300]),
      action: setup ? 'card_save' : 'checkout',
      // A different stolen card, under a different name, on every attempt.
      card: b.card(b.person(US_EAST)),
      outcome: hit ? 'succeeded' : 'failed',
      declineCode: rng.pick(['card_declined', 'do_not_honor', 'incorrect_cvc', 'stolen_card']),
      dwellSeconds: rng.range(3, 9),
    });
    if (hit && !setup) b.fraudDispute(paymentId, account.accountId, tsMs, rng.range(12, 25));
    tsMs += Math.round(rng.range(15, 40) * SECOND);
  }
  return account.accountId;
}

function addAntidetectRing(b: Builder): string[] {
  const rng = b.rng;
  const ids: string[] = [];
  const earlierCards: ReplayCardInput[] = [];
  for (let i = 0; i < 18; i++) {
    // Six accounts per throwaway domain, each batch registered within a few days.
    const batch = Math.floor(i / 6);
    const domain = `r${batch + 1}.burner-temp.test`;
    const createdDay = 8 + batch * 14 + (i % 6) * 0.8 + rng.range(0, 0.4);
    const person = b.person(US_EAST);
    const detected = rng.chance(0.55);
    const account = b.account({
      prefix: 'adring',
      label: 'fraud_antidetect_ring',
      createdDay,
      person,
      email: b.generatedEmail(domain),
      // A fresh profile, cookie jar and exit address for every account.
      device: detected
        ? { cookieId: b.cookie(), telemetry: b.antidetectTelemetry(US_EAST), ip: b.detectedProxy('US') }
        : { cookieId: b.cookie(), telemetry: b.desktopTelemetry(US_EAST), ip: b.stickyResidentialExit('US') },
    });
    ids.push(account.accountId);
    let day = createdDay + rng.range(0.01, 0.3);
    const payments = rng.chance(0.7) ? 2 : 1;
    for (let n = 0; n < payments && day < SYNTHETIC_WINDOW_DAYS; n++) {
      // A stolen card that worked is tried again on later accounts: usually
      // the previous account's, sometimes one from weeks ago.
      const reuse = n === payments - 1 && earlierCards.length > 0 && rng.chance(0.6);
      const card: ReplayCardInput = !reuse
        ? account.card
        : rng.chance(0.5)
          ? earlierCards[earlierCards.length - 1]!
          : rng.pick(earlierCards);
      const tsMs = b.at(day);
      const paymentId = b.attempt({
        account,
        tsMs,
        amountCents: rng.pick([2900, 4900, 9900, 14_900]),
        card,
        dwellSeconds: rng.range(40, 200),
      });
      if (rng.chance(0.6)) b.fraudDispute(paymentId, account.accountId, tsMs, rng.range(12, 35));
      day += rng.range(2, 9);
    }
    earlierCards.push(account.card);
  }
  return ids;
}

function addQuietFirstTimers(b: Builder): string[] {
  const rng = b.rng;
  const ids: string[] = [];
  for (let i = 0; i < 9; i++) {
    const person = b.person(US_EAST);
    const createdDay = rng.range(1, 44);
    const device: Device =
      i === 0
        ? // An iPhone on the same carrier NAT pool, with the same fingerprint, as honest buyers.
          { cookieId: b.cookie(), telemetry: b.iphoneTelemetry(US_EAST, true), ip: b.carrierNat(0, 'US') }
        : regularDevice(b, person, i % 3 === 0 ? 'mac' : 'desktop');
    const account = b.account({
      prefix: 'quiet',
      label: 'fraud_quiet_first_timer',
      createdDay,
      person,
      email: b.humanEmail(person),
      device,
    });
    ids.push(account.accountId);
    const tsMs = b.at(createdDay + rng.range(0.02, 1));
    const paymentId = b.attempt({ account, tsMs, amountCents: rng.pick([2900, 4900, 9900, 19_900]) });
    b.fraudDispute(paymentId, account.accountId, tsMs, rng.range(14, 40));
  }
  return ids;
}

// ---------------------------------------------------------------------------
// Assembly
// ---------------------------------------------------------------------------

export function generateSyntheticDataset(seed: number = SYNTHETIC_SEED): SyntheticDataset {
  const b = new Builder(seed);
  const rng = b.rng;

  // --- honest population ---
  for (let i = 0; i < 100; i++) addRegular(b);

  // Customers that support later works with: established before the window,
  // paying from their own desktop, first payment authenticated.
  const supportCohort: { account: Account; paymentIds: string[] }[] = [];
  for (let i = 0; i < 9; i++) {
    supportCohort.push(
      addRegular(b, {
        preexisting: true,
        firstPayDay: rng.range(1, 8),
        deviceKind: 'desktop',
        rail: 'stripe',
        firstThreeDs: 'authenticated',
        allowDeclines: false,
      }),
    );
  }

  const { whales, reissued, serviceDisputed } = addWhales(b);
  const rdpWhales = addRdpWhales(b);
  addAntidetectBuyers(b);
  addMobileSafariBuyers(b);

  // A household without incident.
  const [homeA, homeB] = addHousehold(b);
  for (const [account, day] of [[homeA, 4.2], [homeB, 11.6], [homeA, 34.1], [homeB, 41.9]] as const) {
    b.attempt({ account, tsMs: b.at(day), amountCents: 2900 });
  }

  // A household where one member's bank files a fraud chargeback by mistake
  // and the merchant wins the dispute three weeks later.
  const [wonAccount, wonPartner] = addHousehold(b);
  const wonPaymentId = b.attempt({ account: wonAccount, tsMs: b.at(6.3), amountCents: 4900 });
  b.attempt({ account: wonPartner, tsMs: b.at(10.4), amountCents: 2900 });
  const poisonedAtMs = b.at(20.2);
  const wonAtMs = b.at(41.5);
  b.feedback(wonPaymentId, wonAccount.accountId, poisonedAtMs, 'dispute_opened', true, 'fraudulent');
  b.attempt({ account: wonAccount, tsMs: b.at(24.6), amountCents: 4900 });
  b.attempt({ account: wonPartner, tsMs: b.at(30.3), amountCents: 2900 });
  b.feedback(wonPaymentId, wonAccount.accountId, wonAtMs, 'dispute_won', false, 'fraudulent');
  b.attempt({ account: wonAccount, tsMs: b.at(50.2), amountCents: 4900 });
  b.attempt({ account: wonPartner, tsMs: b.at(52.7), amountCents: 2900 });

  // A regular buyer with a service dispute ("not as described"): must never poison.
  const serviceRegular = addRegular(b, { preexisting: true, firstPayDay: 5.1, deviceKind: 'desktop', rail: 'stripe', allowDeclines: false });
  b.feedback(
    serviceRegular.paymentIds[0]!,
    serviceRegular.account.accountId,
    b.at(25.3),
    'service_dispute',
    false,
    'product_unacceptable',
  );
  serviceDisputed.push(serviceRegular.account.accountId);

  // --- fraud population ---
  const ring = addFraudRing(b);

  const carderAccountId = addCardTester(b, {
    startDay: 22.4,
    // Same server image and hosting subnet as the honest RDP whales.
    device: { cookieId: b.cookie(), telemetry: RDP_TELEMETRY, ip: b.hosting(77, 'DE') },
    action: 'card_save',
    attempts: 30,
    hits: [5, 17, 26],
    opensWithAuthenticatedHit: true,
  });
  const tester2 = addCardTester(b, {
    startDay: 37.6,
    device: regularDevice(b, b.person(US_EAST), 'desktop'),
    action: 'checkout',
    attempts: 31,
    hits: [2, 9, 21],
  });
  const tester3 = addCardTester(b, {
    startDay: 48.3,
    device: { cookieId: b.cookie(), telemetry: b.antidetectTelemetry(US_EAST), ip: b.detectedProxy('US') },
    action: 'checkout',
    attempts: 30,
    hits: [3, 15, 28],
  });

  const antidetectRingAccountIds = addAntidetectRing(b);
  const quietFirstTimerAccountIds = addQuietFirstTimers(b);

  // --- support ---
  // A fraudster who also contacts support: one payment from their own machine,
  // one placed for them by the support desk, both charged back.
  const hubFraudPerson = b.person(US_EAST);
  const hubFraud = b.account({
    prefix: 'quiet',
    label: 'fraud_quiet_first_timer',
    createdDay: 9.1,
    person: hubFraudPerson,
    email: b.humanEmail(hubFraudPerson),
    device: regularDevice(b, hubFraudPerson, 'desktop'),
  });
  quietFirstTimerAccountIds.push(hubFraud.accountId);
  const hubFraudFirst = b.attempt({ account: hubFraud, tsMs: b.at(10.2), amountCents: 4900 });
  b.fraudDispute(hubFraudFirst, hubFraud.accountId, b.at(10.2), 18);

  // An unflagged support desk: the integration never marks these sessions as
  // staff, so only the hub heuristic can keep its customers apart.
  const hubDevice: Device = { cookieId: b.cookie(), telemetry: b.desktopTelemetry(US_EAST), ip: b.office(20) };
  const hubCustomers = [supportCohort[0]!, supportCohort[1]!, supportCohort[2]!, supportCohort[3]!];
  const hubVisits: { account: Account; day: number; amountCents: number }[] = [
    { account: hubCustomers[0]!.account, day: 12.1, amountCents: 2900 },
    { account: hubCustomers[1]!.account, day: 12.4, amountCents: 2900 },
    { account: hubFraud, day: 13.1, amountCents: 4900 },
    { account: hubCustomers[2]!.account, day: 13.3, amountCents: 2900 },
    { account: whales[2]!, day: 13.6, amountCents: 49_000 },
    { account: hubCustomers[3]!.account, day: 14.2, amountCents: 2900 },
  ];
  for (const visit of hubVisits) {
    const paymentId = b.attempt({ account: visit.account, tsMs: b.at(visit.day), amountCents: visit.amountCents, device: hubDevice });
    if (visit.account === hubFraud) b.fraudDispute(paymentId, hubFraud.accountId, b.at(visit.day), 21);
  }

  // A support rep whose sessions ARE flagged as staff, working in seven accounts.
  const staffDevice: Device = { cookieId: b.cookie(), telemetry: b.desktopTelemetry(US_EAST), ip: b.office(10) };
  const staffVisited = [
    supportCohort[4]!.account,
    supportCohort[5]!.account,
    supportCohort[6]!.account,
    supportCohort[7]!.account,
    supportCohort[8]!.account,
    whales[0]!,
    whales[1]!,
  ];
  staffVisited.forEach((account, i) => {
    b.attempt({
      account,
      tsMs: b.at(20.3 + i * 0.9),
      amountCents: account.label === 'legit_whale' ? 25_000 : 2900,
      device: staffDevice,
      sessionRole: 'staff',
    });
  });

  return {
    name: `synthetic-seed-${seed}`,
    seed,
    t0Ms: SYNTHETIC_T0_MS,
    events: sortTimeline(b.events),
    replayConfig: { establishedEmailDomains: [...SYNTHETIC_ESTABLISHED_EMAIL_DOMAINS] },
    scenario: {
      ring,
      rdp: { whaleAccountIds: rdpWhales.map((account) => account.accountId), carderAccountId },
      staff: { cookieId: staffDevice.cookieId, visitedAccountIds: staffVisited.map((account) => account.accountId) },
      supportHub: {
        cookieId: hubDevice.cookieId,
        honestAccountIds: [...hubCustomers.map((entry) => entry.account.accountId), whales[2]!.accountId],
        fraudAccountId: hubFraud.accountId,
      },
      disputeWon: {
        accountId: wonAccount.accountId,
        partnerAccountId: wonPartner.accountId,
        paymentId: wonPaymentId,
        poisonedAtMs,
        wonAtMs,
      },
      serviceDisputeAccountIds: serviceDisputed,
      reissuedWhaleAccountIds: reissued,
      cardTesterAccountIds: [carderAccountId, tester2, tester3],
      antidetectRingAccountIds,
      quietFirstTimerAccountIds,
    },
  };
}
