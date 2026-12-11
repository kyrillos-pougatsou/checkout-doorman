import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';

import type { HardwareTelemetryInput } from '../../packages/core/src/engine/types.ts';
import { runCli } from '../../packages/replay/src/cli.ts';
import {
  CORE_ENGINE,
  REPLAY_GRAPH_MODES,
  ReplayInputError,
  parseNdjsonTimeline,
  renderComparisonMarkdown,
  runReplay,
  runReplayComparison,
  serializeNdjsonTimeline,
  sortTimeline,
} from '../../packages/replay/src/index.ts';
import type {
  CheckoutAttemptEvent,
  FeedbackArrivalEvent,
  ReplayComparisonReport,
  ReplayDecisionRecord,
  ReplayGraphMode,
  ReplayIpInfo,
  ReplayModeReport,
  ReplayRunResult,
  ReplayTimelineEvent,
} from '../../packages/replay/src/index.ts';
import {
  SYNTHETIC_T0_MS,
  SYNTHETIC_WINDOW_DAYS,
  generateSyntheticDataset,
} from '../../packages/replay/src/synthetic-dataset.ts';

const DAY = 86_400_000;
const GRAPH_MODES: readonly ReplayGraphMode[] = ['graph_1hop', 'graph_2hop_typed'];

const dataset = generateSyntheticDataset();
const replayOptions = { config: dataset.replayConfig, datasetName: dataset.name };
const comparison = runReplayComparison(dataset.events, replayOptions);
const scenario = dataset.scenario;

const CARD_STOPPED = new Set(['blocked', 'non_card_rail', 'held_manual_review']);

/** Everything about a decision that the online phase produced. */
function fingerprint(decision: ReplayDecisionRecord): string {
  return [
    decision.paymentId,
    decision.verdict,
    decision.incentiveVerdict,
    decision.disposition,
    decision.signalFamilies.join('+'),
    decision.reasonCodes.join(','),
    decision.poisonTargets.join(','),
    decision.transactionCreated,
    decision.succeeded,
  ].join('|');
}

function withoutPerformance(report: ReplayComparisonReport): unknown {
  const clone = structuredClone(report) as ReplayComparisonReport;
  for (const mode of REPLAY_GRAPH_MODES) {
    (clone.modes[mode] as Partial<ReplayModeReport>).performance = undefined;
  }
  return clone;
}

function decisionsOf(run: ReplayRunResult, accountId: string): ReplayDecisionRecord[] {
  return run.decisions.filter((decision) => decision.accountId === accountId);
}

// ---------------------------------------------------------------------------
// Hand-built timelines
// ---------------------------------------------------------------------------

const T0 = Date.UTC(2026, 2, 1);

function desktop(tag: string): HardwareTelemetryInput {
  return {
    userAgent:
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36',
    platform: 'Win32',
    gpuVendor: 'Google Inc. (NVIDIA)',
    gpuRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)',
    deviceMemoryGb: 16,
    hardwareConcurrency: 16,
    screenWidth: 2560,
    screenHeight: 1440,
    devicePixelRatio: 1,
    colorDepth: 24,
    intlTimezone: 'America/New_York',
    intlLocale: 'en-US',
    maxTouchPoints: 0,
    audioHash: `aud_${tag}`,
    fontVectorHash: `fnt_${tag}`,
    wasmCpuArch: 'x86_64',
  };
}

function softwareRenderer(): HardwareTelemetryInput {
  return {
    ...desktop('server-image'),
    gpuVendor: 'Google Inc. (Microsoft)',
    gpuRenderer: 'ANGLE (Microsoft, Microsoft Basic Render Driver (0x0000008C) Direct3D11 vs_5_0 ps_5_0, D3D11)',
  };
}

function ipOf(host: number, eligibleSubnet = false): ReplayIpInfo {
  return {
    ip: `192.0.2.${host}`,
    country: 'US',
    asn: 64500,
    isHosting: false,
    isVpn: false,
    isProxy: false,
    isTor: false,
    isRelay: false,
    isMobileCgnat: false,
    isCorroborationEligibleSubnet: eligibleSubnet,
  };
}

let paymentSeq = 0;

interface MiniAttempt {
  account: string;
  day: number;
  cookie: string;
  device: HardwareTelemetryInput;
  card: string;
  amountCents?: number;
  ip?: ReplayIpInfo;
}

function attempt(spec: MiniAttempt): CheckoutAttemptEvent {
  const tsMs = T0 + Math.round(spec.day * DAY);
  return {
    kind: 'checkout_attempt',
    tsMs,
    paymentId: `mini_${++paymentSeq}`,
    accountId: spec.account,
    accountCreatedAtMs: T0 - 30 * DAY,
    pageOpenedAtMs: tsMs - 120_000,
    action: 'checkout',
    rail: 'stripe',
    amountCents: spec.amountCents ?? 1900,
    cookieId: spec.cookie,
    sessionToken: `ev_mini_${paymentSeq}`,
    telemetry: spec.device,
    ipInfo: spec.ip ?? ipOf(10),
    card: {
      pspCardFp: `acct_test:fp_${spec.card}`,
      brand: 'visa',
      last4: '4242',
      expYm: '2030-01',
      country: 'US',
      fundingType: 'credit',
      cardholderHash: `ch_${spec.card}`,
      threeDsStatus: 'none',
    },
    paymentOutcome: 'succeeded',
    groundTruthLabel: 'fraud_ring',
  };
}

let feedbackSeq = 0;

function fraudDispute(payment: CheckoutAttemptEvent, day: number): FeedbackArrivalEvent {
  return {
    kind: 'feedback_arrival',
    tsMs: T0 + Math.round(day * DAY),
    feedbackId: `mini_fb_${++feedbackSeq}`,
    paymentId: payment.paymentId,
    accountId: payment.accountId,
    feedbackType: 'dispute_opened',
    reasonCode: 'fraudulent',
    isFraudReason: true,
  };
}

function verdictOf(run: ReplayRunResult, payment: CheckoutAttemptEvent): ReplayDecisionRecord {
  const decision = run.decisions.find((candidate) => candidate.paymentId === payment.paymentId);
  assert.ok(decision, `no decision for ${payment.paymentId}`);
  return decision;
}

// ---------------------------------------------------------------------------

describe('synthetic benchmark dataset', () => {
  it('is deterministic for a seed and differs across seeds', () => {
    assert.deepEqual(generateSyntheticDataset(42).events, dataset.events);
    assert.notDeepEqual(generateSyntheticDataset(7).events, dataset.events);
  });

  it('is a sorted ~600-payment, 60-day timeline covering every archetype', () => {
    const attempts = dataset.events.filter((event) => event.kind === 'checkout_attempt');
    assert.ok(attempts.length >= 550 && attempts.length <= 680, `attempts: ${attempts.length}`);
    for (let i = 1; i < dataset.events.length; i++) {
      assert.ok(dataset.events[i]!.tsMs >= dataset.events[i - 1]!.tsMs, 'timeline must be sorted ascending');
    }
    for (const event of attempts) {
      assert.ok(event.tsMs >= SYNTHETIC_T0_MS && event.tsMs < SYNTHETIC_T0_MS + SYNTHETIC_WINDOW_DAYS * DAY);
    }
    const labels = new Set(attempts.map((event) => event.groundTruthLabel));
    assert.deepEqual(
      [...labels].sort(),
      [
        'fraud_antidetect_ring',
        'fraud_card_tester',
        'fraud_quiet_first_timer',
        'fraud_ring',
        'legit_antidetect_buyer',
        'legit_mobile_safari',
        'legit_rdp_whale',
        'legit_regular',
        'legit_whale',
      ],
    );
    const feedbackTypes = new Set(
      dataset.events.flatMap((event) => (event.kind === 'feedback_arrival' ? [event.feedbackType] : [])),
    );
    assert.deepEqual([...feedbackTypes].sort(), ['dispute_opened', 'dispute_won', 'early_fraud_alert', 'service_dispute']);
  });

  it('contains dispute lags of 12 to 40 days for the syndicate', () => {
    const paidAt = new Map<string, number>();
    for (const event of dataset.events) if (event.kind === 'checkout_attempt') paidAt.set(event.paymentId, event.tsMs);
    const ringAccounts = new Set(Object.values(scenario.ring.stationAccountIds).flat());
    const lags = dataset.events.flatMap((event) =>
      event.kind === 'feedback_arrival' && event.feedbackType === 'dispute_opened' && ringAccounts.has(event.accountId)
        ? [(event.tsMs - paidAt.get(event.paymentId)!) / DAY]
        : [],
    );
    assert.ok(lags.length >= 20);
    assert.ok(Math.min(...lags) >= 12 && Math.max(...lags) <= 40, `lags ${Math.min(...lags)}..${Math.max(...lags)}`);
  });

  it('uses only synthetic identifiers: .test mailboxes and documentation / shared address space', () => {
    const allowedIp = /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|100\.64\.)\d/;
    for (const event of dataset.events) {
      if (event.kind !== 'checkout_attempt') continue;
      assert.match(event.email ?? '', /@[a-z0-9.-]+\.test$/);
      assert.match(event.ipInfo?.ip ?? '', allowedIp);
      assert.ok(event.ipInfo!.asn >= 64496 && event.ipInfo!.asn <= 64511, 'documentation ASN range');
    }
    assert.doesNotMatch(serializeNdjsonTimeline(dataset.events), /\bFD-\d+/);
  });

  it('arms its traps: the RDP carder shares the whales\' fingerprint and hosting subnet', () => {
    const fingerprintOf = (accountId: string): string => {
      const event = dataset.events.find(
        (candidate) => candidate.kind === 'checkout_attempt' && candidate.accountId === accountId,
      ) as CheckoutAttemptEvent;
      assert.equal(event.ipInfo!.ip.startsWith('203.0.113.'), true);
      const taxonomy = CORE_ENGINE.classifyHardwareTelemetry(event.telemetry!);
      assert.equal(taxonomy.collisionTier, 'TIER_HIGH_COLLISION');
      return taxonomy.fpStableHw;
    };
    const carder = fingerprintOf(scenario.rdp.carderAccountId);
    for (const whale of scenario.rdp.whaleAccountIds) assert.equal(fingerprintOf(whale), carder);
    // ... and the carder really is poisoned in every mode, so there is poison to (not) spread.
    for (const mode of REPLAY_GRAPH_MODES) {
      assert.ok(
        comparison.runs[mode].feedbackLog.some(
          (entry) => entry.accountId === scenario.rdp.carderAccountId && entry.status === 'poisoned',
        ),
        `${mode}: carder never poisoned`,
      );
    }
  });
});

describe('strict point-in-time causality', () => {
  it('keeps a payment clean until its chargeback arrives, then poisons siblings and saves unexploded ones', () => {
    const station = desktop('station');
    const a0 = attempt({ account: 'A', day: 0, cookie: 'ck_shared', device: station, card: 'a' });
    const b5 = attempt({ account: 'B', day: 5, cookie: 'ck_shared', device: station, card: 'b' });
    const b10 = attempt({ account: 'B', day: 10, cookie: 'ck_shared', device: station, card: 'b' });
    const bJustBefore = attempt({ account: 'B', day: 18 - 1 / 86_400, cookie: 'ck_shared', device: station, card: 'b' });
    const bSameInstant = attempt({ account: 'B', day: 18, cookie: 'ck_shared', device: station, card: 'b' });
    const b20 = attempt({ account: 'B', day: 20, cookie: 'ck_shared', device: station, card: 'b' });
    const timeline: ReplayTimelineEvent[] = [
      a0,
      b5,
      b10,
      bJustBefore,
      bSameInstant,
      b20,
      fraudDispute(a0, 18), // A's chargeback arrives 18 days after the payment
      fraudDispute(b5, 25), // B's own chargebacks arrive later still
      fraudDispute(b20, 40),
    ];

    for (const mode of GRAPH_MODES) {
      const run = runReplay(timeline, mode);
      // Every decision inside (T0, T0 + 18d) is clean.
      for (const payment of [a0, b5, b10, bJustBefore]) {
        const decision = verdictOf(run, payment);
        assert.equal(decision.verdict, 'ALLOW', `${mode} ${payment.paymentId}`);
        assert.deepEqual(decision.poisonTargets, []);
      }
      // From the instant of arrival on (feedback at tsMs <= t is visible at t) the sibling is poisoned.
      for (const payment of [bSameInstant, b20]) {
        const decision = verdictOf(run, payment);
        assert.equal(decision.verdict, 'NON_CARD_RAIL_ONLY', `${mode} ${payment.paymentId}`);
        assert.ok(decision.signalFamilies.includes('POISON'));
        assert.deepEqual(decision.poisonTargets, ['A']);
      }
      // The arrival triggers refund evaluation of the sibling's still-undisputed payments.
      const refunds = run.refunds.filter((refund) => refund.recommendation === 'AUTO_PREEMPTIVE_REFUND');
      assert.deepEqual(refunds.map((refund) => refund.paymentId).sort(), [b5, b10, bJustBefore].map((p) => p.paymentId).sort());
      for (const refund of refunds) assert.equal(refund.tsMs, T0 + 18 * DAY);
      // b5 would have exploded on day 25: refunded on day 18, strictly earlier.
      assert.equal(run.report.preemptive.preemptiveSavesCount, 1);
      assert.equal(run.report.preemptive.preemptiveSavesCents, 1900);
      assert.equal(run.report.preemptive.autoRefundsOnUndisputedFraud.count, 2);
      // b20 was stopped before payment; a0 is the unavoidable first loss.
      assert.equal(run.report.totals.eventualDisputedFraudTx, 3);
      assert.equal(run.report.prePayment.preventedCount, 1);
      assert.equal(run.report.missed.count, 1);
      assert.equal(run.report.combinedOnlineProtectionRatePct, 66.7);
      // The refunded and the prevented payment can no longer be disputed in this world.
      assert.deepEqual(
        run.feedbackLog.map((entry) => entry.status),
        ['poisoned', 'suppressed_refunded', 'suppressed_no_payment'],
      );
    }

    // Without the graph, B is clean until its OWN chargeback arrives on day 25.
    const local = runReplay(timeline, 'local_only');
    for (const payment of [a0, b5, b10, bJustBefore, bSameInstant, b20]) {
      assert.equal(verdictOf(local, payment).verdict, 'ALLOW');
    }
    assert.equal(local.report.prePayment.preventedCount, 0);
    assert.equal(local.refunds.filter((refund) => refund.tsMs < T0 + 25 * DAY).length, 0);
  });

  it('never lets the future change the past: replaying any prefix reproduces the same decisions', () => {
    for (const cutDay of [9, 16, 23, 31, 44]) {
      const cutMs = SYNTHETIC_T0_MS + cutDay * DAY;
      const prefix = dataset.events.filter((event) => event.tsMs <= cutMs);
      for (const mode of REPLAY_GRAPH_MODES) {
        const full = comparison.runs[mode];
        const partial = runReplay(prefix, mode, replayOptions);
        assert.deepEqual(
          partial.decisions.map(fingerprint),
          full.decisions.filter((decision) => decision.tsMs <= cutMs).map(fingerprint),
          `${mode} decisions up to day ${cutDay}`,
        );
        assert.deepEqual(
          partial.refunds,
          full.refunds.filter((refund) => refund.tsMs <= cutMs),
          `${mode} refunds up to day ${cutDay}`,
        );
        assert.deepEqual(
          partial.feedbackLog,
          full.feedbackLog.filter((entry) => entry.tsMs <= cutMs),
          `${mode} feedback up to day ${cutDay}`,
        );
      }
    }
  });

  it('never shows a decision its own outcome, 3DS result or ground-truth label', () => {
    const attemptIndexes = dataset.events.flatMap((event, index) => (event.kind === 'checkout_attempt' ? [index] : []));
    let checked = 0;
    for (let k = 3; k < attemptIndexes.length; k += 23) {
      const index = attemptIndexes[k]!;
      const original = dataset.events[index] as CheckoutAttemptEvent;
      const mutated: CheckoutAttemptEvent = {
        ...original,
        paymentOutcome: original.paymentOutcome === 'succeeded' ? 'failed' : 'succeeded',
        declineCode: 'stolen_card',
        groundTruthLabel: original.groundTruthLabel.startsWith('fraud_') ? 'legit_whale' : 'fraud_ring',
        card: original.card && {
          ...original.card,
          threeDsStatus: original.card.threeDsStatus === 'authenticated' ? 'failed' : 'authenticated',
        },
      };
      const before = dataset.events.slice(0, index);
      const strip = (run: ReplayRunResult): unknown => {
        const last = run.decisions.at(-1)!;
        assert.equal(last.paymentId, original.paymentId);
        return {
          verdict: last.verdict,
          incentiveVerdict: last.incentiveVerdict,
          signalFamilies: last.signalFamilies,
          reasonCodes: last.reasonCodes,
          poisonTargets: last.poisonTargets,
        };
      };
      assert.deepEqual(
        strip(runReplay([...before, mutated], 'graph_2hop_typed', replayOptions)),
        strip(runReplay([...before, original], 'graph_2hop_typed', replayOptions)),
      );
      checked++;
    }
    assert.ok(checked >= 20);
  });

  it('only ever sees poison whose fraud feedback had already arrived', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const run = comparison.runs[mode];
      const poisonedSince = new Map<string, number>();
      for (const entry of run.feedbackLog) {
        if (entry.status === 'poisoned' && !poisonedSince.has(entry.accountId)) {
          poisonedSince.set(entry.accountId, entry.tsMs);
        }
      }
      let withPoison = 0;
      for (const decision of run.decisions) {
        for (const target of decision.poisonTargets) {
          withPoison++;
          const since = poisonedSince.get(target);
          assert.ok(since !== undefined && since <= decision.tsMs, `${mode}: ${decision.paymentId} saw ${target} early`);
        }
      }
      assert.ok(withPoison > 0);
    }
  });

  it('loses online recall when every dispute arrives 30 days later (no retrospective cheating)', () => {
    const delayed = dataset.events.map((event) =>
      event.kind === 'feedback_arrival' ? { ...event, tsMs: event.tsMs + 30 * DAY } : event,
    );
    const late = runReplayComparison(delayed, replayOptions);
    const firstArrival = Math.min(
      ...dataset.events.filter((event) => event.kind === 'feedback_arrival').map((event) => event.tsMs),
    );

    for (const mode of REPLAY_GRAPH_MODES) {
      const original = comparison.runs[mode];
      const shifted = late.runs[mode];
      // Same payments are eventually disputed: a retrospective join would score both timelines the same.
      assert.equal(shifted.report.totals.eventualDisputedFraudTx, original.report.totals.eventualDisputedFraudTx);
      // Nothing that happened before the first original arrival can differ.
      assert.deepEqual(
        shifted.decisions.filter((decision) => decision.tsMs < firstArrival).map(fingerprint),
        original.decisions.filter((decision) => decision.tsMs < firstArrival).map(fingerprint),
      );
      // No decision sees a poison earlier than its delayed arrival.
      for (const decision of shifted.decisions) {
        if (decision.tsMs < firstArrival + 30 * DAY) assert.deepEqual(decision.poisonTargets, [], mode);
      }
      assert.ok(shifted.report.prePayment.recallPct <= original.report.prePayment.recallPct, mode);
    }
    for (const mode of GRAPH_MODES) {
      const original = comparison.runs[mode].report;
      const shifted = late.runs[mode].report;
      assert.ok(
        shifted.prePayment.recallPct < original.prePayment.recallPct,
        `${mode}: recall ${original.prePayment.recallPct}% must drop, got ${shifted.prePayment.recallPct}%`,
      );
      assert.ok(shifted.prePayment.byArchetype.fraud_ring.preventedCount < original.prePayment.byArchetype.fraud_ring.preventedCount);
      assert.ok(shifted.combinedOnlineProtectionRatePct < original.combinedOnlineProtectionRatePct);
    }
  });

  it('cannot see what no signal reveals: quiet first-timers pass although all are disputed later', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const quiet = comparison.runs[mode].report.prePayment.byArchetype.fraud_quiet_first_timer;
      assert.ok(quiet.disputedTx >= 10);
      assert.equal(quiet.preventedCount, 0, mode);
    }
  });

  it('sorts unsorted input and leaves the input untouched', () => {
    const reversed = [...dataset.events].reverse();
    const snapshot = JSON.stringify(reversed);
    const fromReversed = runReplayComparison(reversed, replayOptions);
    assert.equal(JSON.stringify(reversed), snapshot);
    // Ties keep input order, so compare the scored outcome rather than the event order.
    for (const mode of REPLAY_GRAPH_MODES) {
      assert.equal(
        fromReversed.report.modes[mode].totals.eventualDisputedFraudTx,
        comparison.report.modes[mode].totals.eventualDisputedFraudTx,
      );
      assert.equal(fromReversed.report.modes[mode].prePayment.preventedCount, comparison.report.modes[mode].prePayment.preventedCount);
    }
    const sorted = sortTimeline(reversed);
    for (let i = 1; i < sorted.length; i++) assert.ok(sorted[i]!.tsMs >= sorted[i - 1]!.tsMs);
  });
});

describe('graph ablation: local_only < graph_1hop < graph_2hop_typed', () => {
  it('strictly improves pre-payment recall on the multi-station syndicate', () => {
    const recall = (mode: ReplayGraphMode) => comparison.report.modes[mode].prePayment.byArchetype.fraud_ring;
    assert.ok(recall('local_only').disputedTx >= 30);
    assert.ok(recall('local_only').preventedCount < recall('graph_1hop').preventedCount);
    assert.ok(recall('graph_1hop').preventedCount < recall('graph_2hop_typed').preventedCount);
    assert.ok(recall('local_only').recallPct < recall('graph_1hop').recallPct);
    assert.ok(recall('graph_1hop').recallPct < recall('graph_2hop_typed').recallPct);
    assert.equal(comparison.report.monotonicity.fraudRingRecallStrictlyIncreasing, true);

    const overall = (mode: ReplayGraphMode) => comparison.report.modes[mode];
    assert.ok(overall('local_only').prePayment.recallPct < overall('graph_1hop').prePayment.recallPct);
    assert.ok(overall('graph_1hop').prePayment.recallPct < overall('graph_2hop_typed').prePayment.recallPct);
    assert.ok(overall('local_only').combinedOnlineProtectionRatePct < overall('graph_1hop').combinedOnlineProtectionRatePct);
    assert.ok(overall('graph_1hop').combinedOnlineProtectionRatePct < overall('graph_2hop_typed').combinedOnlineProtectionRatePct);
  });

  it('gets the 2-hop gain from stations that are only linked through a pool account', () => {
    // Accounts that never left their station can only learn about another
    // station's chargebacks through the pool account that visited both.
    const viaTwoSteps = (mode: ReplayGraphMode): number =>
      comparison.runs[mode].decisions.filter(
        (decision) => decision.groundTruthLabel === 'fraud_ring' && decision.crossPoisonHits > 0,
      ).length;
    assert.equal(viaTwoSteps('local_only'), 0);
    assert.ok(viaTwoSteps('graph_1hop') > 0);
    assert.ok(viaTwoSteps('graph_2hop_typed') > viaTwoSteps('graph_1hop'));
    // The cookie-clearing station is only reachable over its fingerprint (a soft
    // edge): its accounts are stepped up to 3DS, never blind-blocked on that alone.
    const station1 = new Set(scenario.ring.stationAccountIds[1]);
    const softOnly = comparison.runs.graph_2hop_typed.decisions.filter(
      (decision) => station1.has(decision.accountId) && decision.softPoisonHits > 0 && decision.hardPoisonHits === 0,
    );
    assert.ok(softOnly.length > 0);
    for (const decision of softOnly) {
      assert.ok(decision.signalFamilies.includes('GRAPH') && !decision.signalFamilies.includes('POISON'));
      if (decision.signalFamilies.length === 1) assert.equal(decision.verdict, 'STEP_UP_3DS');
    }
  });

  it('walks two hard steps, mixes at most one soft step, and never soft -> soft', () => {
    const d1 = desktop('one');
    const d2 = desktop('two');
    const d3 = desktop('three');
    const scenarioOf = (first: 'hard' | 'soft', second: 'hard' | 'soft') => {
      // A - B share an anchor of class `first`; B - C share one of class `second`; C gets disputed.
      const tag = `${first}-${second}`;
      const c = attempt({ account: `C-${tag}`, day: 0, cookie: `ck_c_${tag}`, device: second === 'soft' ? d2 : d3, card: `c_${tag}` });
      const bWithC = attempt({
        account: `B-${tag}`,
        day: 1,
        cookie: second === 'hard' ? `ck_c_${tag}` : `ck_b2_${tag}`,
        device: second === 'soft' ? d2 : desktop(`b2-${tag}`),
        card: `b_${tag}`,
      });
      const bWithA = attempt({
        account: `B-${tag}`,
        day: 2,
        cookie: first === 'hard' ? `ck_a_${tag}` : `ck_b1_${tag}`,
        device: first === 'soft' ? d1 : desktop(`b1-${tag}`),
        card: `b_${tag}`,
      });
      const a = attempt({
        account: `A-${tag}`,
        day: 20,
        cookie: `ck_a_${tag}`,
        device: first === 'soft' ? d1 : desktop(`a-${tag}`),
        card: `a_${tag}`,
      });
      return { timeline: [c, bWithC, bWithA, a, fraudDispute(c, 13)], a };
    };
    const expectA = (
      first: 'hard' | 'soft',
      second: 'hard' | 'soft',
      expected: { hard: number; soft: number; verdict: string },
    ): void => {
      const { timeline, a } = scenarioOf(first, second);
      const twoHop = verdictOf(runReplay(timeline, 'graph_2hop_typed'), a);
      assert.equal(twoHop.hardPoisonHits, expected.hard, `${first}->${second} hard hits`);
      assert.equal(twoHop.softPoisonHits, expected.soft, `${first}->${second} soft hits`);
      assert.equal(twoHop.verdict, expected.verdict, `${first}->${second} verdict`);
      // One hop never reaches C from A, and local rules see nothing at all.
      for (const mode of ['local_only', 'graph_1hop'] as const) {
        const decision = verdictOf(runReplay(timeline, mode), a);
        assert.equal(decision.crossPoisonHits, 0, `${mode} ${first}->${second}`);
        assert.equal(decision.verdict, 'ALLOW');
      }
    };
    expectA('hard', 'hard', { hard: 1, soft: 0, verdict: 'NON_CARD_RAIL_ONLY' });
    expectA('hard', 'soft', { hard: 0, soft: 1, verdict: 'STEP_UP_3DS' });
    expectA('soft', 'hard', { hard: 0, soft: 1, verdict: 'STEP_UP_3DS' });
    expectA('soft', 'soft', { hard: 0, soft: 0, verdict: 'ALLOW' });
  });

  it('links a high-collision fingerprint only with a corroborating subnet, and then only softly', () => {
    const image = softwareRenderer();
    const build = (eligibleSubnet: boolean) => {
      const carder = attempt({ account: 'carder', day: 0, cookie: 'ck_carder', device: image, card: 'x', ip: ipOf(77, eligibleSubnet) });
      const tenant = attempt({ account: 'tenant', day: 20, cookie: 'ck_tenant', device: image, card: 'y', ip: ipOf(12, eligibleSubnet) });
      return { timeline: [carder, tenant, fraudDispute(carder, 13)], tenant };
    };
    for (const mode of GRAPH_MODES) {
      const alone = build(false);
      const unlinked = verdictOf(runReplay(alone.timeline, mode), alone.tenant);
      assert.equal(unlinked.crossPoisonHits, 0, mode);
      assert.equal(unlinked.verdict, 'ALLOW');

      const corroborated = build(true);
      const linked = verdictOf(runReplay(corroborated.timeline, mode), corroborated.tenant);
      assert.equal(linked.hardPoisonHits, 0, mode);
      assert.equal(linked.softPoisonHits, 1, mode);
      assert.equal(linked.verdict, 'STEP_UP_3DS');
    }
  });
});

describe('false-positive / revenue self-harm audit', () => {
  it('meets every hard target in every mode', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const audit = comparison.report.modes[mode].falsePositiveAudit;
      assert.equal(audit.legitWhalesBlocked, 0, mode);
      assert.equal(audit.legitRdpWhalesFalseMerged, 0, mode);
      assert.equal(audit.legitAntidetectBuyersCardBlocked, 0, mode);
      assert.equal(audit.supportImpersonatedCustomersCrossPoisoned, 0, mode);
      assert.equal(audit.reissuedWhaleCardsBlocked, 0, mode);
      assert.equal(audit.disputeWonUnpoisonedCleanly, true, mode);
      assert.equal(audit.hardTargetsMet, true, mode);
      assert.deepEqual(audit.hardTargetViolations, []);
    }
    assert.equal(comparison.report.hardTargetsMet, true);
  });

  it('never takes the card rail away from a whale', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const whales = comparison.runs[mode].decisions.filter(
        (decision) => decision.groundTruthLabel === 'legit_whale' || decision.groundTruthLabel === 'legit_rdp_whale',
      );
      assert.ok(whales.length >= 80);
      for (const decision of whales) {
        assert.ok(['ALLOW', 'STEP_UP_3DS'].includes(decision.verdict), `${mode} ${decision.paymentId}: ${decision.verdict}`);
        assert.ok(!CARD_STOPPED.has(decision.disposition));
      }
      // Once a whale holds positive proof it is not asked again.
      const steppedUp = new Map<string, number>();
      for (const decision of whales) {
        if (decision.verdict === 'STEP_UP_3DS') steppedUp.set(decision.accountId, (steppedUp.get(decision.accountId) ?? 0) + 1);
      }
      for (const [accountId, count] of steppedUp) assert.equal(count, 1, `${mode} ${accountId} stepped up ${count} times`);
    }
  });

  it('does not merge RDP whales with the carder on the same software renderer and hosting subnet', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const run = comparison.runs[mode];
      for (const whale of scenario.rdp.whaleAccountIds) {
        const decisions = decisionsOf(run, whale);
        assert.ok(decisions.length >= 3);
        for (const decision of decisions) {
          assert.equal(decision.crossPoisonHits, 0, `${mode} ${whale}`);
          assert.ok(!decision.signalFamilies.includes('GRAPH') && !decision.signalFamilies.includes('POISON'));
        }
      }
    }
    // The audit is not vacuous: an engine that links on the fingerprint alone merges all five.
    const naive = runReplay(dataset.events, 'graph_2hop_typed', {
      ...replayOptions,
      engine: {
        ...CORE_ENGINE,
        classifyHardwareTelemetry: (telemetry) => ({
          ...CORE_ENGINE.classifyHardwareTelemetry(telemetry),
          collisionTier: 'TIER_DEDICATED_DESKTOP',
        }),
      },
    });
    assert.equal(naive.report.falsePositiveAudit.legitRdpWhalesFalseMerged, scenario.rdp.whaleAccountIds.length);
    assert.ok(naive.report.falsePositiveAudit.legitMobileSafariFalseMerged > 0);
    assert.equal(naive.report.falsePositiveAudit.hardTargetsMet, false);
  });

  it('gives a single-family antidetect buyer at most a 3DS step-up', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const buyers = comparison.runs[mode].decisions.filter(
        (decision) => decision.groundTruthLabel === 'legit_antidetect_buyer',
      );
      assert.ok(buyers.length >= 30);
      assert.ok(buyers.some((decision) => decision.verdict === 'STEP_UP_3DS'));
      for (const decision of buyers) {
        assert.ok(['ALLOW', 'STEP_UP_3DS'].includes(decision.verdict), `${mode}: ${decision.verdict}`);
        assert.ok(!decision.signalFamilies.includes('PAY') && !decision.signalFamilies.includes('GRAPH'));
        assert.equal(decision.succeeded, true, 'the honest buyer authenticates and pays');
      }
    }
  });

  it('keeps staff sessions out of the graph and lets them through', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const run = comparison.runs[mode];
      const staff = run.decisions.filter((decision) => decision.isStaffSession);
      assert.equal(staff.length, 7);
      assert.deepEqual([...new Set(staff.map((decision) => decision.accountId))].sort(), [...scenario.staff.visitedAccountIds].sort());
      for (const decision of staff) assert.equal(decision.verdict, 'ALLOW');
      // Seven accounts on one device, and still no hub: staff sessions never created an edge.
      assert.ok(run.quarantinedHubs.every((hub) => !hub.key.includes(scenario.staff.cookieId)));
      for (const accountId of scenario.staff.visitedAccountIds) {
        for (const decision of decisionsOf(run, accountId)) assert.equal(decision.crossPoisonHits, 0);
      }
    }
  });

  it('quarantines the unflagged support desk and cuts transit between its customers', () => {
    const hubAccounts = [...scenario.supportHub.honestAccountIds, scenario.supportHub.fraudAccountId].sort();
    for (const mode of REPLAY_GRAPH_MODES) {
      const run = comparison.runs[mode];
      // The fraudster among the six customers is charged back and poisoned...
      assert.ok(
        run.feedbackLog.some((entry) => entry.accountId === scenario.supportHub.fraudAccountId && entry.status === 'poisoned'),
      );
      // ...the desk's cookie is the quarantined hub, and no fraud workstation is.
      const cookieHub = run.quarantinedHubs.find((hub) => hub.key === `cookie:${scenario.supportHub.cookieId}`);
      assert.ok(cookieHub, `${mode}: support desk not quarantined`);
      assert.deepEqual([...cookieHub.accountIds].sort(), hubAccounts);
      for (const hub of run.quarantinedHubs) assert.deepEqual([...hub.accountIds].sort(), hubAccounts);
      // ...and none of the five honest customers ever sees that poison.
      for (const accountId of scenario.supportHub.honestAccountIds) {
        const decisions = decisionsOf(run, accountId);
        assert.ok(decisions.some((decision) => decision.tsMs > SYNTHETIC_T0_MS + 29 * DAY), 'pays after the chargeback');
        for (const decision of decisions) {
          assert.equal(decision.crossPoisonHits, 0, `${mode} ${accountId}`);
          assert.ok(!decision.signalFamilies.includes('POISON'));
          assert.ok(!CARD_STOPPED.has(decision.disposition));
        }
      }
    }
    // The audit is not vacuous: without the hub rule the same customers are cross-poisoned.
    for (const mode of GRAPH_MODES) {
      const noQuarantine = runReplay(dataset.events, mode, {
        ...replayOptions,
        config: { ...dataset.replayConfig, hubQuarantineMinAccounts: 1_000_000 },
      });
      const audit = noQuarantine.report.falsePositiveAudit;
      assert.equal(audit.supportImpersonatedCustomersCrossPoisoned, scenario.supportHub.honestAccountIds.length, mode);
      assert.ok(audit.legitWhalesBlocked > 0);
      assert.equal(audit.hardTargetsMet, false);
    }
  });

  it('lets a whale pay with a reissued card without friction', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const run = comparison.runs[mode];
      const audit = run.report.falsePositiveAudit;
      assert.equal(audit.reissuedWhaleCardsSeen, scenario.reissuedWhaleAccountIds.length);
      assert.equal(audit.reissuedWhaleCardsAllowed, audit.reissuedWhaleCardsSeen);
      const continuity = run.decisions.filter((decision) => decision.instrumentReissueContinuityMatch);
      assert.deepEqual(continuity.map((decision) => decision.accountId).sort(), [...scenario.reissuedWhaleAccountIds].sort());
      for (const decision of continuity) {
        assert.equal(decision.instrumentKnownToAccount, false);
        assert.equal(decision.verdict, 'ALLOW');
      }
    }
  });

  it('un-poisons cleanly after dispute_won and never poisons on a service dispute', () => {
    const { accountId, partnerAccountId, poisonedAtMs, wonAtMs } = scenario.disputeWon;
    for (const mode of REPLAY_GRAPH_MODES) {
      const run = comparison.runs[mode];
      const during = (decision: ReplayDecisionRecord) => decision.tsMs >= poisonedAtMs && decision.tsMs < wonAtMs;
      const after = (decision: ReplayDecisionRecord) => decision.tsMs >= wonAtMs;

      // While the dispute is open the account itself is poisoned in every mode...
      const own = decisionsOf(run, accountId);
      assert.equal(own.filter(during).length, 1);
      for (const decision of own.filter(during)) {
        assert.equal(decision.verdict, 'NON_CARD_RAIL_ONLY', mode);
        assert.ok(decision.signalFamilies.includes('POISON'));
      }
      // ...and the household partner on the same cookie only where the graph exists.
      const partner = decisionsOf(run, partnerAccountId);
      assert.equal(partner.filter(during).length, 1);
      for (const decision of partner.filter(during)) {
        assert.equal(decision.verdict, mode === 'local_only' ? 'ALLOW' : 'NON_CARD_RAIL_ONLY', mode);
      }
      // After the win both are clean again.
      for (const decision of [...own.filter(after), ...partner.filter(after)]) {
        assert.equal(decision.verdict, 'ALLOW', mode);
        assert.deepEqual(decision.poisonTargets, []);
        assert.deepEqual(decision.signalFamilies, []);
      }
      assert.equal(own.filter(after).length + partner.filter(after).length, 2);
      const won = run.report.falsePositiveAudit.disputeWon;
      assert.equal(won.poisonLifted, 1);
      assert.equal(won.decisionsPoisonedBeforeWin, mode === 'local_only' ? 1 : 2);
      assert.equal(won.decisionsStillPoisonedAfterWin, 0);
      assert.ok(run.feedbackLog.some((entry) => entry.feedbackType === 'dispute_won' && entry.status === 'lifted'));

      // Service disputes are recorded and ignored.
      const service = run.feedbackLog.filter((entry) => entry.feedbackType === 'service_dispute');
      assert.equal(service.length, scenario.serviceDisputeAccountIds.length);
      for (const entry of service) assert.equal(entry.status, 'service_ignored');
      for (const serviceAccount of scenario.serviceDisputeAccountIds) {
        for (const decision of decisionsOf(run, serviceAccount)) {
          assert.deepEqual(decision.poisonTargets, []);
          assert.ok(!CARD_STOPPED.has(decision.disposition));
        }
      }
    }
  });

  it('issues no automatic preemptive refund on an honest payment', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      assert.equal(comparison.report.modes[mode].preemptive.autoRefundsOnLegit.count, 0, mode);
    }
  });
});

describe('metrics, report and CLI', () => {
  it('accounts for every eventually disputed fraud payment exactly once', () => {
    for (const mode of REPLAY_GRAPH_MODES) {
      const report = comparison.report.modes[mode];
      const { prePayment, preemptive, totals } = report;
      assert.equal(totals.eventualDisputedFraudTx, comparison.report.modes.local_only.totals.eventualDisputedFraudTx);
      assert.equal(prePayment.preventedCount + preemptive.preemptiveSavesCount + report.missed.count, totals.eventualDisputedFraudTx);
      assert.equal(prePayment.byAction.blockOrNonCardRail.count + prePayment.byAction.stepUp3ds.count, prePayment.preventedCount);
      assert.equal(
        prePayment.byAction.blockOrNonCardRail.cents + prePayment.byAction.stepUp3ds.cents,
        prePayment.grossPreventedCents,
      );
      const expected = Math.round(((prePayment.preventedCount + preemptive.preemptiveSavesCount) / totals.eventualDisputedFraudTx) * 1000) / 10;
      assert.equal(report.combinedOnlineProtectionRatePct, expected);
      let disputed = 0;
      let prevented = 0;
      let saves = 0;
      for (const archetype of Object.values(prePayment.byArchetype)) {
        disputed += archetype.disputedTx;
        prevented += archetype.preventedCount;
        saves += archetype.preemptiveSavesCount;
        assert.equal(archetype.preventedCount + archetype.preemptiveSavesCount + archetype.missedCount, archetype.disputedTx);
      }
      assert.deepEqual([disputed, prevented, saves], [totals.eventualDisputedFraudTx, prePayment.preventedCount, preemptive.preemptiveSavesCount]);
    }
  });

  it('counts a preemptive save only for an automatic refund issued strictly before the payment\'s own dispute', () => {
    const firstFraudFeedback = new Map<string, number>();
    for (const event of dataset.events) {
      if (event.kind === 'feedback_arrival' && event.isFraudReason && event.feedbackType !== 'dispute_won') {
        if (!firstFraudFeedback.has(event.paymentId)) firstFraudFeedback.set(event.paymentId, event.tsMs);
      }
    }
    for (const mode of REPLAY_GRAPH_MODES) {
      const run = comparison.runs[mode];
      const decisionByPayment = new Map(run.decisions.map((decision) => [decision.paymentId, decision]));
      let saves = 0;
      const seen = new Set<string>();
      for (const refund of run.refunds) {
        const decision = decisionByPayment.get(refund.paymentId)!;
        // A refund can only concern a payment that exists and was made before the trigger arrived.
        assert.ok(decision.transactionCreated && decision.succeeded);
        assert.ok(decision.tsMs <= refund.tsMs);
        if (mode === 'local_only') assert.notEqual(refund.relation, 'graph_sibling');
        if (refund.recommendation !== 'AUTO_PREEMPTIVE_REFUND' || seen.has(refund.paymentId)) continue;
        seen.add(refund.paymentId);
        assert.equal(refund.linkStrength, 'hard', 'a soft link alone never refunds');
        const ownDispute = firstFraudFeedback.get(refund.paymentId);
        if (decision.groundTruthLabel.startsWith('fraud_') && ownDispute !== undefined && refund.tsMs < ownDispute) saves++;
      }
      assert.equal(run.report.preemptive.preemptiveSavesCount, saves, mode);
      assert.ok(saves > 0);
    }
    const siblingSaves = (mode: ReplayGraphMode) =>
      comparison.runs[mode].refunds.filter(
        (refund) => refund.relation === 'graph_sibling' && refund.recommendation === 'AUTO_PREEMPTIVE_REFUND',
      ).length;
    assert.equal(siblingSaves('local_only'), 0);
    assert.ok(siblingSaves('graph_1hop') > 0 && siblingSaves('graph_2hop_typed') > 0);
  });

  it('stops single-account card testers with local velocity rules alone', () => {
    const local = comparison.runs.local_only;
    for (const tester of scenario.cardTesterAccountIds) {
      const attempts = decisionsOf(local, tester);
      assert.ok(attempts.length >= 30);
      const reachedPsp = attempts.filter((decision) => decision.transactionCreated).length;
      assert.ok(reachedPsp <= 8, `${tester}: ${reachedPsp} attempts reached the PSP`);
      assert.ok(attempts.slice(10).every((decision) => CARD_STOPPED.has(decision.disposition)));
    }
  });

  it('is reproducible and renders the three-mode comparison', () => {
    const again = runReplayComparison(dataset.events, replayOptions);
    assert.deepEqual(withoutPerformance(again.report), withoutPerformance(comparison.report));
    const markdown = renderComparisonMarkdown(comparison.report);
    assert.match(markdown, /\| Metric \| `local_only` \| `graph_1hop` \| `graph_2hop_typed` \|/);
    for (const needle of ['Pre-payment recall', 'Saves before own dispute', 'Combined protection rate', 'Legit whales blocked', 'Hard targets: all met']) {
      assert.ok(markdown.includes(needle), needle);
    }
  });

  it('observation mode ingests history as it happened and still decides causally', () => {
    const observed = runReplay(dataset.events, 'graph_2hop_typed', {
      ...replayOptions,
      config: { ...dataset.replayConfig, counterfactual: false },
    });
    assert.equal(observed.report.totals.feedbackSuppressed, 0);
    for (const decision of observed.decisions) {
      assert.equal(decision.transactionCreated, true);
      assert.equal(decision.succeeded, decision.historicalOutcome === 'succeeded');
    }
    assert.ok(observed.report.prePayment.recallPct > comparison.report.modes.local_only.prePayment.recallPct);
  });

  it('round-trips NDJSON and runs through the CLI', () => {
    const dir = mkdtempSync(join(tmpdir(), 'doorman-replay-'));
    try {
      const input = join(dir, 'timeline.ndjson');
      const json = join(dir, 'report.json');
      const decisions = join(dir, 'decisions.ndjson');
      const ndjson = serializeNdjsonTimeline(dataset.events);
      writeFileSync(input, ndjson);
      assert.deepEqual(parseNdjsonTimeline(ndjson), JSON.parse(JSON.stringify(dataset.events)));

      let output = '';
      const result = runCli(
        ['--input', input, '--established-domains', 'example.test', '--json', json, '--decisions', decisions, '--assert-targets'],
        (text) => {
          output += text;
        },
      );
      assert.equal(result.exitCode, 0);
      assert.match(output, /## Point-in-Time Replay/);
      const written = JSON.parse(readFileSync(json, 'utf8')) as ReplayComparisonReport;
      assert.equal(written.dataset.name, 'timeline.ndjson');
      for (const mode of REPLAY_GRAPH_MODES) {
        assert.deepEqual(written.modes[mode].prePayment, comparison.report.modes[mode].prePayment);
        assert.deepEqual(written.modes[mode].preemptive, comparison.report.modes[mode].preemptive);
        assert.deepEqual(written.modes[mode].falsePositiveAudit, comparison.report.modes[mode].falsePositiveAudit);
      }
      const decisionLines = readFileSync(decisions, 'utf8').trim().split('\n');
      assert.equal(decisionLines.length, 3 * comparison.runs.local_only.decisions.length);

      let synthetic = '';
      const defaultRun = runCli(['--quiet', '--json', join(dir, 'synthetic.json')], (text) => {
        synthetic += text;
      });
      assert.equal(defaultRun.exitCode, 0);
      assert.deepEqual(withoutPerformance(defaultRun.report!), withoutPerformance(comparison.report));
      assert.doesNotMatch(synthetic, /## Point-in-Time Replay/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects malformed timelines with the offending line', () => {
    const good = JSON.stringify(dataset.events[0]);
    assert.throws(() => parseNdjsonTimeline(`${good}\n{not json}\n`), (err: unknown) => err instanceof ReplayInputError && /line 2/.test(err.message));
    assert.throws(
      () => parseNdjsonTimeline(`${good}\n${JSON.stringify({ ...dataset.events[0], groundTruthLabel: 'unknown' })}\n`),
      /line 2: unknown groundTruthLabel/,
    );
    assert.throws(() => parseNdjsonTimeline(JSON.stringify({ kind: 'feedback_arrival', tsMs: 1, paymentId: 'p', accountId: 'a' })), /feedbackId/);
    assert.deepEqual(parseNdjsonTimeline('\n\n'), []);
  });
});
