import type { PreemptiveRefundEvInput, PreemptiveRefundEvResult } from './types.ts';

function cents(value: number): number {
  return Number.isFinite(value) && value > 0 ? value : 0;
}

/**
 * Expected-value check for refunding a sibling payment before it is disputed.
 *
 *     refund cost        = amount + fee loss
 *     expected keep loss = P(dispute) * (amount + dispute fee + ratio penalty)
 *
 * - A verified whale sibling is never refunded automatically.
 * - A hard link with a foreign cardholder name is confirmed theft: always queued.
 * - A hard link alone is queued only when refunding is cheaper than keeping.
 * - A soft link never refunds on its own; with a foreign cardholder name it
 *   is offered for human review when refunding is cheaper than keeping.
 */
export function computePreemptiveRefundEv(input: PreemptiveRefundEvInput): PreemptiveRefundEvResult {
  const amountCents = cents(input.amountCents);
  const pDispute = Number.isFinite(input.pDispute) ? Math.min(1, Math.max(0, input.pDispute)) : 0;
  const refundCostCents = amountCents + cents(input.feeLossCents);
  const keepExpectedLossCents = Math.round(
    pDispute * (amountCents + cents(input.disputeFeeCents) + cents(input.ratioPenaltyCents)),
  );
  const hard = input.linkStrength === 'hard';
  const confirmedTheft = hard && input.cardholderMismatch === true;
  const refundIsCheaper = refundCostCents < keepExpectedLossCents;
  const withinAutoLimit = amountCents <= input.autoRefundMaxCents;

  const result = (
    recommendation: PreemptiveRefundEvResult['recommendation'],
    rationale: string,
  ): PreemptiveRefundEvResult => ({
    shouldQueue: recommendation !== 'SKIP',
    recommendation,
    refundCostCents,
    keepExpectedLossCents,
    rationale,
  });

  if (input.siblingIsVerifiedWhale === true) {
    return confirmedTheft
      ? result('REVIEW_PREEMPTIVE_REFUND', 'Verified whale sibling with a hard link and a foreign cardholder name: manual review only.')
      : result('SKIP', 'Verified whale sibling: never refunded preemptively without confirmed theft.');
  }

  if (confirmedTheft) {
    return withinAutoLimit
      ? result('AUTO_PREEMPTIVE_REFUND', 'Hard link with a foreign cardholder name, amount within the auto-refund limit.')
      : result('REVIEW_PREEMPTIVE_REFUND', 'Hard link with a foreign cardholder name, amount above the auto-refund limit.');
  }

  if (hard) {
    if (!refundIsCheaper) {
      return result('SKIP', 'Hard link, but refunding costs more than the expected dispute loss.');
    }
    return withinAutoLimit
      ? result('AUTO_PREEMPTIVE_REFUND', 'Hard link and refunding is cheaper than the expected dispute loss.')
      : result('REVIEW_PREEMPTIVE_REFUND', 'Hard link and refunding is cheaper than the expected dispute loss, amount above the auto-refund limit.');
  }

  if (input.cardholderMismatch === true && refundIsCheaper) {
    return result('REVIEW_PREEMPTIVE_REFUND', 'Soft link corroborated by a foreign cardholder name: manual review only.');
  }
  return result('SKIP', 'Soft link alone never triggers a preemptive refund.');
}
