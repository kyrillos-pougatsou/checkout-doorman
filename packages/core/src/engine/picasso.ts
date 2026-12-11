/**
 * Verdict on one render-challenge answer for a `gpu_class x challenge_id` pair.
 *
 * `passed` is tri-state: `null` means the pair has no trusted reference yet
 * (learning phase), so the answer can neither pass nor fail and must not be
 * held against the visitor.
 */
export interface PicassoEvaluation {
  passed: boolean | null;
  /** Whether the answer should be recorded as an observation for this pair. */
  shouldRecordObservation: boolean;
  reason?: string;
}

export function evaluatePicassoAnswer(params: {
  responseHash: string | null | undefined;
  trustedHashesForGpuAndChallenge: ReadonlySet<string>;
  totalTrustedCountForPair: number;
}): PicassoEvaluation {
  const { responseHash, trustedHashesForGpuAndChallenge, totalTrustedCountForPair } = params;
  if (!responseHash) {
    return { passed: false, shouldRecordObservation: false, reason: 'PICASSO_MISSING_RESPONSE' };
  }
  if (totalTrustedCountForPair === 0) {
    return { passed: null, shouldRecordObservation: true };
  }
  if (trustedHashesForGpuAndChallenge.has(responseHash)) {
    return { passed: true, shouldRecordObservation: true };
  }
  return { passed: false, shouldRecordObservation: true, reason: 'PICASSO_HASH_MISMATCH' };
}
