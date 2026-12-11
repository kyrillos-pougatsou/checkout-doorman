/**
 * Checkout Doorman decision engine: pure, synchronous, CPU-only functions.
 * Nothing in this package performs I/O, so every function is safe on the hot
 * path and reproducible in point-in-time replay.
 */

export * from './types.ts';

export { classifyHardwareTelemetry } from './taxonomy.ts';
export type { HardwareTaxonomyDetail, TelemetryIntegrityProbes } from './taxonomy.ts';

export { analyzeEmail, normalizeCardholderHash } from './identity.ts';
export { DISPOSABLE_DOMAINS, PRIVACY_RELAY_DOMAINS } from './disposable-domains.ts';

export { evaluatePicassoAnswer } from './picasso.ts';
export type { PicassoEvaluation } from './picasso.ts';

export {
  SEALED_TOKEN_LENGTH,
  SEALED_TOKEN_PLAINTEXT_BYTES,
  SEALED_TOKEN_RAW_BYTES,
  deriveSiteAeadKey,
  mintSealedToken,
  verifySealedToken,
} from './sealed-token.ts';

export { decideAction } from './rules.ts';
export type { DecisionContext, DecisionTelemetryHints } from './rules.ts';

export { computePreemptiveRefundEv } from './refund-ev.ts';

export { localeToRegion, timezoneToCountry } from './timezone-country.ts';
