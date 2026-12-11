/**
 * Checkout Doorman Core: the pure decision engine plus the Core API server
 * built on it.
 */

export * from './engine/index.ts';

export { DEVELOPMENT_MASTER_KEY, HOT_PATH_SESSION_SQL, createDoormanServer } from './server/app.ts';
export type { DoormanServer, DoormanServerOptions, ListenOptions } from './server/app.ts';

export {
  AuthSiteCache,
  CONFIG_CHANGED_CHANNEL,
  DecisionContextCache,
  PicassoCache,
  SessionCache,
  resolveHoldoutPct,
  resolveMode,
  sealedTokenSecretFor,
} from './server/caches.ts';
export type {
  CachedApiKeyAndSite,
  CachedBrowserSession,
  CachedSite,
  CollectorDiagnostics,
  DecisionContextCacheOptions,
  PrecomputedSessionEval,
  SessionIpInfo,
  SiteRulesConfig,
} from './server/caches.ts';

export { TelemetryBuffer } from './server/telemetry-buffer.ts';
export type { TelemetryBufferOptions, TelemetryEventRow } from './server/telemetry-buffer.ts';

export {
  HEADER_CLIENT_IP,
  HEADER_EDGE_INTERNAL,
  HEADER_H2,
  HEADER_JA4,
  HEADER_PROXY_SIG,
  HEADER_TCP_OS,
  HEADER_TIMESTAMP,
  PROXY_SIG_MAX_SKEW_MS,
  proxySignatureMessage,
  resolveClientNetwork,
  signProxyHeaders,
} from './server/edge-headers.ts';
export type { ClientNetwork, EdgeTrustOptions } from './server/edge-headers.ts';

export {
  OutboxDispatcher,
  WEBHOOK_MAX_ATTEMPTS,
  enqueueOutboxEvent,
  isWebhookTargetAllowed,
  lockOutboxForSite,
  pullEvents,
  signWebhookPayload,
  verifyWebhookSignature,
} from './server/outbox.ts';
export type { OutboxDispatcherOptions, OutboxEventType, PullEventsResult, PulledEvent } from './server/outbox.ts';

export { evaluateDecision } from './server/decide.ts';
export type { DecideBody, DecisionResponse } from './server/decide.ts';
export { recordPaymentAttempt } from './server/payments.ts';
export type { PaymentAttemptBody, PaymentAttemptResult } from './server/payments.ts';
export { SERVICE_DISPUTE_REASON_CODES, isFraudFeedback, processFeedback } from './server/feedback.ts';
export type { FeedbackBody, FeedbackResult } from './server/feedback.ts';
export { importHistoricalPayments } from './server/import.ts';
export type { HistoricalPayment, ImportBody, ImportResult } from './server/import.ts';
export { deriveInstrument } from './server/instruments.ts';
export type { CardInput, DerivedInstrument } from './server/instruments.ts';
