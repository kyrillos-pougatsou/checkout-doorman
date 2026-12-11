import { SDK_VERSION, clockMs, hostWindow, pause } from './env.ts';
import type { Host } from './env.ts';
import { answerChallenge } from './picasso.ts';
import { collectProbes, releaseGraphics } from './probes.ts';

/**
 * Checkout Doorman browser SDK.
 *
 *   init({ siteKey, endpoint: '/_dm' })   start collecting (idempotent)
 *   await identify({ action })            tokens for the merchant backend
 *   await ready()                         the same, without marking an action
 *   getEventToken()                       the session handle, synchronously
 *
 * Guarantees the embedding page can rely on:
 *  - no call throws and no promise rejects; `ready()` / `identify()` resolve
 *    within `maxWaitMs` (400 ms unless overridden) whatever the network does;
 *  - one static file: no dynamic import, no second script, no chunk to fail;
 *  - nothing on the page is patched, and no listener is attached to a form
 *    control, a keystroke or the clipboard. The only events observed are the
 *    first pointer press (a boolean, never a target or coordinates), tab
 *    visibility changes and `pagehide`.
 *
 * Wave 0 posts `/v1/session` from inside `init()`. Wave 1 runs the probes and
 * the render challenge in idle slices and posts `/v1/telemetry` once.
 */

export interface InitOptions {
  /** Public site key (`dm_pk_...`). */
  siteKey: string;
  /** First-party collector prefix on the page origin. Default `/_dm`. */
  endpoint?: string;
  /** Set to false on pages whose CSP forbids `blob:` workers. Default true. */
  workerProbe?: boolean;
  /** Set to false on pages whose CSP forbids inline scripts in frames. Default true. */
  frameProbe?: boolean;
  /** Set to false on pages whose CSP lacks `wasm-unsafe-eval`. Default true. */
  wasmProbe?: boolean;
}

export interface WaitOptions {
  /** Longest time to wait, in milliseconds. Default 400, capped at 5000. */
  maxWaitMs?: number;
}

export interface IdentifyOptions extends WaitOptions {
  /** Name of the action about to be decided, e.g. `checkout`. */
  action?: string;
}

export interface DoormanResult {
  /** `ready` once a sealed token is cached; `degraded` otherwise. */
  status: 'ready' | 'degraded';
  /** Session handle (`ev_...`) to pass to `/v1/decide`, or null before Wave 0 answered. */
  eventToken: string | null;
  /** Sealed pre-evaluation for the merchant SDK's local fast path. */
  sealedToken: string | null;
  /** How long this call waited, in milliseconds. */
  elapsedMs: number;
}

export const version = SDK_VERSION;

const DEFAULT_ENDPOINT = '/_dm';
const DEFAULT_MAX_WAIT_MS = 400;
const MAX_WAIT_CEILING_MS = 5000;
const REQUEST_TIMEOUT_MS = 4000;
const RETRY_DELAY_MS = 700;
/** A sealed token older than this is re-minted on the next `identify()`. */
const SEALED_REFRESH_AFTER_MS = 60000;

let started = false;
/** A request that can still change the tokens is in flight. */
let busy = false;
let sessionToken: string | null = null;
let sealedToken: string | null = null;
let sealedAtMs = 0;
let openedAtMs = 0;
let telemetryUrl = '';
let telemetryBody: string | null = null;
/** The telemetry request has been started and not answered yet. */
let unanswered = false;
let pointerSeen = false;
let visibilitySwitches = 0;
let firstIdentify: { action: string | null; elapsedMs: number } | null = null;
let waiters: Array<() => void> = [];

function settleWaiters(): void {
  busy = false;
  const pending = waiters;
  waiters = [];
  for (let i = 0; i < pending.length; i++) pending[i]!();
}

/** One POST. Resolves to `[body, false]`, or `[null, retryable]` on failure; never rejects. */
function postOnce(win: Host, url: string, body: string): Promise<[Host, boolean]> {
  return new Promise((resolve) => {
    let controller: Host = null;
    const timer = setTimeout(() => {
      resolve([null, true]);
      try {
        if (controller) controller.abort();
      } catch (e) {
        // Nothing to abort.
      }
    }, REQUEST_TIMEOUT_MS);
    const fail = (retryable: boolean): void => {
      clearTimeout(timer);
      resolve([null, retryable]);
    };
    try {
      const request: Host = {
        method: 'POST',
        credentials: 'same-origin',
        keepalive: true,
        headers: { 'content-type': 'application/json' },
        body,
      };
      if (typeof win.AbortController === 'function') {
        controller = new win.AbortController();
        request.signal = controller.signal;
      }
      Promise.resolve(win.fetch(url, request))
        .then((response: Host) => {
          if (!response || !response.ok) {
            fail(!response || response.status >= 500 || response.status === 429);
            return undefined;
          }
          return response.json().then((data: Host) => {
            clearTimeout(timer);
            resolve([data !== null && typeof data === 'object' ? data : null, false]);
          });
        })
        .then(undefined, () => fail(true));
    } catch (e) {
      fail(false);
    }
  });
}

/** POST with one retry on a network error, a timeout or a 5xx. Null on failure; never rejects. */
async function postJson(win: Host, url: string, body: string): Promise<Host | null> {
  for (let attempt = 0; attempt < 2; attempt++) {
    if (attempt > 0) await pause(RETRY_DELAY_MS);
    const outcome = await postOnce(win, url, body);
    if (outcome[0]) return outcome[0];
    if (!outcome[1]) return null;
  }
  return null;
}

async function sendTelemetry(win: Host): Promise<void> {
  if (telemetryBody === null) return;
  unanswered = true;
  const reply = await postJson(win, telemetryUrl, telemetryBody);
  unanswered = false;
  if (reply && typeof reply.sealed_token === 'string' && reply.sealed_token !== '') {
    sealedToken = reply.sealed_token;
    sealedAtMs = clockMs();
    if (typeof reply.session_token === 'string' && reply.session_token !== '') sessionToken = reply.session_token;
  }
}

/**
 * Coarse behavioural cadence. The listeners record that a pointer was used
 * and how often the tab was hidden; they read nothing from the event.
 */
function observeCadence(win: Host): void {
  const doc = win.document;
  // A press, not a move: browsers synthesise pointer moves on their own when
  // a page loads under a resting cursor.
  const onPointer = (): void => {
    pointerSeen = true;
    win.removeEventListener('pointerdown', onPointer, true);
  };
  win.addEventListener('pointerdown', onPointer, { capture: true, passive: true });
  doc.addEventListener('visibilitychange', () => {
    if (doc.visibilityState === 'hidden') visibilitySwitches++;
  });
  // The tab is going away while the telemetry request is unanswered: hand a
  // copy to the browser's beacon queue. The collector accepts telemetry once
  // per session, so a duplicate is harmless.
  win.addEventListener('pagehide', () => {
    try {
      const nav = win.navigator;
      if (unanswered && telemetryBody !== null && typeof nav.sendBeacon === 'function') {
        nav.sendBeacon(telemetryUrl, new win.Blob([telemetryBody], { type: 'application/json' }));
      }
    } catch (e) {
      // Best effort.
    }
  });
}

async function collect(win: Host, siteKey: string, base: string, options: InitOptions): Promise<void> {
  const pageOpenedAtMs = Date.now();
  try {
    observeCadence(win);
  } catch (e) {
    // Cadence stays at its defaults.
  }
  // Wave 0 goes out first; the probes then run in idle time while it is in flight.
  const sessionRequest = postJson(win, base + '/v1/session', JSON.stringify({ site_key: siteKey }));
  const probing = collectProbes(win, {
    workerProbe: options.workerProbe !== false,
    frameProbe: options.frameProbe !== false,
    wasmProbe: options.wasmProbe !== false,
  });

  const session = await sessionRequest;
  if (!session || typeof session.session_token !== 'string' || session.session_token === '') {
    releaseGraphics(await probing);
    return;
  }
  sessionToken = session.session_token;

  const probes = await probing;
  const challenge = session.challenge !== null && typeof session.challenge === 'object' ? session.challenge : null;
  const answer = challenge ? await answerChallenge(win, probes.gl, challenge) : null;
  releaseGraphics(probes);

  telemetryBody = JSON.stringify({
    site_key: siteKey,
    session_token: sessionToken,
    challenge_response_hash: answer,
    completeness: (challenge && answer === null) || probes.incomplete ? 'partial_downgrade' : 'complete',
    telemetry: probes.telemetry,
    // Context the collector contract has no field for; ignored by collectors
    // that do not know it.
    aux: {
      sdk: SDK_VERSION,
      pageOpenedAtMs,
      pointerSeen,
      visibilitySwitches,
      identify: firstIdentify,
      viewport: probes.viewport,
      glMaxTextureSize: probes.glMaxTextureSize,
      glMaxViewport: probes.glMaxViewport,
      wasmSimd: probes.wasmSimd,
      sliceMs: probes.sliceMs,
    },
  });
  await sendTelemetry(win);
}

/**
 * Starts collection. Safe to call more than once: only the first call with a
 * valid site key has an effect. Never throws.
 */
export function init(options: InitOptions): void {
  try {
    if (started) return;
    const siteKey = options && typeof options.siteKey === 'string' ? options.siteKey.trim() : '';
    if (siteKey.length < 8 || siteKey.length > 128) return;
    started = true;
    openedAtMs = clockMs();

    const win = hostWindow();
    if (!win || typeof win.fetch !== 'function') return;

    let base = typeof options.endpoint === 'string' ? options.endpoint.trim() : '';
    if (!/^(\/|https?:\/\/)/.test(base) || base.length > 512) base = DEFAULT_ENDPOINT;
    base = base.replace(/\/+$/, '');
    telemetryUrl = base + '/v1/telemetry';

    busy = true;
    collect(win, siteKey, base, options).then(settleWaiters, settleWaiters);
  } catch (e) {
    settleWaiters();
  }
}

function waitBudget(options: WaitOptions | undefined): number {
  const value = options ? options.maxWaitMs : undefined;
  return typeof value === 'number' && value >= 0 && isFinite(value)
    ? Math.min(value, MAX_WAIT_CEILING_MS)
    : DEFAULT_MAX_WAIT_MS;
}

/**
 * Resolves with the cached tokens as soon as collection has finished, and
 * with whatever is known once `maxWaitMs` has passed. Never rejects.
 */
export function ready(options?: WaitOptions): Promise<DoormanResult> {
  const calledAtMs = clockMs();
  return new Promise((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const settle = (): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      const at = waiters.indexOf(settle);
      if (at !== -1) waiters.splice(at, 1);
      resolve({
        status: sealedToken !== null ? 'ready' : 'degraded',
        eventToken: sessionToken,
        sealedToken,
        elapsedMs: Math.max(0, Math.round(clockMs() - calledAtMs)),
      });
    };
    try {
      const win = hostWindow();
      if (!win) {
        settle();
        return;
      }
      if (started && !busy) {
        // Sealed tokens are short-lived. On a page that has been open for a
        // while, ask the collector for a fresh one; if that fails or outlasts
        // the deadline, the cached token is returned as is.
        if (sealedToken === null || clockMs() - sealedAtMs < SEALED_REFRESH_AFTER_MS) {
          settle();
          return;
        }
        busy = true;
        sendTelemetry(win).then(settleWaiters, settleWaiters);
      }
      waiters.push(settle);
      timer = setTimeout(settle, waitBudget(options));
    } catch (e) {
      settle();
    }
  });
}

/**
 * Call right before the protected action (submit, pay, claim) and pass the
 * tokens to the backend. Same resolution rules as `ready()`.
 */
export function identify(options?: IdentifyOptions): Promise<DoormanResult> {
  try {
    if (started && firstIdentify === null) {
      const action = options && typeof options.action === 'string' ? options.action.slice(0, 64) : null;
      firstIdentify = { action, elapsedMs: Math.round(clockMs() - openedAtMs) };
    }
  } catch (e) {
    // Cadence is best effort.
  }
  return ready(options);
}

/** The session handle (`ev_...`), or null until Wave 0 has answered. */
export function getEventToken(): string | null {
  return sessionToken;
}
