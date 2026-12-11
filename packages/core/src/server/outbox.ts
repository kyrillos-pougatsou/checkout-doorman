import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import type { FastifyInstance } from 'fastify';
import type { Pool } from 'pg';
import type { Queryable } from '../db/graph-sql.ts';
import type { AuthSiteCache, CachedSite } from './caches.ts';
import { requireApiKey } from './context.ts';
import type { ServerDeps } from './context.ts';
import { elapsedUs, errorMessage, hmacSha256Hex, safeEqual } from './util.ts';

const LATENCY_HEADER = 'x-doorman-latency-us';

export type OutboxEventType =
  | 'ring.poisoned'
  | 'poison.lifted'
  | 'link.revoked'
  | 'preemptive_refund.recommended'
  | 'account.cards_frozen';

/** Advisory-lock namespace of the per-site outbox writer queue (arbitrary constant). */
const OUTBOX_LOCK_CLASS = 0x444d4f42;

function siteLockId(siteId: string): number {
  return createHash('sha256').update(siteId).digest().readInt32BE(0);
}

/**
 * Makes the calling transaction the only outbox writer of its site until it
 * ends. `cursor_id` comes from a sequence, which is taken before commit; with
 * writers queued, cursor order equals commit order and a pull reader can
 * never see a higher cursor while a lower one is still in flight. Call it
 * first in any transaction that will enqueue events.
 */
export async function lockOutboxForSite(client: Queryable, siteId: string): Promise<void> {
  await client.query('SELECT pg_advisory_xact_lock($1, $2)', [OUTBOX_LOCK_CLASS, siteLockId(siteId)]);
}

export interface EnqueuedEvent {
  cursorId: string;
  eventId: string;
}

/** Writes one outbox row inside the caller's transaction. */
export async function enqueueOutboxEvent(
  client: Queryable,
  site: Pick<CachedSite, 'id' | 'webhookUrl'>,
  eventType: OutboxEventType,
  dedupeKey: string,
  payload: Record<string, unknown>,
): Promise<EnqueuedEvent> {
  const { rows } = await client.query<{ cursor_id: string; event_id: string }>(
    `INSERT INTO events_outbox (site_id, event_type, dedupe_key, payload, webhook_status)
     VALUES ($1, $2, $3, $4::jsonb, $5)
     RETURNING cursor_id, event_id`,
    [site.id, eventType, dedupeKey, JSON.stringify(payload), site.webhookUrl ? 'pending' : 'skipped_no_url'],
  );
  return { cursorId: String(rows[0]!.cursor_id), eventId: rows[0]!.event_id };
}

// ---------------------------------------------------------------------------
// Webhook signing
// ---------------------------------------------------------------------------

/** `t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">` */
export function signWebhookPayload(webhookSecret: string, rawBody: string, unixSeconds: number): string {
  return `t=${unixSeconds},v1=${hmacSha256Hex(webhookSecret, `${unixSeconds}.${rawBody}`)}`;
}

/** Verifies an `X-Doorman-Signature` header; `toleranceSeconds` bounds replay. */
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
  const expected = hmacSha256Hex(webhookSecret, `${timestamp}.${body}`);
  return candidates.some((candidate) => safeEqual(candidate.toLowerCase(), expected));
}

// ---------------------------------------------------------------------------
// Pull cursor
// ---------------------------------------------------------------------------

export interface PulledEvent {
  cursor: number;
  event_id: string;
  type: string;
  created_at: string;
  payload: Record<string, unknown>;
}

export interface PullEventsResult {
  events: PulledEvent[];
  /** Pass as `after_cursor` on the next call. */
  next_cursor: number;
  has_more: boolean;
}

interface OutboxRow {
  cursor_id: string;
  event_id: string;
  event_type: string;
  payload: Record<string, unknown>;
  created_at: Date;
  settled: boolean;
}

/**
 * Reads events after a cursor without ever skipping one.
 *
 * A row counts as settled when the transaction that wrote it is older than
 * every transaction still in progress (`pg_snapshot_xmin`), i.e. nothing that
 * started before it can still commit a lower `cursor_id`. The result stops at
 * the first row that is not settled yet, so the caller's cursor only ever
 * advances over a gap-free prefix; the remaining rows are returned by a later
 * call. Rows older than fifteen minutes are settled regardless, which keeps
 * the comparison inside the range where 32-bit transaction ids are ordered.
 */
export async function pullEvents(
  pool: Pool,
  siteId: string,
  afterCursor: number,
  limit: number,
): Promise<PullEventsResult> {
  const { rows } = await pool.query<OutboxRow>(
    {
      name: 'dm_events_pull',
      text: `SELECT e.cursor_id, e.event_id, e.event_type, e.payload, e.created_at,
                    (e.created_at < now() - interval '15 minutes'
                     OR age(e.xmin) > age(pg_snapshot_xmin(pg_current_snapshot())::text::xid)) AS settled
             FROM events_outbox e
             WHERE e.site_id = $1 AND e.cursor_id > $2::bigint
             ORDER BY e.cursor_id
             LIMIT $3`,
      values: [siteId, afterCursor, limit + 1],
    },
  );
  const events: PulledEvent[] = [];
  let blocked = false;
  for (const row of rows) {
    if (events.length === limit) break;
    if (!row.settled) {
      blocked = true;
      break;
    }
    events.push({
      cursor: Number(row.cursor_id),
      event_id: row.event_id,
      type: row.event_type,
      created_at: row.created_at.toISOString(),
      payload: row.payload,
    });
  }
  return {
    events,
    next_cursor: events.length > 0 ? events[events.length - 1]!.cursor : afterCursor,
    has_more: blocked || rows.length > events.length,
  };
}

export function registerEventRoutes(app: FastifyInstance, deps: ServerDeps): void {
  app.get<{ Querystring: { after_cursor?: number; limit?: number } }>(
    '/v1/events',
    {
      schema: {
        querystring: {
          type: 'object',
          properties: {
            after_cursor: { type: 'integer', minimum: 0, default: 0 },
            limit: { type: 'integer', minimum: 1, maximum: 500, default: 100 },
          },
        },
      },
    },
    async (request, reply) => {
      const startMs = performance.now();
      const found = requireApiKey(deps, request, 'events');
      const auth = found instanceof Promise ? await found : found;
      const result = await pullEvents(deps.pool, auth.site.id, request.query.after_cursor ?? 0, request.query.limit ?? 100);
      reply.header(LATENCY_HEADER, elapsedUs(startMs));
      return result;
    },
  );
}

// ---------------------------------------------------------------------------
// Push dispatcher
// ---------------------------------------------------------------------------

/** Deliveries are attempted this many times before an event is parked as failed. */
export const WEBHOOK_MAX_ATTEMPTS = 6;

export interface OutboxDispatcherOptions {
  /** Pause between polls when nothing is due (default 1 s). */
  pollIntervalMs?: number;
  /** Events claimed per poll (default 25). */
  batchSize?: number;
  /** First retry delay; each further retry waits four times longer (default 5 s). */
  backoffBaseMs?: number;
  /** Upper bound of one retry delay (default 1 h). */
  backoffMaxMs?: number;
  /** Per-delivery HTTP timeout (default 5 s). */
  requestTimeoutMs?: number;
  /**
   * Allow plain-HTTP and private / loopback webhook targets. Off by default:
   * the URL is merchant-supplied, and the dispatcher must not be usable to
   * reach services on the server's own network.
   */
  allowPrivateTargets?: boolean;
  fetchImpl?: typeof fetch;
  onError?: (context: string, err: unknown) => void;
}

function isPrivateHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return true;
  }
  const version = isIP(host);
  if (version === 4) {
    const [a, b] = host.split('.').map(Number) as [number, number];
    return (
      a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224
    );
  }
  if (version === 6) {
    return host === '::1' || host === '::' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80') || host.startsWith('::ffff:');
  }
  return false;
}

/** Whether the dispatcher may post to `url`. */
export function isWebhookTargetAllowed(url: string, allowPrivateTargets: boolean): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
  if (allowPrivateTargets) return true;
  return parsed.protocol === 'https:' && !isPrivateHost(parsed.hostname);
}

interface ClaimedEvent {
  cursor_id: string;
  event_id: string;
  site_id: string;
  event_type: string;
  payload: Record<string, unknown>;
  attempts: number;
  created_at: Date;
}

/**
 * Background webhook pusher for `events_outbox`.
 *
 * Each poll leases a batch of due rows (`FOR UPDATE SKIP LOCKED`, lease = a
 * pushed-out `next_attempt_at`) so no row lock is held during HTTP calls and
 * several dispatchers can run side by side. A delivery is signed with
 * `X-Doorman-Signature: t=<unix>,v1=<hmac>`; failures are retried with
 * exponential backoff until `WEBHOOK_MAX_ATTEMPTS`. The pull cursor is the
 * source of truth either way: a parked event stays readable there.
 */
export class OutboxDispatcher {
  private readonly pool: Pool;
  private readonly sites: AuthSiteCache;
  private readonly pollIntervalMs: number;
  private readonly batchSize: number;
  private readonly backoffBaseMs: number;
  private readonly backoffMaxMs: number;
  private readonly requestTimeoutMs: number;
  private readonly allowPrivateTargets: boolean;
  private readonly fetchImpl: typeof fetch;
  private readonly onError: (context: string, err: unknown) => void;

  private timer: NodeJS.Timeout | null = null;
  private running = false;
  private inFlight: Promise<number> | null = null;

  delivered = 0;
  failedAttempts = 0;

  constructor(pool: Pool, sites: AuthSiteCache, options: OutboxDispatcherOptions = {}) {
    this.pool = pool;
    this.sites = sites;
    this.pollIntervalMs = options.pollIntervalMs ?? 1_000;
    this.batchSize = options.batchSize ?? 25;
    this.backoffBaseMs = options.backoffBaseMs ?? 5_000;
    this.backoffMaxMs = options.backoffMaxMs ?? 3_600_000;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 5_000;
    this.allowPrivateTargets = options.allowPrivateTargets === true;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.onError = options.onError ?? (() => undefined);
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.schedule(this.pollIntervalMs);
  }

  async stop(): Promise<void> {
    this.running = false;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    if (this.inFlight) await this.inFlight.catch(() => undefined);
  }

  private schedule(delayMs: number): void {
    if (!this.running) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.dispatchDue()
        .then((count) => this.schedule(count >= this.batchSize ? 0 : this.pollIntervalMs))
        .catch((err: unknown) => {
          this.onError('outbox dispatch', err);
          this.schedule(this.pollIntervalMs);
        });
    }, delayMs);
    this.timer.unref();
  }

  /** Delivers everything that is due right now; returns the number of rows handled. */
  dispatchDue(): Promise<number> {
    if (this.inFlight) return this.inFlight;
    this.inFlight = this.runOnce().finally(() => {
      this.inFlight = null;
    });
    return this.inFlight;
  }

  private async runOnce(): Promise<number> {
    const leaseMs = this.requestTimeoutMs * 2 + 10_000;
    const { rows } = await this.pool.query<ClaimedEvent>(
      `UPDATE events_outbox o
       SET next_attempt_at = now() + make_interval(secs => $2::double precision / 1000)
       WHERE o.cursor_id IN (
           SELECT e.cursor_id FROM events_outbox e
           WHERE e.webhook_status = 'pending' AND e.next_attempt_at <= now()
           ORDER BY e.next_attempt_at
           LIMIT $1
           FOR UPDATE SKIP LOCKED
       )
       RETURNING o.cursor_id, o.event_id, o.site_id, o.event_type, o.payload, o.attempts, o.created_at`,
      [this.batchSize, leaseMs],
    );
    if (rows.length === 0) return 0;
    rows.sort((a, b) => Number(a.cursor_id) - Number(b.cursor_id));
    // Events of one site go out in cursor order; sites do not wait for each other.
    const bySite = new Map<string, ClaimedEvent[]>();
    for (const row of rows) {
      const list = bySite.get(row.site_id);
      if (list) list.push(row);
      else bySite.set(row.site_id, [row]);
    }
    await Promise.all(
      [...bySite.values()].map(async (events) => {
        for (const event of events) await this.deliver(event);
      }),
    );
    return rows.length;
  }

  private async deliver(event: ClaimedEvent): Promise<void> {
    const site = this.sites.siteById(event.site_id);
    if (!site || !site.webhookUrl) {
      await this.pool.query(
        `UPDATE events_outbox SET webhook_status = 'skipped_no_url' WHERE cursor_id = $1::bigint AND webhook_status = 'pending'`,
        [event.cursor_id],
      );
      return;
    }
    let failure: string | null = null;
    if (!isWebhookTargetAllowed(site.webhookUrl, this.allowPrivateTargets)) {
      failure = 'webhook_url is not an allowed target (public https only)';
    } else {
      const body = JSON.stringify({
        id: event.event_id,
        cursor: Number(event.cursor_id),
        type: event.event_type,
        site_id: event.site_id,
        created_at: event.created_at.toISOString(),
        data: event.payload,
      });
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        'user-agent': 'doorman-webhooks/1',
        'x-doorman-event-id': event.event_id,
        'x-doorman-event-type': event.event_type,
      };
      if (site.webhookSecret) {
        headers['x-doorman-signature'] = signWebhookPayload(site.webhookSecret, body, Math.floor(Date.now() / 1000));
      }
      try {
        const response = await this.fetchImpl(site.webhookUrl, {
          method: 'POST',
          headers,
          body,
          redirect: 'error',
          signal: AbortSignal.timeout(this.requestTimeoutMs),
        });
        if (!response.ok) failure = `HTTP ${response.status}`;
        // Drain so the connection can be reused.
        await response.arrayBuffer().catch(() => undefined);
      } catch (err) {
        failure = errorMessage(err);
      }
    }

    if (failure === null) {
      this.delivered += 1;
      await this.pool.query(
        `UPDATE events_outbox
         SET webhook_status = 'delivered', delivered_at = now(), attempts = attempts + 1, last_error = NULL
         WHERE cursor_id = $1::bigint`,
        [event.cursor_id],
      );
      return;
    }
    this.failedAttempts += 1;
    const attempts = event.attempts + 1;
    const delayMs = Math.min(this.backoffBaseMs * 4 ** (attempts - 1), this.backoffMaxMs);
    await this.pool.query(
      `UPDATE events_outbox
       SET attempts = $2::integer,
           last_error = $3,
           webhook_status = CASE WHEN $2::integer >= $4::integer THEN 'failed_permanent' ELSE 'pending' END,
           next_attempt_at = now() + make_interval(secs => $5::double precision / 1000)
       WHERE cursor_id = $1::bigint`,
      [event.cursor_id, attempts, failure.slice(0, 500), WEBHOOK_MAX_ATTEMPTS, delayMs],
    );
  }
}
