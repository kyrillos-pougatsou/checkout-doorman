import type { Pool } from 'pg';

/** One row of the raw `telemetry_events` analytics log. */
export interface TelemetryEventRow {
  siteId: string;
  action: string;
  sessionToken?: string | null;
  accountId?: string | null;
  collisionTier?: string | null;
  fpStableHw?: string | null;
  cookieId?: string | null;
  clientIp?: string | null;
  ipAsn?: number | null;
  ipCountry?: string | null;
  ipFlags?: number | null;
  ja4?: string | null;
  envTriggered?: boolean;
  idTriggered?: boolean;
  payTriggered?: boolean;
  graphTriggered?: boolean;
  behaviorTriggered?: boolean;
  elapsedToActionMs?: number | null;
  verdict?: string | null;
  isShadow?: boolean;
  payload?: Record<string, unknown>;
  /** Defaults to the enqueue time. */
  createdAtMs?: number;
}

export interface TelemetryBufferOptions {
  /** Longest time a row waits in memory (default 50 ms). */
  flushIntervalMs?: number;
  /** Row count that triggers an immediate flush (default 100). */
  maxBatchRows?: number;
  /** Rows kept while the database is unreachable; older rows are dropped beyond it (default 20 000). */
  maxQueuedRows?: number;
  onError?: (err: unknown, droppedRows: number) => void;
}

const INSERT_SQL = `
INSERT INTO telemetry_events
    (created_at, site_id, session_token, account_id, action, collision_tier, fp_stable_hw, cookie_id,
     client_ip, ip_asn, ip_country, ip_flags, ja4, env_triggered, id_triggered, pay_triggered,
     graph_triggered, behavior_triggered, elapsed_to_action_ms, verdict, is_shadow, payload)
SELECT t.created_at, t.site_id, t.session_token, t.account_id, t.action, t.collision_tier, t.fp_stable_hw,
       t.cookie_id, t.client_ip::inet, t.ip_asn, t.ip_country, t.ip_flags, t.ja4, t.env_triggered,
       t.id_triggered, t.pay_triggered, t.graph_triggered, t.behavior_triggered, t.elapsed_to_action_ms,
       t.verdict, t.is_shadow, t.payload::jsonb
FROM unnest(
    $1::timestamptz[], $2::uuid[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[],
    $9::text[], $10::integer[], $11::text[], $12::integer[], $13::text[], $14::boolean[], $15::boolean[],
    $16::boolean[], $17::boolean[], $18::boolean[], $19::integer[], $20::text[], $21::boolean[], $22::text[]
) AS t(created_at, site_id, session_token, account_id, action, collision_tier, fp_stable_hw, cookie_id,
       client_ip, ip_asn, ip_country, ip_flags, ja4, env_triggered, id_triggered, pay_triggered,
       graph_triggered, behavior_triggered, elapsed_to_action_ms, verdict, is_shadow, payload)`;

const MAX_INT32 = 2_147_483_647;

function clampInt(value: number | null | undefined): number | null {
  if (value === null || value === undefined || !Number.isFinite(value)) return null;
  return Math.max(-MAX_INT32, Math.min(MAX_INT32, Math.round(value)));
}

/**
 * Off-path writer for raw telemetry: rows are appended to an in-memory array
 * and written as one multi-row `UNNEST` insert every 50 ms or 100 rows,
 * whichever comes first. Requests never wait for this table.
 */
export class TelemetryBuffer {
  private readonly pool: Pool;
  private readonly flushIntervalMs: number;
  private readonly maxBatchRows: number;
  private readonly maxQueuedRows: number;
  private readonly onError: (err: unknown, droppedRows: number) => void;

  private queue: TelemetryEventRow[] = [];
  private timer: NodeJS.Timeout | null = null;
  private inFlight: Promise<void> | null = null;
  private closed = false;

  /** Rows written since start. */
  flushedRows = 0;
  /** Insert statements executed since start. */
  flushedBatches = 0;
  /** Rows discarded after a failed insert or queue overflow. */
  droppedRows = 0;

  constructor(pool: Pool, options: TelemetryBufferOptions = {}) {
    this.pool = pool;
    this.flushIntervalMs = options.flushIntervalMs ?? 50;
    this.maxBatchRows = options.maxBatchRows ?? 100;
    this.maxQueuedRows = options.maxQueuedRows ?? 20_000;
    this.onError = options.onError ?? (() => undefined);
  }

  get pendingRows(): number {
    return this.queue.length;
  }

  /** Appends a row; returns immediately. */
  enqueueTelemetryEvent(row: TelemetryEventRow): void {
    if (this.closed) return;
    if (row.createdAtMs === undefined) row.createdAtMs = Date.now();
    if (this.queue.length >= this.maxQueuedRows) {
      this.queue.shift();
      this.droppedRows += 1;
    }
    this.queue.push(row);
    if (this.queue.length >= this.maxBatchRows) {
      this.clearTimer();
      void this.drain();
    } else {
      this.schedule();
    }
  }

  private schedule(): void {
    if (this.timer !== null || this.closed) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.drain();
    }, this.flushIntervalMs);
    this.timer.unref();
  }

  private clearTimer(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
  }

  /**
   * Writes the rows queued at this moment, one statement per `maxBatchRows`;
   * one writer at a time. Rows that arrive while it runs wait for the next
   * interval (or the next full batch), so a busy server still writes a few
   * large statements instead of a stream of small ones.
   */
  private drain(): Promise<void> {
    if (this.inFlight) return this.inFlight;
    const pending = this.queue;
    this.queue = [];
    this.inFlight = (async () => {
      for (let from = 0; from < pending.length; from += this.maxBatchRows) {
        const batch = pending.slice(from, from + this.maxBatchRows);
        try {
          await this.insertBatch(batch);
          this.flushedRows += batch.length;
          this.flushedBatches += 1;
        } catch (err) {
          // Analytics rows are expendable: never retry in a loop against a failing database.
          this.droppedRows += batch.length;
          this.onError(err, batch.length);
        }
      }
    })().finally(() => {
      this.inFlight = null;
      if (this.queue.length >= this.maxBatchRows) void this.drain();
      else if (this.queue.length > 0) this.schedule();
    });
    return this.inFlight;
  }

  private insertBatch(batch: TelemetryEventRow[]): Promise<unknown> {
    const columns: unknown[][] = Array.from({ length: 22 }, () => new Array<unknown>(batch.length));
    for (let i = 0; i < batch.length; i += 1) {
      const row = batch[i]!;
      columns[0]![i] = new Date(row.createdAtMs ?? Date.now()).toISOString();
      columns[1]![i] = row.siteId;
      columns[2]![i] = row.sessionToken ?? null;
      columns[3]![i] = row.accountId ?? null;
      columns[4]![i] = row.action;
      columns[5]![i] = row.collisionTier ?? null;
      columns[6]![i] = row.fpStableHw ?? null;
      columns[7]![i] = row.cookieId ?? null;
      columns[8]![i] = row.clientIp ?? null;
      columns[9]![i] = clampInt(row.ipAsn);
      columns[10]![i] = row.ipCountry && row.ipCountry.length === 2 ? row.ipCountry : null;
      columns[11]![i] = clampInt(row.ipFlags);
      columns[12]![i] = row.ja4 ?? null;
      columns[13]![i] = row.envTriggered === true;
      columns[14]![i] = row.idTriggered === true;
      columns[15]![i] = row.payTriggered === true;
      columns[16]![i] = row.graphTriggered === true;
      columns[17]![i] = row.behaviorTriggered === true;
      columns[18]![i] = clampInt(row.elapsedToActionMs);
      columns[19]![i] = row.verdict ?? null;
      columns[20]![i] = row.isShadow !== false;
      columns[21]![i] = JSON.stringify(row.payload ?? {});
    }
    return this.pool.query({ name: 'dm_telemetry_insert', text: INSERT_SQL, values: columns });
  }

  /** Writes everything queued so far and resolves once it is on disk. */
  async flush(): Promise<void> {
    // A drain that is already running does not include rows queued after it started.
    while (this.queue.length > 0 || this.inFlight) {
      this.clearTimer();
      await this.drain();
    }
    this.clearTimer();
  }

  /** Flushes and stops accepting rows. */
  async close(): Promise<void> {
    await this.flush();
    this.closed = true;
  }
}
