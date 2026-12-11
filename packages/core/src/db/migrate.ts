import { createHash } from 'node:crypto';
import { existsSync, realpathSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import pg from 'pg';
import type { Pool, PoolClient } from 'pg';

/**
 * Forward-only SQL migration runner.
 *
 * Files in `db/migrations` named `<digits>_<name>.sql` are applied in
 * lexicographic order, each inside its own transaction, and recorded in
 * `schema_migrations` together with the SHA-256 of the file. Applied files
 * are immutable: a checksum mismatch, a recorded version without a file, or
 * a pending file that sorts before an applied one aborts the run before
 * anything is changed.
 */

const MIGRATION_FILE = /^\d+_[A-Za-z0-9_.-]+\.sql$/;

/** Arbitrary constant; serialises concurrent runners on one database. */
const ADVISORY_LOCK_KEY = '4739102264815523';

export interface RunMigrationsOptions {
  /** Directory holding the `.sql` files; by default the repo's `db/migrations`. */
  migrationsDir?: string;
  /** Progress sink, e.g. `console.log`. Silent by default. */
  log?: (message: string) => void;
}

export interface MigrationRunResult {
  /** Versions applied by this run, in order. */
  applied: string[];
  /** Versions that were already recorded and passed checksum verification. */
  alreadyApplied: string[];
}

export class MigrationError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'MigrationError';
  }
}

interface MigrationFile {
  version: string;
  checksum: string;
  sql: string;
}

/** Walks up from this module until a `db/migrations` directory is found. */
export function defaultMigrationsDir(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const candidate = join(dir, 'db', 'migrations');
    if (existsSync(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) {
      throw new MigrationError('could not locate a db/migrations directory above the migration runner');
    }
    dir = parent;
  }
}

async function loadMigrations(migrationsDir: string): Promise<MigrationFile[]> {
  const names = (await readdir(migrationsDir)).filter((name) => MIGRATION_FILE.test(name));
  // Plain code-unit order: stable across platforms and locales.
  names.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (names.length === 0) {
    throw new MigrationError(`no migration files found in ${migrationsDir}`);
  }
  return Promise.all(
    names.map(async (name) => {
      const content = await readFile(join(migrationsDir, name));
      return {
        version: name.slice(0, -'.sql'.length),
        checksum: createHash('sha256').update(content).digest('hex'),
        sql: content.toString('utf8'),
      };
    }),
  );
}

async function applyMigration(client: PoolClient, migration: MigrationFile): Promise<void> {
  await client.query('BEGIN');
  try {
    // No bind parameters: the simple query protocol runs the whole file.
    await client.query(migration.sql);
    await client.query('INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)', [
      migration.version,
      migration.checksum,
    ]);
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    const reason = err instanceof Error ? err.message : String(err);
    throw new MigrationError(`migration ${migration.version} failed and was rolled back: ${reason}`, {
      cause: err,
    });
  }
}

/**
 * Brings the database behind `pool` up to date. Safe to call repeatedly and
 * from several processes at once: a session advisory lock lets one runner
 * work while the others wait and then find nothing left to do.
 */
export async function runMigrations(pool: Pool, options: RunMigrationsOptions = {}): Promise<MigrationRunResult> {
  const log = options.log ?? (() => undefined);
  const migrations = await loadMigrations(options.migrationsDir ?? defaultMigrationsDir());

  const client = await pool.connect();
  let lockHeld = false;
  try {
    await client.query('SELECT pg_advisory_lock($1::bigint)', [ADVISORY_LOCK_KEY]);
    lockHeld = true;

    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
          version    text PRIMARY KEY,
          checksum   text NOT NULL,
          applied_at timestamptz NOT NULL DEFAULT now()
      )`);

    const recorded = await client.query<{ version: string; checksum: string }>(
      'SELECT version, checksum FROM schema_migrations',
    );
    const recordedChecksums = new Map(recorded.rows.map((row) => [row.version, row.checksum]));
    const known = new Set(migrations.map((migration) => migration.version));

    for (const version of recordedChecksums.keys()) {
      if (!known.has(version)) {
        throw new MigrationError(`applied migration ${version} has no matching file`);
      }
    }

    const alreadyApplied: string[] = [];
    const pending: MigrationFile[] = [];
    for (const migration of migrations) {
      const recordedChecksum = recordedChecksums.get(migration.version);
      if (recordedChecksum === undefined) {
        pending.push(migration);
        continue;
      }
      if (recordedChecksum !== migration.checksum) {
        throw new MigrationError(
          `checksum mismatch for applied migration ${migration.version}: ` +
            `recorded ${recordedChecksum}, file is ${migration.checksum}`,
        );
      }
      if (pending.length > 0) {
        throw new MigrationError(
          `migration ${pending[0]!.version} is pending but sorts before applied migration ${migration.version}`,
        );
      }
      alreadyApplied.push(migration.version);
    }

    const applied: string[] = [];
    for (const migration of pending) {
      await applyMigration(client, migration);
      applied.push(migration.version);
      log(`applied ${migration.version}`);
    }
    return { applied, alreadyApplied };
  } finally {
    if (lockHeld) {
      await client.query('SELECT pg_advisory_unlock($1::bigint)', [ADVISORY_LOCK_KEY]).catch(() => undefined);
    }
    client.release();
  }
}

async function main(): Promise<void> {
  const connectionString = process.env.DATABASE_URL;
  if (!connectionString) {
    throw new MigrationError('DATABASE_URL is not set');
  }
  const pool = new pg.Pool({ connectionString, max: 1, connectionTimeoutMillis: 5_000 });
  try {
    const result = await runMigrations(pool, { log: (message) => console.log(`[migrate] ${message}`) });
    console.log(
      `[migrate] done: ${result.applied.length} applied, ${result.alreadyApplied.length} already up to date`,
    );
  } finally {
    await pool.end();
  }
}

function isCliEntryPoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return pathToFileURL(realpathSync(entry)).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isCliEntryPoint()) {
  main().catch((err: unknown) => {
    console.error(`[migrate] ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
