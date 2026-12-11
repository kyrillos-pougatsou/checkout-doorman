import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { appendFile, cp, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import type { Pool, PoolClient } from 'pg';

// Integration tests for the schema, the typed graph traversal, durable claims
// and partition / retention maintenance. They need a PostgreSQL 17 database:
//
//     TEST_DATABASE_URL=postgres://user@localhost:5432/doorman_test npm run test:db
//
// Everything runs inside a throwaway schema that is dropped afterwards, so the
// target database's own tables are never read, modified or pruned.

// Sources are executed directly by Node's type stripping, which needs `.ts`
// specifiers; types come from the `.js` form the compiler resolves.
const DB_SRC = '../../packages/core/src/db';
const poolModule = (await import(new URL(`${DB_SRC}/pool.ts`, import.meta.url).href)) as typeof import(
  '../../packages/core/src/db/pool.js'
);
const migrateModule = (await import(new URL(`${DB_SRC}/migrate.ts`, import.meta.url).href)) as typeof import(
  '../../packages/core/src/db/migrate.js'
);
const graph = (await import(new URL(`${DB_SRC}/graph-sql.ts`, import.meta.url).href)) as typeof import(
  '../../packages/core/src/db/graph-sql.js'
);

type Entity = import('../../packages/core/src/db/graph-sql.js').Entity;
type EntityType = import('../../packages/core/src/db/graph-sql.js').EntityType;
type CollisionTier = import('../../packages/core/src/db/graph-sql.js').CollisionTier;
type LinkType = import('../../packages/core/src/db/graph-sql.js').LinkType;
type NeighborhoodNode = import('../../packages/core/src/db/graph-sql.js').NeighborhoodNode;

const { createPool, withSerializableRetry, pgErrorCode } = poolModule;
const { runMigrations, defaultMigrationsDir } = migrateModule;

const databaseUrl = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL;
const schema = `doorman_test_${randomBytes(6).toString('hex')}`;

const MIGRATIONS = [
  '001_core_tenancy_and_auth',
  '002_collector_and_picasso',
  '003_atomic_graph_and_claims',
  '004_payments_ce3_poison_outbox',
  '005_partitions_and_quotas',
  '006_hub_quarantine_and_mcp_keys',
  '007_console_and_ce3_indexes',
];

const DAY_MS = 24 * 60 * 60 * 1000;
const WEEK_MS = 7 * DAY_MS;

/** Monday 00:00 UTC of the week containing `date`. */
function weekStartUtc(date: Date): Date {
  const daysSinceMonday = (date.getUTCDay() + 6) % 7;
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() - daysSinceMonday));
}

describe(
  'PostgreSQL schema, provenance graph and durable claims',
  { skip: databaseUrl ? false : 'set TEST_DATABASE_URL or DATABASE_URL to run the database tests' },
  () => {
    let admin: Pool;
    let pool: Pool;

    before(async () => {
      admin = createPool({ connectionString: databaseUrl, max: 2 });
      await admin.query(`CREATE SCHEMA ${schema}`);
      pool = createPool({
        connectionString: databaseUrl,
        options: `-c search_path=${schema}`,
        application_name: schema,
      });
    });

    after(async () => {
      await pool?.end();
      if (admin) {
        await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
        await admin.end();
      }
    });

    // -- fixtures ------------------------------------------------------------

    async function createSite(): Promise<string> {
      const suffix = randomBytes(6).toString('hex');
      const workspace = await pool.query<{ id: string }>(
        'INSERT INTO workspaces (name, slug) VALUES ($1, $2) RETURNING id',
        [`Workspace ${suffix}`, `ws-${suffix}`],
      );
      const site = await pool.query<{ id: string }>(
        `INSERT INTO sites (workspace_id, name, domain, public_site_key)
         VALUES ($1, $2, $3, $4) RETURNING id`,
        [workspace.rows[0]!.id, `Shop ${suffix}`, `shop-${suffix}.example`, `dm_pk_test_${suffix}`],
      );
      return site.rows[0]!.id;
    }

    function entity(siteId: string, entityType: EntityType, entityKey: string, collisionTier?: CollisionTier) {
      return graph.upsertEntity(pool, { siteId, entityType, entityKey, collisionTier });
    }

    function link(siteId: string, a: Entity, b: Entity, linkType: LinkType, confidence = 1) {
      return graph.upsertEntityLink(pool, { siteId, entityAId: a.id, entityBId: b.id, linkType, confidence });
    }

    async function neighborhood(siteId: string, ...seeds: Entity[]): Promise<Map<string, NeighborhoodNode>> {
      const nodes = await graph.traverseNeighborhood(
        pool,
        siteId,
        seeds.map((seed) => seed.id),
      );
      return new Map(nodes.map((node) => [node.entityId, node]));
    }

    /** Session-level advisory locks still held by this suite's pooled connections. */
    async function heldAdvisoryLocks(): Promise<number> {
      const { rows } = await pool.query<{ n: number }>(
        `SELECT count(*)::int AS n
         FROM pg_locks l
         JOIN pg_stat_activity a ON a.pid = l.pid
         WHERE l.locktype = 'advisory' AND a.application_name = $1`,
        [schema],
      );
      return rows[0]!.n;
    }

    async function count(sql: string, params: unknown[] = []): Promise<number> {
      const { rows } = await pool.query<{ n: string }>(`SELECT count(*) AS n FROM ${sql}`, params);
      return Number(rows[0]!.n);
    }

    // -- migrations ----------------------------------------------------------

    describe('migrations', () => {
      it('apply in order and are idempotent on a second run', async () => {
        const first = await runMigrations(pool);
        assert.deepEqual(first.applied, MIGRATIONS);
        assert.deepEqual(first.alreadyApplied, []);

        const second = await runMigrations(pool);
        assert.deepEqual(second.applied, []);
        assert.deepEqual(second.alreadyApplied, MIGRATIONS);

        const recorded = await pool.query<{ version: string; checksum: string }>(
          'SELECT version, checksum FROM schema_migrations ORDER BY version',
        );
        assert.deepEqual(
          recorded.rows.map((row) => row.version),
          MIGRATIONS,
        );
        for (const row of recorded.rows) assert.match(row.checksum, /^[0-9a-f]{64}$/);
      });

      it('run concurrently without applying anything twice', async () => {
        const results = await Promise.all([runMigrations(pool), runMigrations(pool), runMigrations(pool)]);
        for (const result of results) assert.deepEqual(result.applied, []);
        assert.equal(await count('schema_migrations'), MIGRATIONS.length);
      });

      it('refuse to run when an applied file was edited', async () => {
        const dir = await mkdtemp(join(tmpdir(), 'doorman-migrations-'));
        try {
          await cp(defaultMigrationsDir(), dir, { recursive: true });
          await appendFile(join(dir, '003_atomic_graph_and_claims.sql'), '\n-- edited after release\n');
          await assert.rejects(runMigrations(pool, { migrationsDir: dir }), /checksum mismatch.*003_atomic_graph_and_claims/);
        } finally {
          await rm(dir, { recursive: true, force: true });
        }
      });

      it('seed 16 active render challenges across all three variants', async () => {
        const { rows } = await pool.query<{ shader_variant: string; n: string; seeds: string }>(
          `SELECT shader_variant, count(*) AS n, count(DISTINCT seed) AS seeds
           FROM picasso_challenges WHERE active GROUP BY shader_variant ORDER BY shader_variant`,
        );
        assert.deepEqual(
          rows.map((row) => row.shader_variant),
          ['canvas2d_bezier_aa', 'webgl2_fpu_curve', 'webgl2_trig_mix'],
        );
        assert.equal(
          rows.reduce((sum, row) => sum + Number(row.n), 0),
          16,
        );
        assert.equal(
          rows.reduce((sum, row) => sum + Number(row.seeds), 0),
          16,
        );
      });
    });

    // -- graph ---------------------------------------------------------------

    describe('typed graph traversal', () => {
      it('follows hard->hard, hard->soft and soft->hard but never soft->soft or a third hop', async () => {
        const siteId = await createSite();
        const accountA = await entity(siteId, 'account', 'acct_a');
        const accountB = await entity(siteId, 'account', 'acct_b');
        const accountS = await entity(siteId, 'account', 'acct_s');
        const accountD = await entity(siteId, 'account', 'acct_d');
        const accountT = await entity(siteId, 'account', 'acct_t');
        const cookie = await entity(siteId, 'cookie', 'ck_shared');
        const deviceF = await entity(siteId, 'fp_stable_hw', 'hw_f', 'TIER_DEDICATED_DESKTOP');
        const deviceG = await entity(siteId, 'fp_stable_hw', 'hw_g', 'TIER_DEDICATED_DESKTOP');
        const emailOfB = await entity(siteId, 'canonical_email', 'b@example.com');
        const emailOfD = await entity(siteId, 'canonical_email', 'd@example.com');

        // hard -> hard: A - cookie - B
        await link(siteId, accountA, cookie, 'cookie');
        await link(siteId, cookie, accountB, 'cookie');
        // third hop behind B
        await link(siteId, accountB, emailOfB, 'canonical_email');
        // hard -> soft: A = S ~ F
        await link(siteId, accountA, accountS, 'same_session');
        await link(siteId, accountS, deviceF, 'fp_stable_hw', 0.7);
        // soft -> soft: A ~ G ~ D, and a hard edge behind D
        await link(siteId, accountA, deviceG, 'fp_stable_hw', 0.7);
        await link(siteId, deviceG, accountD, 'fp_stable_hw', 0.7);
        await link(siteId, accountD, emailOfD, 'canonical_email');
        // T is one soft hop away and also two hard hops away (A = S = T)
        await link(siteId, accountA, accountT, 'checkout_ip', 0.3);
        await link(siteId, accountS, accountT, 'same_session');

        const fromA = await neighborhood(siteId, accountA);
        assert.deepEqual(fromA.get(accountA.id), {
          entityId: accountA.id,
          minHops: 0,
          pathStrength: 'seed',
          viaLinkTypes: [],
        });
        assert.deepEqual(fromA.get(cookie.id), {
          entityId: cookie.id,
          minHops: 1,
          pathStrength: 'hard',
          viaLinkTypes: ['cookie'],
        });
        // hard -> hard reaches the sibling account in two hops
        assert.deepEqual(fromA.get(accountB.id), {
          entityId: accountB.id,
          minHops: 2,
          pathStrength: 'hard',
          viaLinkTypes: ['cookie', 'cookie'],
        });
        // hard -> soft is allowed and reported as a soft path
        assert.deepEqual(fromA.get(deviceF.id), {
          entityId: deviceF.id,
          minHops: 2,
          pathStrength: 'soft',
          viaLinkTypes: ['same_session', 'fp_stable_hw'],
        });
        assert.deepEqual(fromA.get(deviceG.id), {
          entityId: deviceG.id,
          minHops: 1,
          pathStrength: 'soft',
          viaLinkTypes: ['fp_stable_hw'],
        });
        // shortest path is the soft hop, strongest path is the two hard hops
        assert.deepEqual(fromA.get(accountT.id), {
          entityId: accountT.id,
          minHops: 1,
          pathStrength: 'hard',
          viaLinkTypes: ['same_session', 'same_session'],
        });
        // soft -> soft is blocked, and so is everything behind it
        assert.equal(fromA.has(accountD.id), false, 'soft -> soft must not reach D');
        assert.equal(fromA.has(emailOfD.id), false);
        // no third hop
        assert.equal(fromA.has(emailOfB.id), false, 'three hops must not be followed');
        assert.equal(fromA.size, 7);

        // soft -> hard, seen from the device
        const fromG = await neighborhood(siteId, deviceG);
        assert.deepEqual(fromG.get(accountD.id), {
          entityId: accountD.id,
          minHops: 1,
          pathStrength: 'soft',
          viaLinkTypes: ['fp_stable_hw'],
        });
        assert.deepEqual(fromG.get(emailOfD.id), {
          entityId: emailOfD.id,
          minHops: 2,
          pathStrength: 'soft',
          viaLinkTypes: ['fp_stable_hw', 'canonical_email'],
        });
        assert.equal(fromG.get(cookie.id)?.pathStrength, 'soft');
        // from G both T (G ~ A ~ T) and B (G ~ A - cookie - B) would need a second soft edge or a third hop
        assert.equal(fromG.has(accountT.id), false);
        assert.equal(fromG.has(accountB.id), false);

        // several seeds: every seed is reported as a seed, paths start from any of them
        const fromBoth = await neighborhood(siteId, accountA, deviceG);
        assert.equal(fromBoth.get(deviceG.id)?.pathStrength, 'seed');
        assert.equal(fromBoth.get(accountD.id)?.minHops, 1);
        assert.equal(fromBoth.get(emailOfD.id)?.minHops, 2);
      });

      it('never crosses sites', async () => {
        const siteOne = await createSite();
        const siteTwo = await createSite();
        const accountOne = await entity(siteOne, 'account', 'acct_1');
        const cookieOne = await entity(siteOne, 'cookie', 'ck_1');
        const accountTwo = await entity(siteTwo, 'account', 'acct_2');
        await link(siteOne, accountOne, cookieOne, 'cookie');

        // an edge cannot connect entities of two sites, whichever site it claims
        for (const siteId of [siteOne, siteTwo]) {
          await assert.rejects(
            graph.upsertEntityLink(pool, {
              siteId,
              entityAId: accountOne.id,
              entityBId: accountTwo.id,
              linkType: 'same_session',
              confidence: 1,
            }),
            (err: unknown) => pgErrorCode(err) === '23503',
          );
        }
        // seeds of another site are ignored
        assert.equal((await neighborhood(siteTwo, accountOne)).size, 0);
        assert.equal((await neighborhood(siteOne, accountOne)).size, 2);
      });

      it('stores each pair once in canonical order and counts repeat observations', async () => {
        const siteId = await createSite();
        const account = await entity(siteId, 'account', 'acct_1');
        const cookie = await entity(siteId, 'cookie', 'ck_1');
        assert.ok(BigInt(account.id) < BigInt(cookie.id));

        const first = await graph.upsertEntityLink(pool, {
          siteId,
          entityAId: cookie.id,
          entityBId: account.id,
          linkType: 'cookie',
          confidence: 0.9,
        });
        assert.equal(first.created, true);
        assert.equal(first.entityAId, account.id);
        assert.equal(first.entityBId, cookie.id);
        assert.equal(first.linkClass, 'hard');

        const again = await link(siteId, account, cookie, 'cookie', 1);
        assert.equal(again.created, false);
        assert.equal(again.id, first.id);
        assert.equal(again.obsCount, 2);
        assert.equal(again.confidence, 1);
        assert.equal(await count('entity_links WHERE site_id = $1', [siteId]), 1);

        // the schema itself rejects reversed pairs and class / type mismatches
        await assert.rejects(
          pool.query(
            `INSERT INTO entity_links (site_id, entity_a_id, entity_b_id, link_class, link_type, confidence)
             VALUES ($1, $2, $3, 'hard', 'same_session', 1)`,
            [siteId, cookie.id, account.id],
          ),
          (err: unknown) => pgErrorCode(err) === '23514',
        );
        await assert.rejects(
          pool.query(
            `INSERT INTO entity_links (site_id, entity_a_id, entity_b_id, link_class, link_type, confidence)
             VALUES ($1, $2, $3, 'hard', 'fp_stable_hw', 1)`,
            [siteId, account.id, cookie.id],
          ),
          (err: unknown) => pgErrorCode(err) === '23514',
        );
        await assert.rejects(link(siteId, account, account, 'same_session'), RangeError);
      });

      it('refuses an uncorroborated fp_stable_hw link on a TIER_HIGH_COLLISION device', async () => {
        const siteId = await createSite();
        const account = await entity(siteId, 'account', 'acct_phone_owner');
        const phone = await entity(siteId, 'fp_stable_hw', 'hw_stock_phone', 'TIER_HIGH_COLLISION');
        const desktop = await entity(siteId, 'fp_stable_hw', 'hw_custom_desktop', 'TIER_DEDICATED_DESKTOP');
        const base = { siteId, entityAId: account.id, linkType: 'fp_stable_hw' as const, confidence: 0.6 };

        // guard on the tier observed in the request
        await assert.rejects(
          graph.upsertEntityLink(pool, { ...base, entityBId: phone.id, collisionTier: 'TIER_HIGH_COLLISION' }),
          graph.UncorroboratedHighCollisionLinkError,
        );
        // guard on the tier stored with the device, even when the caller passes none
        await assert.rejects(
          graph.upsertEntityLink(pool, { ...base, entityBId: phone.id }),
          graph.UncorroboratedHighCollisionLinkError,
        );
        // ... and for writers that bypass this module entirely
        await assert.rejects(
          pool.query(
            `INSERT INTO entity_links (site_id, entity_a_id, entity_b_id, link_class, link_type, confidence)
             VALUES ($1, $2, $3, 'soft', 'fp_stable_hw', 0.6)`,
            [siteId, account.id, phone.id],
          ),
          (err: unknown) => pgErrorCode(err) === '23514',
        );
        assert.equal(await count('entity_links WHERE site_id = $1', [siteId]), 0);
        assert.equal((await neighborhood(siteId, account)).size, 1);

        // a second anchor makes the link admissible
        const corroborated = await graph.upsertEntityLink(pool, {
          ...base,
          entityBId: phone.id,
          collisionTier: 'TIER_HIGH_COLLISION',
          corroboratedBy: 'cookie',
        });
        assert.equal(corroborated.created, true);
        assert.equal(corroborated.linkClass, 'soft');
        assert.equal(corroborated.corroboratedBy, 'cookie');

        // a dedicated desktop links on its fingerprint alone
        const plain = await graph.upsertEntityLink(pool, {
          ...base,
          entityBId: desktop.id,
          collisionTier: 'TIER_DEDICATED_DESKTOP',
        });
        assert.equal(plain.corroboratedBy, null);

        // the tier never relaxes once a device was classified high-collision
        const reclassified = await entity(siteId, 'fp_stable_hw', 'hw_stock_phone', 'TIER_DEDICATED_DESKTOP');
        assert.equal(reclassified.created, false);
        assert.equal(reclassified.collisionTier, 'TIER_HIGH_COLLISION');
      });
    });

    describe('un-merge', () => {
      it('revokeEntityLink cuts reachability at once and emits link.revoked', async () => {
        const siteId = await createSite();
        const accountA = await entity(siteId, 'account', 'acct_a');
        const accountB = await entity(siteId, 'account', 'acct_b');
        const cookie = await entity(siteId, 'cookie', 'ck_shared');
        await link(siteId, accountA, cookie, 'cookie');
        const toB = await link(siteId, cookie, accountB, 'cookie');
        assert.equal((await neighborhood(siteId, accountA)).get(accountB.id)?.minHops, 2);

        const revoked = await graph.revokeEntityLink(pool, {
          siteId,
          linkId: toB.id,
          revokedBy: 'operator:test',
          reason: 'shared family laptop',
        });
        assert.ok(revoked);
        assert.equal(revoked.linkId, toB.id);
        assert.equal(revoked.linkType, 'cookie');

        const after = await neighborhood(siteId, accountA);
        assert.equal(after.has(accountB.id), false, 'B must be unreachable right after the revoke');
        assert.equal(after.has(cookie.id), true, 'the untouched edge stays');

        const stored = await pool.query<{ revoked_at: Date | null; revoked_by: string; revoked_reason: string }>(
          'SELECT revoked_at, revoked_by, revoked_reason FROM entity_links WHERE id = $1',
          [toB.id],
        );
        assert.ok(stored.rows[0]!.revoked_at instanceof Date);
        assert.equal(stored.rows[0]!.revoked_by, 'operator:test');
        assert.equal(stored.rows[0]!.revoked_reason, 'shared family laptop');

        const outbox = await pool.query<{
          cursor_id: string;
          event_id: string;
          event_type: string;
          dedupe_key: string;
          webhook_status: string;
          payload: {
            link_id: string;
            link_type: string;
            link_class: string;
            reason: string;
            entity_a: { id: string; type: string; key: string };
            entity_b: { id: string; type: string; key: string };
          };
        }>('SELECT * FROM events_outbox WHERE site_id = $1 ORDER BY cursor_id', [siteId]);
        assert.equal(outbox.rows.length, 1);
        const event = outbox.rows[0]!;
        assert.equal(event.event_type, 'link.revoked');
        assert.equal(event.webhook_status, 'pending');
        assert.equal(event.dedupe_key, `link.revoked:${toB.id}`);
        assert.equal(String(event.cursor_id), revoked.outboxCursorId);
        assert.equal(event.event_id, revoked.outboxEventId);
        assert.equal(event.payload.link_id, toB.id);
        assert.equal(event.payload.link_type, 'cookie');
        assert.equal(event.payload.link_class, 'hard');
        assert.equal(event.payload.reason, 'shared family laptop');
        assert.deepEqual(
          [event.payload.entity_a, event.payload.entity_b].map((end) => `${end.type}:${end.key}`).sort(),
          ['account:acct_b', 'cookie:ck_shared'],
        );

        // repeating the revoke is a no-op and does not emit a second event
        const repeat = await graph.revokeEntityLink(pool, {
          siteId,
          linkId: toB.id,
          revokedBy: 'operator:test',
          reason: 'again',
        });
        assert.equal(repeat, null);
        assert.equal(await count('events_outbox WHERE site_id = $1', [siteId]), 1);

        // a later fresh observation creates a new live edge; the revoked row stays as history
        const relinked = await link(siteId, cookie, accountB, 'cookie');
        assert.equal(relinked.created, true);
        assert.notEqual(relinked.id, toB.id);
        assert.equal(await count('entity_links WHERE site_id = $1 AND revoked_at IS NOT NULL', [siteId]), 1);
      });

      it('revoke and outbox event roll back together', async () => {
        const siteId = await createSite();
        const account = await entity(siteId, 'account', 'acct_a');
        const cookie = await entity(siteId, 'cookie', 'ck_a');
        const edge = await link(siteId, account, cookie, 'cookie');

        const client = await pool.connect();
        try {
          await client.query('BEGIN');
          const revoked = await graph.revokeEntityLink(client, {
            siteId,
            linkId: edge.id,
            revokedBy: 'system:test',
            reason: 'rolled back',
          });
          assert.ok(revoked);
          await client.query('ROLLBACK');
        } finally {
          client.release();
        }
        assert.equal(await count('events_outbox WHERE site_id = $1', [siteId]), 0);
        assert.equal((await neighborhood(siteId, account)).has(cookie.id), true);
      });
    });

    // -- claims --------------------------------------------------------------

    describe('durable incentive claims', () => {
      const SCOPE = 'first_purchase_promo';

      function claim(
        siteId: string,
        accountId: string,
        extra: Partial<Parameters<typeof graph.acquireDurableIncentiveClaim>[1]> = {},
      ) {
        return graph.acquireDurableIncentiveClaim(pool, {
          siteId,
          incentiveScope: SCOPE,
          action: 'promo_apply',
          accountId,
          ...extra,
        });
      }

      it('two accounts presenting the same cookie race: exactly one wins, then reuse / release / retry', async () => {
        const siteId = await createSite();
        const accountA = await entity(siteId, 'account', 'acct_a');
        const accountB = await entity(siteId, 'account', 'acct_b');
        const cookie = await entity(siteId, 'cookie', 'ck_shared');
        await link(siteId, accountA, cookie, 'cookie');
        await link(siteId, accountB, cookie, 'cookie');
        const anchors = [{ type: 'cookie' as const, key: 'ck_shared' }];

        const ROUNDS = 12;
        for (let round = 0; round < ROUNDS; round += 1) {
          const incentiveScope = `promo:ROUND${round}`;
          const [resultA, resultB] = await Promise.all([
            claim(siteId, 'acct_a', { incentiveScope, anchors }),
            claim(siteId, 'acct_b', { incentiveScope, anchors }),
          ]);
          const outcomes = [resultA.outcome, resultB.outcome].sort();
          assert.deepEqual(outcomes, ['acquired', 'rejected'], `round ${round}: exactly one account must win`);
          assert.equal(
            await count(
              `incentive_claims WHERE site_id = $1 AND incentive_scope = $2 AND status <> 'released'`,
              [siteId, incentiveScope],
            ),
            1,
          );
        }

        // one more race, followed through its whole life cycle
        const [first, second] = await Promise.all([
          claim(siteId, 'acct_a', { anchors, externalOrderId: 'order_a_1' }),
          claim(siteId, 'acct_b', { anchors, externalOrderId: 'order_b_1' }),
        ]);
        const aWon = first.outcome === 'acquired';
        const winner = aWon ? first : second;
        const loser = aWon ? second : first;
        const winnerAccount = aWon ? 'acct_a' : 'acct_b';
        const loserAccount = aWon ? 'acct_b' : 'acct_a';
        assert.equal(winner.outcome, 'acquired');
        assert.equal(loser.outcome, 'rejected');
        assert.ok(winner.outcome === 'acquired');
        assert.equal(winner.claim.status, 'pending_settlement');

        // the winner retrying (double submit, second tab) gets its own claim back
        const retry = await claim(siteId, winnerAccount, { anchors });
        assert.equal(retry.outcome, 'reused');
        assert.ok(retry.outcome === 'reused');
        assert.equal(retry.claim.id, winner.claim.id);
        assert.equal(await count('incentive_claims WHERE site_id = $1 AND incentive_scope = $2', [siteId, SCOPE]), 1);

        // the loser stays rejected for as long as the claim is pending — there is no timer
        const stillRejected = await claim(siteId, loserAccount, { anchors });
        assert.equal(stillRejected.outcome, 'rejected');
        assert.ok(stillRejected.outcome === 'rejected' && stillRejected.reason === 'anchor_collision');
        assert.equal(stillRejected.conflict.claimId, winner.claim.id);
        assert.equal(stillRejected.conflict.accountId, winnerAccount);
        assert.deepEqual(stillRejected.conflict.anchor, { type: 'cookie', key: 'ck_shared' });

        // terminal PSP failure of the winner's order releases the claim and its anchors
        const released = await graph.releaseIncentiveClaim(pool, {
          siteId,
          externalOrderId: aWon ? 'order_a_1' : 'order_b_1',
          reason: 'psp_payment_failed',
        });
        assert.equal(released.length, 1);
        assert.equal(released[0]!.id, winner.claim.id);
        assert.equal(released[0]!.status, 'released');
        assert.ok(released[0]!.releasedAt);
        assert.equal(released[0]!.releaseReason, 'psp_payment_failed');
        assert.equal(await count('incentive_claim_anchors WHERE claim_id = $1 AND active', [winner.claim.id]), 0);
        assert.equal(await count('incentive_claim_anchors WHERE claim_id = $1', [winner.claim.id]), 2);

        // ... so a subsequent clean attempt succeeds
        const cleanAttempt = await claim(siteId, loserAccount, { anchors });
        assert.equal(cleanAttempt.outcome, 'acquired');
      });

      it('two accounts sharing only a 2-hop card neighbour race with disjoint anchors: exactly one wins', async () => {
        const siteId = await createSite();
        const accountA = await entity(siteId, 'account', 'acct_a');
        const accountB = await entity(siteId, 'account', 'acct_b');
        const card = await entity(siteId, 'psp_card_fp', 'stripe:acct_test:fp_shared');
        await link(siteId, accountA, card, 'psp_card_fingerprint');
        await link(siteId, accountB, card, 'psp_card_fingerprint');

        const ROUNDS = 12;
        for (let round = 0; round < ROUNDS; round += 1) {
          const incentiveScope = `trial:ROUND${round}`;
          // fresh cookies on both sides: no anchor in common, only the graph connects them
          const [resultA, resultB] = await Promise.all([
            claim(siteId, 'acct_a', { incentiveScope, action: 'trial_claim', anchors: [{ type: 'cookie', key: `ck_a_${round}` }] }),
            claim(siteId, 'acct_b', { incentiveScope, action: 'trial_claim', anchors: [{ type: 'cookie', key: `ck_b_${round}` }] }),
          ]);
          const outcomes = [resultA.outcome, resultB.outcome].sort();
          assert.deepEqual(outcomes, ['acquired', 'rejected'], `round ${round}: exactly one account must win`);
          const rejected = resultA.outcome === 'rejected' ? resultA : resultB;
          assert.ok(rejected.outcome === 'rejected');
          assert.ok(
            rejected.reason === 'neighbor_claim' || rejected.reason === 'contention',
            `unexpected reason ${rejected.reason}`,
          );
          if (rejected.reason === 'neighbor_claim') {
            assert.equal(rejected.conflict.minHops, 2);
            assert.equal(rejected.conflict.pathStrength, 'hard');
            assert.deepEqual(rejected.conflict.viaLinkTypes, ['psp_card_fingerprint', 'psp_card_fingerprint']);
          }
        }
      });

      it('serializable isolation aborts the second of two interleaved neighbour claims', async () => {
        const siteId = await createSite();
        const accountA = await entity(siteId, 'account', 'acct_a');
        const accountB = await entity(siteId, 'account', 'acct_b');
        const cookie = await entity(siteId, 'cookie', 'ck_history');
        await link(siteId, accountA, cookie, 'cookie');
        await link(siteId, accountB, cookie, 'cookie');

        const input = (accountId: string) => ({
          siteId,
          incentiveScope: SCOPE,
          action: 'promo_apply' as const,
          accountId,
          anchors: [{ type: 'cookie' as const, key: `ck_fresh_${accountId}` }],
        });
        const clients: PoolClient[] = [await pool.connect(), await pool.connect()];
        const [one, two] = clients as [PoolClient, PoolClient];
        try {
          await one.query('BEGIN ISOLATION LEVEL SERIALIZABLE');
          await two.query('BEGIN ISOLATION LEVEL SERIALIZABLE');
          // each transaction decides before the other has committed: both see "no claim yet"
          const resultOne = await graph.acquireDurableIncentiveClaimInTransaction(one, input('acct_a'));
          const resultTwo = await graph.acquireDurableIncentiveClaimInTransaction(two, input('acct_b'));
          assert.equal(resultOne.outcome, 'acquired');
          assert.equal(resultTwo.outcome, 'acquired');

          const commits = await Promise.allSettled([one.query('COMMIT'), two.query('COMMIT')]);
          const failed = commits.filter((commit) => commit.status === 'rejected');
          assert.equal(failed.length, 1, 'exactly one of the two commits must fail');
          assert.equal(pgErrorCode((failed[0] as PromiseRejectedResult).reason), '40001');
        } finally {
          for (const client of clients) {
            await client.query('ROLLBACK').catch(() => undefined);
            client.release();
          }
        }
        assert.equal(await count(`incentive_claims WHERE site_id = $1 AND status <> 'released'`, [siteId]), 1);
      });

      it('rejects a 2-hop hard neighbour, and admits the account after the link is un-merged', async () => {
        const siteId = await createSite();
        const accountA = await entity(siteId, 'account', 'acct_a');
        const accountB = await entity(siteId, 'account', 'acct_b');
        const email = await entity(siteId, 'canonical_email', 'person@example.com');
        await link(siteId, accountA, email, 'canonical_email');
        const emailToB = await link(siteId, accountB, email, 'canonical_email');

        assert.equal((await claim(siteId, 'acct_b')).outcome, 'acquired');

        const blocked = await claim(siteId, 'acct_a');
        assert.ok(blocked.outcome === 'rejected' && blocked.reason === 'neighbor_claim');
        assert.equal(blocked.conflict.accountId, 'acct_b');
        assert.equal(blocked.conflict.minHops, 2);
        assert.equal(blocked.conflict.pathStrength, 'hard');
        assert.equal(blocked.ownClaim, null);
        assert.equal(await count('incentive_claims WHERE site_id = $1', [siteId]), 1);

        await graph.revokeEntityLink(pool, {
          siteId,
          linkId: emailToB.id,
          revokedBy: 'operator:test',
          reason: 'false merge',
        });
        assert.equal((await claim(siteId, 'acct_a')).outcome, 'acquired');
      });

      it('rejects on a soft neighbour by default and lets the caller opt out', async () => {
        const siteId = await createSite();
        const accountB = await entity(siteId, 'account', 'acct_b');
        const device = await entity(siteId, 'fp_stable_hw', 'hw_desktop', 'TIER_DEDICATED_DESKTOP');
        await link(siteId, accountB, device, 'fp_stable_hw', 0.7);
        assert.equal((await claim(siteId, 'acct_b')).outcome, 'acquired');

        const anchors = [{ type: 'corroborated_fp_hw' as const, key: 'hw_desktop' }];
        const blocked = await claim(siteId, 'acct_new', { anchors });
        assert.ok(blocked.outcome === 'rejected' && blocked.reason === 'neighbor_claim');
        assert.equal(blocked.conflict.pathStrength, 'soft');
        assert.equal(blocked.conflict.minHops, 1);
        assert.deepEqual(blocked.conflict.viaLinkTypes, ['fp_stable_hw']);

        const allowed = await claim(siteId, 'acct_new', { anchors, rejectOnSoftNeighbor: false });
        assert.equal(allowed.outcome, 'acquired');
      });

      it('keeps a settled claim for good and treats released as terminal', async () => {
        const siteId = await createSite();
        const anchors = [{ type: 'cookie' as const, key: 'ck_1' }];
        const acquired = await claim(siteId, 'acct_a', { anchors, externalOrderId: 'order_1' });
        assert.ok(acquired.outcome === 'acquired');

        const settled = await graph.settleIncentiveClaim(pool, { siteId, claimId: acquired.claim.id });
        assert.equal(settled.length, 1);
        assert.equal(settled[0]!.status, 'settled');
        assert.ok(settled[0]!.settledAt);

        // consumed: the same account cannot claim again, nor can anyone on the same cookie
        const again = await claim(siteId, 'acct_a', { anchors });
        assert.ok(again.outcome === 'rejected' && again.reason === 'already_settled');
        const other = await claim(siteId, 'acct_other', { anchors });
        assert.ok(other.outcome === 'rejected' && other.reason === 'anchor_collision');

        // a late failure webhook for the settled order releases nothing
        assert.deepEqual(await graph.releaseIncentiveClaim(pool, { siteId, externalOrderId: 'order_1', reason: 'late' }), []);
        assert.equal(await count('incentive_claim_anchors WHERE claim_id = $1 AND active', [acquired.claim.id]), 2);

        // a different scope is independent
        assert.equal((await claim(siteId, 'acct_other', { anchors, incentiveScope: 'trial_default' })).outcome, 'acquired');

        // released is terminal at the schema level
        const pending = await claim(siteId, 'acct_c');
        assert.ok(pending.outcome === 'acquired');
        await graph.releaseIncentiveClaim(pool, { siteId, claimId: pending.claim.id, reason: 'order_expired' });
        await assert.rejects(
          pool.query(`UPDATE incentive_claims SET status = 'pending_settlement' WHERE id = $1`, [pending.claim.id]),
          (err: unknown) => pgErrorCode(err) === '23514',
        );
      });

      it('a reused claim picks up new anchors and follows the latest order', async () => {
        const siteId = await createSite();
        const preview = await claim(siteId, 'acct_a', { anchors: [{ type: 'cookie', key: 'ck_a' }] });
        assert.ok(preview.outcome === 'acquired');

        // at checkout the card becomes known and an order exists
        const card = { type: 'psp_card_fp' as const, key: 'stripe:acct_test:fp_a' };
        const checkout = await claim(siteId, 'acct_a', { anchors: [card], externalOrderId: 'order_2' });
        assert.ok(checkout.outcome === 'reused');
        assert.equal(checkout.claim.id, preview.claim.id);
        assert.equal(checkout.claim.externalOrderId, 'order_2');
        assert.equal(await count('incentive_claim_anchors WHERE claim_id = $1 AND active', [preview.claim.id]), 3);

        // the card now guards the incentive against another account
        const sameCard = await claim(siteId, 'acct_b', { anchors: [card] });
        assert.ok(sameCard.outcome === 'rejected' && sameCard.reason === 'anchor_collision');
        assert.deepEqual(sameCard.conflict.anchor, card);

        // a pending claim that presents someone else's anchor is rejected but kept
        const other = await claim(siteId, 'acct_c', { anchors: [{ type: 'cookie', key: 'ck_c' }] });
        assert.ok(other.outcome === 'acquired');
        const collides = await claim(siteId, 'acct_c', { anchors: [card] });
        assert.ok(collides.outcome === 'rejected' && collides.reason === 'anchor_collision');
        assert.equal(collides.ownClaim?.id, other.claim.id);
        assert.equal(collides.ownClaim?.status, 'pending_settlement');
      });

      it('unrelated accounts claiming at the same instant all win, without retries', async () => {
        const siteId = await createSite();
        const scopes = ['trial_default', 'first_purchase_promo', 'free_ai_credits'];
        for (let round = 0; round < 5; round += 1) {
          const results = await Promise.all(
            Array.from({ length: 6 }, (_, index) =>
              graph.acquireDurableIncentiveClaim(
                pool,
                {
                  siteId,
                  incentiveScope: scopes[index % scopes.length]!,
                  action: 'trial_claim',
                  accountId: `acct_${round}_${index}`,
                  anchors: [
                    { type: 'cookie', key: `ck_${round}_${index}` },
                    { type: 'canonical_email', key: `user_${round}_${index}@example.com` },
                  ],
                },
                // generous queue wait so a slow machine cannot turn this into a timeout
                { lockTimeoutMs: 5_000 },
              ),
            ),
          );
          assert.deepEqual(
            results.map((result) => `${result.outcome}/${result.attempts}`),
            Array.from({ length: 6 }, () => 'acquired/1'),
            'the per-site queue must spare unrelated claims any serialization retry',
          );
        }
        assert.equal(await heldAdvisoryLocks(), 0);
      });

      it('answers contention when the site queue is saturated and recovers afterwards', async () => {
        const siteId = await createSite();
        const [classId, objectId] = graph.incentiveClaimQueueKey(siteId);
        const blocker = await pool.connect();
        try {
          // someone else is deciding a claim for this site and does not finish in time
          await blocker.query('SELECT pg_advisory_lock($1, $2)', [classId, objectId]);
          const waited = await claim(siteId, 'acct_a');
          assert.ok(waited.outcome === 'rejected' && waited.reason === 'contention');
          assert.equal(waited.attempts, 0, 'the claim transaction must not have started');
          assert.equal(await count('incentive_claims WHERE site_id = $1', [siteId]), 0);

          // another site is not affected
          const otherSite = await createSite();
          assert.equal((await claim(otherSite, 'acct_a')).outcome, 'acquired');
        } finally {
          await blocker.query('SELECT pg_advisory_unlock_all()');
          blocker.release();
        }
        assert.equal((await claim(siteId, 'acct_a')).outcome, 'acquired');
        assert.equal(await heldAdvisoryLocks(), 0);
      });

      it('refuses to decide a claim outside a serializable transaction', async () => {
        const siteId = await createSite();
        await assert.rejects(
          graph.acquireDurableIncentiveClaimInTransaction(pool, {
            siteId,
            incentiveScope: SCOPE,
            action: 'promo_apply',
            accountId: 'acct_a',
          }),
          /SERIALIZABLE/,
        );
      });
    });

    // -- transaction helper --------------------------------------------------

    describe('withSerializableRetry', () => {
      const failure = (code: string) => Object.assign(new Error(`simulated ${code}`), { code });

      it('runs serializable with the lock timeout and retries 40001 / 40P01', async () => {
        const siteId = await createSite();
        const settings: string[] = [];
        let calls = 0;
        const result = await withSerializableRetry(pool, async (client, attempt) => {
          calls += 1;
          assert.equal(attempt, calls - 1);
          const { rows } = await client.query<{ isolation: string; lock_timeout: string }>(
            `SELECT current_setting('transaction_isolation') AS isolation,
                    current_setting('lock_timeout') AS lock_timeout`,
          );
          settings.push(`${rows[0]!.isolation}/${rows[0]!.lock_timeout}`);
          // written on every attempt, but only the committed one may survive
          await client.query(`INSERT INTO entities (site_id, entity_type, entity_key) VALUES ($1, 'account', $2)`, [
            siteId,
            `attempt_${calls}`,
          ]);
          if (calls === 1) throw failure('40001');
          if (calls === 2) throw failure('40P01');
          return 'done';
        });
        assert.equal(result, 'done');
        assert.equal(calls, 3);
        assert.deepEqual(settings, ['serializable/80ms', 'serializable/80ms', 'serializable/80ms']);
        const kept = await pool.query<{ entity_key: string }>('SELECT entity_key FROM entities WHERE site_id = $1', [siteId]);
        assert.deepEqual(
          kept.rows.map((row) => row.entity_key),
          ['attempt_3'],
        );
      });

      it('gives up after maxRetries and never retries other errors', async () => {
        let calls = 0;
        await assert.rejects(
          withSerializableRetry(
            pool,
            async () => {
              calls += 1;
              throw failure('40001');
            },
            { maxRetries: 2, lockTimeoutMs: 25 },
          ),
          (err: unknown) => pgErrorCode(err) === '40001',
        );
        assert.equal(calls, 3);

        calls = 0;
        await assert.rejects(
          withSerializableRetry(pool, async (client) => {
            calls += 1;
            await client.query('SELECT 1 / 0');
          }),
          (err: unknown) => pgErrorCode(err) === '22012',
        );
        assert.equal(calls, 1);

        // connections went back to the pool in a clean state
        const { rows } = await pool.query<{ isolation: string }>(
          `SELECT current_setting('transaction_isolation') AS isolation`,
        );
        assert.equal(rows[0]!.isolation, 'read committed');
      });

      it('queueKey runs transactions one at a time and never leaves the queue lock behind', async () => {
        // random per run, so suites running in parallel on one server do not share a queue
        const queueKey = [0x444d5451, randomBytes(4).readInt32BE(0)] as const;
        const otherKey = [0x444d5452, queueKey[1]] as const;
        const events: string[] = [];
        let releaseFirst = (): void => undefined;
        const firstMayFinish = new Promise<void>((resolve) => {
          releaseFirst = resolve;
        });
        let firstIsInside = (): void => undefined;
        const firstEntered = new Promise<void>((resolve) => {
          firstIsInside = resolve;
        });

        const first = withSerializableRetry(
          pool,
          async () => {
            events.push('first:start');
            firstIsInside();
            await firstMayFinish;
            events.push('first:end');
          },
          { queueKey, lockTimeoutMs: 5_000 },
        );
        await firstEntered;

        // the queue is occupied: a short wait times out without running fn
        let impatientRan = false;
        await assert.rejects(
          withSerializableRetry(
            pool,
            async () => {
              impatientRan = true;
            },
            { queueKey, lockTimeoutMs: 30 },
          ),
          (err: unknown) => pgErrorCode(err) === '55P03',
        );
        assert.equal(impatientRan, false);

        // a patient one waits its turn and starts only after the first has finished
        const second = withSerializableRetry(
          pool,
          async () => {
            events.push('second:start');
          },
          { queueKey, lockTimeoutMs: 5_000 },
        );
        await new Promise((resolve) => setTimeout(resolve, 50));
        assert.deepEqual(events, ['first:start']);
        releaseFirst();
        await Promise.all([first, second]);
        assert.deepEqual(events, ['first:start', 'first:end', 'second:start']);

        // a different key does not queue behind anything, and nothing stays locked
        await withSerializableRetry(pool, async () => undefined, { queueKey: otherKey });
        assert.equal(await heldAdvisoryLocks(), 0);

        // timeouts racing with grants must not leak the lock either
        const outcomes = await Promise.allSettled(
          Array.from({ length: 12 }, () =>
            withSerializableRetry(pool, (client) => client.query('SELECT pg_sleep(0.004)'), {
              queueKey,
              lockTimeoutMs: 6,
            }),
          ),
        );
        assert.ok(outcomes.some((outcome) => outcome.status === 'fulfilled'));
        for (const outcome of outcomes) {
          if (outcome.status === 'rejected') assert.equal(pgErrorCode(outcome.reason), '55P03');
        }
        assert.equal(await heldAdvisoryLocks(), 0);
        await withSerializableRetry(pool, async () => undefined, { queueKey, lockTimeoutMs: 1_000 });
      });
    });

    // -- partitions, retention, counters --------------------------------------

    describe('telemetry partitions and retention', () => {
      interface PartitionRow {
        relname: string;
        lo: Date | null;
        hi: Date | null;
      }

      async function partitions(): Promise<PartitionRow[]> {
        const { rows } = await pool.query<PartitionRow>(
          `SELECT p.relname,
                  (regexp_match(p.bound, 'FROM \\(''([^'']+)''\\)'))[1]::timestamptz AS lo,
                  (regexp_match(p.bound, 'TO \\(''([^'']+)''\\)'))[1]::timestamptz AS hi
           FROM (
               SELECT c.relname, pg_get_expr(c.relpartbound, c.oid) AS bound
               FROM pg_inherits i
               JOIN pg_class c ON c.oid = i.inhrelid
               WHERE i.inhparent = to_regclass('telemetry_events')
           ) p
           ORDER BY lo NULLS FIRST`,
        );
        return rows;
      }

      async function insertEvent(siteId: string, createdAt: Date, clientIp: string): Promise<string> {
        const { rows } = await pool.query<{ id: string }>(
          `INSERT INTO telemetry_events (created_at, site_id, action, client_ip, verdict)
           VALUES ($1, $2, 'checkout', $3, 'ALLOW') RETURNING id`,
          [createdAt, siteId, clientIp],
        );
        return rows[0]!.id;
      }

      async function partitionOf(eventId: string): Promise<string> {
        const { rows } = await pool.query<{ partition: string }>(
          'SELECT tableoid::regclass::text AS partition FROM telemetry_events WHERE id = $1',
          [eventId],
        );
        assert.equal(rows.length, 1, `event ${eventId} should exist`);
        return rows[0]!.partition.replace(/^.*\./, '');
      }

      it('the migration leaves weekly partitions from two weeks back to four weeks ahead plus a default', async () => {
        const all = await partitions();
        const fallback = all.filter((partition) => partition.lo === null);
        const weekly = all.filter((partition) => partition.lo !== null);
        assert.deepEqual(
          fallback.map((partition) => partition.relname),
          ['telemetry_events_default'],
        );

        const thisWeek = weekStartUtc(new Date()).getTime();
        assert.deepEqual(
          weekly.map((partition) => partition.lo!.getTime()),
          [-2, -1, 0, 1, 2, 3, 4].map((offset) => thisWeek + offset * WEEK_MS),
        );
        for (const partition of weekly) {
          assert.equal(partition.hi!.getTime() - partition.lo!.getTime(), WEEK_MS);
          assert.match(partition.relname, /^telemetry_events_y\d{4}w\d{2}$/);
        }

        // every child carries the parent's indexes
        const indexes = await pool.query<{ tablename: string; n: string }>(
          `SELECT tablename, count(*) AS n FROM pg_indexes
           WHERE schemaname = current_schema() AND tablename LIKE 'telemetry\\_events\\_%' GROUP BY tablename`,
        );
        assert.equal(indexes.rows.length, 8);
        for (const row of indexes.rows) assert.equal(Number(row.n), 3, `${row.tablename} should have 3 indexes`);
      });

      it('routes rows, adopts strays from the default partition, drops expired weeks and is idempotent', async () => {
        const siteId = await createSite();
        const now = new Date();

        const current = await insertEvent(siteId, now, '192.0.2.10');
        assert.match(await partitionOf(current), /^telemetry_events_y\d{4}w\d{2}$/);

        // older than the pre-created window: parked in the default partition
        const monthOld = new Date(now.getTime() - 30 * DAY_MS);
        const stray = await insertEvent(siteId, monthOld, '198.51.100.20');
        assert.equal(await partitionOf(stray), 'telemetry_events_default');

        // creating that week's partition adopts the parked row
        const created = await pool.query<{ name: string | null }>('SELECT ensure_telemetry_partition($1) AS name', [monthOld]);
        const adoptedInto = created.rows[0]!.name;
        assert.ok(adoptedInto);
        assert.equal(await partitionOf(stray), adoptedInto);
        const repeat = await pool.query<{ name: string | null }>('SELECT ensure_telemetry_partition($1) AS name', [monthOld]);
        assert.equal(repeat.rows[0]!.name, null);

        // history beyond retention: one week in its own partition, one row in the default
        const expired = new Date(now.getTime() - 200 * DAY_MS);
        const expiredPartition = await pool.query<{ name: string }>('SELECT ensure_telemetry_partition($1) AS name', [expired]);
        const expiredEvent = await insertEvent(siteId, expired, '203.0.113.30');
        assert.equal(await partitionOf(expiredEvent), expiredPartition.rows[0]!.name);
        const ancient = await insertEvent(siteId, new Date(now.getTime() - 400 * DAY_MS), '203.0.113.31');
        assert.equal(await partitionOf(ancient), 'telemetry_events_default');

        const run = await pool.query<{ action: string; partition_name: string; detail: string }>(
          'SELECT action, partition_name, detail FROM maintain_telemetry_partitions(75, 4)',
        );
        assert.deepEqual(
          run.rows.map((row) => `${row.action}:${row.partition_name}`).sort(),
          [`dropped:${expiredPartition.rows[0]!.name}`, 'purged_default_rows:telemetry_events_default'],
        );
        assert.equal(run.rows.find((row) => row.action === 'purged_default_rows')?.detail, '1');

        const remaining = await pool.query<{ id: string }>('SELECT id FROM telemetry_events WHERE site_id = $1 ORDER BY id', [
          siteId,
        ]);
        assert.deepEqual(
          remaining.rows.map((row) => row.id),
          [current, stray],
          'only rows inside the retention window survive',
        );
        const names = (await partitions()).map((partition) => partition.relname);
        assert.equal(names.includes(expiredPartition.rows[0]!.name), false);
        assert.equal(names.includes(adoptedInto), true, 'a 30-day-old week is inside the 75-day retention');

        // nothing left to do
        const idle = await pool.query('SELECT * FROM maintain_telemetry_partitions(75, 4)');
        assert.equal(idle.rows.length, 0);

        // a longer horizon only adds partitions
        const extended = await pool.query<{ action: string }>('SELECT action FROM maintain_telemetry_partitions(75, 6)');
        assert.deepEqual(
          extended.rows.map((row) => row.action),
          ['created', 'created'],
        );

        await assert.rejects(pool.query('SELECT maintain_telemetry_partitions(0, 4)'), /p_retain_days/);
        await assert.rejects(pool.query('SELECT maintain_telemetry_partitions(75, -1)'), /p_weeks_ahead/);
      });

      it('payment_evidence is retained for 540 days and purged only after that', async () => {
        const siteId = await createSite();
        const inserted = await pool.query<{ retain_days: number }>(
          `INSERT INTO payment_evidence
               (site_id, external_payment_id, rail, account_id, amount_cents, succeeded_at, client_ip, cookie_id, fp_stable_hw)
           VALUES ($1, 'pi_recent', 'stripe', 'acct_a', 4900, now(), '192.0.2.44', 'ck_a', 'hw_a')
           RETURNING (extract(epoch FROM retain_until - succeeded_at) / 86400)::float8 AS retain_days`,
          [siteId],
        );
        assert.ok(Math.abs(inserted.rows[0]!.retain_days - 540) < 0.01, 'default retention must be 540 days');

        // 539 days old: still inside the window. 541 days old: past it.
        await pool.query(
          `INSERT INTO payment_evidence
               (site_id, external_payment_id, rail, account_id, amount_cents, succeeded_at, client_ip, retain_until)
           VALUES ($1, 'pi_day_539', 'stripe', 'acct_a', 1900, now() - interval '539 days', '198.51.100.7',
                   now() - interval '539 days' + interval '540 days'),
                  ($1, 'pi_day_541', 'stripe', 'acct_a', 1900, now() - interval '541 days', '203.0.113.7',
                   now() - interval '541 days' + interval '540 days')`,
          [siteId],
        );
        const purged = await pool.query<{ n: number }>('SELECT purge_expired_payment_evidence() AS n');
        assert.equal(purged.rows[0]!.n, 1);
        const kept = await pool.query<{ external_payment_id: string }>(
          'SELECT external_payment_id FROM payment_evidence WHERE site_id = $1 ORDER BY external_payment_id',
          [siteId],
        );
        assert.deepEqual(
          kept.rows.map((row) => row.external_payment_id),
          ['pi_day_539', 'pi_recent'],
        );
        assert.equal((await pool.query<{ n: number }>('SELECT purge_expired_payment_evidence() AS n')).rows[0]!.n, 0);
      });

      it('quota counters increment atomically under concurrency', async () => {
        const siteId = await createSite();
        const windowStart = new Date(Math.floor(Date.now() / 3_600_000) * 3_600_000);
        const bump = async (): Promise<number> => {
          const { rows } = await pool.query<{ count: number }>(
            `INSERT INTO rate_and_quota_counters (site_id, bucket_type, bucket_key, window_start)
             VALUES ($1, 'paywall_meter', 'hw_a|198.51.100.0/24', $2)
             ON CONFLICT (site_id, bucket_type, bucket_key, window_start)
             DO UPDATE SET count = rate_and_quota_counters.count + 1, updated_at = now()
             RETURNING count`,
            [siteId, windowStart],
          );
          return rows[0]!.count;
        };
        const counts = await Promise.all(Array.from({ length: 25 }, bump));
        assert.deepEqual(
          counts.sort((a, b) => a - b),
          Array.from({ length: 25 }, (_, index) => index + 1),
        );
      });

      it('shadow and holdout decisions can only ever return ALLOW', async () => {
        const siteId = await createSite();
        const insert = (returned: string, isShadow: boolean, isHoldout: boolean, families: string[]) =>
          pool.query(
            `INSERT INTO decisions (site_id, action, computed_verdict, returned_verdict, is_shadow, is_holdout, signal_families)
             VALUES ($1, 'checkout', 'BLOCK', $2, $3, $4, $5)`,
            [siteId, returned, isShadow, isHoldout, families],
          );
        await insert('ALLOW', true, false, ['PAY', 'GRAPH']);
        await insert('ALLOW', false, true, ['POISON']);
        await insert('BLOCK', false, false, ['POISON']);
        await assert.rejects(insert('BLOCK', true, false, ['POISON']), (err: unknown) => pgErrorCode(err) === '23514');
        await assert.rejects(insert('BLOCK', false, true, ['POISON']), (err: unknown) => pgErrorCode(err) === '23514');
        await assert.rejects(insert('BLOCK', false, false, ['VIBES']), (err: unknown) => pgErrorCode(err) === '23514');
      });

      it('cuts hop-2 graph transit across quarantined staff/ATO hubs while keeping 1-hop hub visibility', async () => {
        const siteId = await createSite();
        const acctA = await entity(siteId, 'account', 'acct_hub_victim_a');
        const acctB = await entity(siteId, 'account', 'acct_hub_victim_b');
        const hubCookie = await entity(siteId, 'cookie', 'ck_support_rep_hub');

        await link(siteId, acctA, hubCookie, 'cookie');
        await link(siteId, hubCookie, acctB, 'cookie');

        // Before quarantine: acctB is reachable from acctA at 2 hard hops.
        const beforeNodes = await graph.traverseNeighborhood(pool, siteId, [acctA.id]);
        assert.ok(beforeNodes.some((n) => n.entityId === acctB.id && n.minHops === 2 && n.pathStrength === 'hard'));

        // Mark hubCookie as quarantine_hub = true (e.g., >=5 divergent pre-existing accounts).
        await pool.query(
          `UPDATE entities SET quarantine_hub = true, quarantine_reason = 'suspected_staff_impersonation', quarantined_at = now()
           WHERE site_id = $1 AND id = $2`,
          [siteId, hubCookie.id],
        );

        // After quarantine: acctA still sees hubCookie at 1 hop, while hop-2 transit to acctB is severed.
        const afterNodes = await graph.traverseNeighborhood(pool, siteId, [acctA.id]);
        assert.ok(afterNodes.some((n) => n.entityId === hubCookie.id && n.minHops === 1));
        assert.equal(afterNodes.some((n) => n.entityId === acctB.id), false);
      });
    });
  },
);
