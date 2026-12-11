#!/usr/bin/env node
/**
 * Refreshes the offline IP intelligence index (see ../src/builder.ts for the
 * options). The builder is TypeScript; this launcher runs it directly when
 * Node strips types natively and re-executes itself with the flag otherwise.
 */
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const RELAUNCH_MARKER = 'DOORMAN_IP_INTEL_RELAUNCHED';

if (process.features.typescript) {
  const { runCli } = await import(new URL('../src/builder.ts', import.meta.url).href);
  process.exitCode = await runCli(process.argv.slice(2));
} else if (process.env[RELAUNCH_MARKER]) {
  console.error('[ip-intel] ERROR: this Node.js build cannot run TypeScript sources; Node 22.6 or newer is required');
  process.exitCode = 1;
} else {
  const child = spawnSync(
    process.execPath,
    ['--experimental-strip-types', '--disable-warning=ExperimentalWarning', fileURLToPath(import.meta.url), ...process.argv.slice(2)],
    { stdio: 'inherit', env: { ...process.env, [RELAUNCH_MARKER]: '1' } },
  );
  process.exitCode = child.status ?? 1;
}
