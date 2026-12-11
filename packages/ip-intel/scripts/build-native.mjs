#!/usr/bin/env node
/**
 * Compiles native/mmap_ip.c into native/mmap_ip.node with the system C
 * compiler. The addon is optional: when no compiler or Node headers are
 * available this prints a notice and exits 0, and the reader falls back to
 * fs.readFileSync. Pass --strict to turn a skipped or failed build into a
 * non-zero exit (for production images).
 *
 * Environment: CC (compiler, default gcc then cc), NODE_INCLUDE_DIR.
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const strict = process.argv.includes('--strict');
const nativeDir = fileURLToPath(new URL('../native/', import.meta.url));
const source = path.join(nativeDir, 'mmap_ip.c');
const target = path.join(nativeDir, 'mmap_ip.node');

function skip(reason) {
  console.log(`[ip-intel] native mmap addon not built: ${reason}`);
  console.log('[ip-intel] the reader will use its fs.readFileSync fallback');
  process.exit(strict ? 1 : 0);
}

if (process.platform === 'win32') skip('POSIX mmap(2) is not available on Windows');

const includeDir = [
  process.env.NODE_INCLUDE_DIR,
  path.resolve(process.execPath, '..', '..', 'include', 'node'),
  process.config?.variables?.node_prefix && path.join(process.config.variables.node_prefix, 'include', 'node'),
  '/usr/include/node',
  '/usr/local/include/node',
].find((dir) => dir && fs.existsSync(path.join(dir, 'node_api.h')));
if (!includeDir) skip('node_api.h not found (install the Node.js headers or set NODE_INCLUDE_DIR)');

const compiler = [process.env.CC, 'gcc', 'cc'].find(
  (cc) => cc && spawnSync(cc, ['--version'], { stdio: 'ignore' }).status === 0,
);
if (!compiler) skip('no C compiler found (install gcc or set CC)');

// Build beside the target and rename, so a process that already loaded the addon is never disturbed.
const staging = `${target}.tmp.${process.pid}`;
const args = ['-O3', '-Wall', '-std=c11', '-shared', '-fPIC', `-I${includeDir}`, '-o', staging, source];
if (process.platform === 'darwin') args.splice(4, 0, '-undefined', 'dynamic_lookup');

const result = spawnSync(compiler, args, { stdio: 'inherit' });
if (result.status !== 0) {
  fs.rmSync(staging, { force: true });
  skip(`${compiler} exited with status ${result.status ?? result.signal}`);
}
fs.renameSync(staging, target);
console.log(`[ip-intel] built ${path.relative(process.cwd(), target)} (${compiler}, headers: ${includeDir})`);
