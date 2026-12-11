/**
 * Point-in-time replay CLI.
 *
 *   npm run replay                                  built-in synthetic benchmark
 *   npm run replay -- --input /tmp/timeline.ndjson  replay an external timeline
 *   npm run replay -- --json /tmp/replay.json       also write the JSON summary
 *
 * External timelines are read at run time and are never part of the
 * repository; see `events.ts` for the NDJSON schema.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { REPLAY_GRAPH_MODES } from './causal-state.ts';
import type { ReplayConfigInput } from './causal-state.ts';
import { ReplayInputError, parseNdjsonTimeline, serializeNdjsonTimeline } from './events.ts';
import type { ReplayTimelineEvent } from './events.ts';
import { renderComparisonMarkdown, runReplayComparison } from './index.ts';
import type { ReplayComparisonReport } from './index.ts';
import { SYNTHETIC_SEED, generateSyntheticDataset } from './synthetic-dataset.ts';

const USAGE = `Point-in-time replay: local rules vs 1-hop graph vs typed 2-hop graph.

Usage: node --experimental-strip-types packages/replay/src/cli.ts [options]

Data source (default: --synthetic)
  --synthetic                  Built-in synthetic 60-day benchmark
  --seed <n>                   Seed of the synthetic benchmark (default ${SYNTHETIC_SEED})
  --input <path.ndjson>        Replay an external NDJSON timeline instead

Replay
  --observe                    Observation mode: ingest history exactly as it happened
                               (default is the counterfactual replay)
  --measure-from <ISO|ms>      Score only decisions from this instant; earlier events warm up
  --established-domains <a,b>  Extra mailbox domains never treated as a new-domain signup surge
  --vip-accounts <a,b>         Accounts marked as manual VIP
  --staff-cookies <a,b>        Allowlisted staff device cookies

Output
  --json <out.json>            Write the full comparison report as JSON
  --decisions <out.ndjson>     Write every decision of every mode as NDJSON
  --dump-synthetic <out.ndjson>  Write the synthetic timeline as NDJSON
  --quiet                      Do not print the Markdown report
  --assert-targets             Exit with status 2 when a hard false-positive target is violated
  --help                       Show this help
`;

interface CliArgs {
  input: string | null;
  seed: number;
  observe: boolean;
  measureFromMs: number | null;
  establishedDomains: string[];
  vipAccounts: string[];
  staffCookies: string[];
  json: string | null;
  decisions: string | null;
  dumpSynthetic: string | null;
  quiet: boolean;
  assertTargets: boolean;
  help: boolean;
}

class UsageError extends Error {}

function parseInstant(value: string): number {
  const ms = /^\d+$/.test(value) ? Number(value) : Date.parse(value);
  if (!Number.isFinite(ms)) throw new UsageError(`--measure-from: cannot parse "${value}" as a timestamp`);
  return ms;
}

function parseList(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export function parseCliArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = {
    input: null,
    seed: SYNTHETIC_SEED,
    observe: false,
    measureFromMs: null,
    establishedDomains: [],
    vipAccounts: [],
    staffCookies: [],
    json: null,
    decisions: null,
    dumpSynthetic: null,
    quiet: false,
    assertTargets: false,
    help: false,
  };
  let synthetic = false;
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i]!;
    const value = (): string => {
      const next = argv[++i];
      if (next === undefined) throw new UsageError(`${flag} needs a value`);
      return next;
    };
    switch (flag) {
      case '--synthetic':
        synthetic = true;
        break;
      case '--seed': {
        const seed = Number(value());
        if (!Number.isInteger(seed)) throw new UsageError('--seed must be an integer');
        args.seed = seed;
        break;
      }
      case '--input':
        args.input = value();
        break;
      case '--observe':
        args.observe = true;
        break;
      case '--measure-from':
        args.measureFromMs = parseInstant(value());
        break;
      case '--established-domains':
        args.establishedDomains = parseList(value());
        break;
      case '--vip-accounts':
        args.vipAccounts = parseList(value());
        break;
      case '--staff-cookies':
        args.staffCookies = parseList(value());
        break;
      case '--json':
        args.json = value();
        break;
      case '--decisions':
        args.decisions = value();
        break;
      case '--dump-synthetic':
        args.dumpSynthetic = value();
        break;
      case '--quiet':
        args.quiet = true;
        break;
      case '--assert-targets':
        args.assertTargets = true;
        break;
      case '--help':
      case '-h':
        args.help = true;
        break;
      default:
        throw new UsageError(`unknown option "${flag}"`);
    }
  }
  if (synthetic && args.input !== null) throw new UsageError('--synthetic and --input are mutually exclusive');
  return args;
}

export interface CliResult {
  exitCode: number;
  report: ReplayComparisonReport | null;
}

/** Runs the CLI. `write` receives everything meant for standard output. */
export function runCli(argv: readonly string[], write: (text: string) => void = (text) => process.stdout.write(text)): CliResult {
  const args = parseCliArgs(argv);
  if (args.help) {
    write(USAGE);
    return { exitCode: 0, report: null };
  }

  let events: ReplayTimelineEvent[];
  let datasetName: string;
  let config: ReplayConfigInput = {};
  if (args.input !== null) {
    events = parseNdjsonTimeline(readFileSync(args.input, 'utf8'));
    // Only the file name: the directory layout of the operator's machine does not belong in a report.
    datasetName = args.input.split(/[\\/]/).pop() ?? 'input';
  } else {
    const dataset = generateSyntheticDataset(args.seed);
    events = dataset.events;
    datasetName = dataset.name;
    config = { ...dataset.replayConfig };
    if (args.dumpSynthetic !== null) writeFileSync(args.dumpSynthetic, serializeNdjsonTimeline(events));
  }

  config = {
    ...config,
    counterfactual: !args.observe,
    measureFromMs: args.measureFromMs,
    establishedEmailDomains: [...(config.establishedEmailDomains ?? []), ...args.establishedDomains],
    manualVipAccounts: args.vipAccounts,
    staffAllowlistedCookies: args.staffCookies,
  };

  const { report, runs } = runReplayComparison(events, { config, datasetName });
  if (!args.quiet) write(renderComparisonMarkdown(report));
  if (args.json !== null) {
    writeFileSync(args.json, `${JSON.stringify(report, null, 2)}\n`);
    write(`\nJSON summary written to ${args.json}\n`);
  }
  if (args.decisions !== null) {
    const lines: string[] = [];
    for (const mode of REPLAY_GRAPH_MODES) {
      for (const decision of runs[mode].decisions) lines.push(JSON.stringify({ mode, ...decision }));
    }
    writeFileSync(args.decisions, `${lines.join('\n')}\n`);
    write(`Decision log written to ${args.decisions}\n`);
  }
  return { exitCode: args.assertTargets && !report.hardTargetsMet ? 2 : 0, report };
}

const invokedDirectly = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  try {
    process.exitCode = runCli(process.argv.slice(2)).exitCode;
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`${err.message}\n\n${USAGE}`);
      process.exitCode = 64;
    } else if (err instanceof ReplayInputError || (err as NodeJS.ErrnoException).code === 'ENOENT') {
      process.stderr.write(`${(err as Error).message}\n`);
      process.exitCode = 66;
    } else {
      throw err;
    }
  }
}
