#!/usr/bin/env node
/**
 * Builds the static browser SDK with nothing but Node.js built-ins.
 *
 *   node packages/sdk-browser/scripts/build-sdk.mjs [--out-dir <dir>] [--quiet]
 *
 * Output (default `dist/sdk/`):
 *   sdk.js        one self-contained classic script (IIFE, no imports)
 *   sdk.js.gz     the same bytes, gzip level 9
 *   sdk.sri.json  `sha384-...` Subresource Integrity value and sizes
 *
 * Pipeline: TypeScript types are erased by `node:module.stripTypeScriptTypes`,
 * the module graph under `src/` is flattened into one function scope, and a
 * token-level pass removes comments and whitespace. Identifiers are not
 * renamed: the output stays a line-for-line readable image of the sources,
 * which is what a PCI DSS 6.4.3 script inventory wants to review.
 *
 * The bundler understands the subset of module syntax the SDK uses:
 *   import { a, b } from './file.ts';      (named, relative, no renames)
 *   export function / const / let / class  (declarations only)
 * and stops with an error on anything else. The build also fails when the
 * bundle contains constructs the SDK promises never to ship (dynamic import,
 * eval, prototype access) or reaches the 18 KB gzip budget.
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import * as nodeModule from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Script } from 'node:vm';
import { gzipSync } from 'node:zlib';

export const GZIP_LIMIT_BYTES = 18 * 1024;

const PACKAGE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const REPO_DIR = resolve(PACKAGE_DIR, '..', '..');
const ENTRY = join(PACKAGE_DIR, 'src', 'global.ts');

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

const PUNCTUATORS = [
  '>>>=', '...', '===', '!==', '**=', '<<=', '>>=', '>>>', '&&=', '||=', '??=',
  '=>', '==', '!=', '<=', '>=', '&&', '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/=', '%=', '&=', '|=',
  '^=', '<<', '>>', '**',
  '{', '}', '(', ')', '[', ']', ';', ',', '<', '>', '+', '-', '*', '/', '%', '&', '|', '^', '!', '~', '?', ':',
  '=', '.',
];

/** Words after which a `/` starts a regular expression rather than a division. */
const REGEX_AFTER_WORD = new Set([
  'return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield',
  'await',
]);

const NUMBER = /^(?:0[xX][0-9a-fA-F]+|0[bB][01]+|0[oO][0-7]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)/;

function isWordChar(char) {
  return /[A-Za-z0-9_$]/.test(char) || char.charCodeAt(0) > 127;
}

/**
 * Splits JavaScript into tokens. Each token records whether whitespace and
 * whether a line break preceded it; comments count as whitespace.
 */
export function tokenize(source, file) {
  const tokens = [];
  const length = source.length;
  let at = 0;
  let sawSpace = false;
  let sawNewline = false;

  const fail = (message) => {
    const line = source.slice(0, at).split('\n').length;
    throw new Error(`${file}:${line}: ${message}`);
  };
  const push = (type, text) => {
    tokens.push({ type, text, space: sawSpace, newline: sawNewline });
    sawSpace = false;
    sawNewline = false;
  };
  const regexAllowed = () => {
    const prev = tokens[tokens.length - 1];
    if (!prev) return true;
    if (prev.type === 'punct') return ![')', ']', '}', '++', '--'].includes(prev.text);
    return prev.type === 'word' && REGEX_AFTER_WORD.has(prev.text);
  };

  while (at < length) {
    const char = source[at];
    const next = source[at + 1];

    if (char === '\n' || char === '\r' || char === ' ' || char === ' ') {
      sawSpace = sawNewline = true;
      at++;
    } else if (/\s/.test(char) || char === '﻿') {
      sawSpace = true;
      at++;
    } else if (char === '/' && next === '/') {
      const end = source.indexOf('\n', at);
      at = end === -1 ? length : end;
      sawSpace = true;
    } else if (char === '/' && next === '*') {
      const end = source.indexOf('*/', at + 2);
      if (end === -1) fail('unterminated comment');
      if (source.slice(at, end).includes('\n')) sawNewline = true;
      sawSpace = true;
      at = end + 2;
    } else if (char === '"' || char === "'") {
      let end = at + 1;
      while (end < length && source[end] !== char) {
        if (source[end] === '\n') fail('unterminated string');
        end += source[end] === '\\' ? 2 : 1;
      }
      if (end >= length) fail('unterminated string');
      push('string', source.slice(at, end + 1));
      at = end + 1;
    } else if (char === '`') {
      fail('template literals are not supported in SDK sources; concatenate strings instead');
    } else if (/[0-9]/.test(char) || (char === '.' && next !== undefined && /[0-9]/.test(next))) {
      const match = NUMBER.exec(source.slice(at, at + 64));
      if (!match) fail('malformed number');
      push('number', match[0]);
      at += match[0].length;
    } else if (isWordChar(char)) {
      let end = at + 1;
      while (end < length && isWordChar(source[end])) end++;
      push('word', source.slice(at, end));
      at = end;
    } else if (char === '/' && regexAllowed()) {
      let end = at + 1;
      let inClass = false;
      for (;;) {
        const c = source[end];
        if (c === undefined || c === '\n') fail('unterminated regular expression');
        if (c === '\\') end++;
        else if (c === '[') inClass = true;
        else if (c === ']') inClass = false;
        else if (c === '/' && !inClass) break;
        end++;
      }
      end++;
      while (end < length && /[a-z]/.test(source[end])) end++;
      push('regex', source.slice(at, end));
      at = end;
    } else {
      const punctuator = PUNCTUATORS.find((candidate) => source.startsWith(candidate, at));
      if (!punctuator) fail(`unexpected character ${JSON.stringify(char)}`);
      push('punct', punctuator);
      at += punctuator.length;
    }
  }
  return tokens;
}

// ---------------------------------------------------------------------------
// Minifier: comments and insignificant whitespace out, nothing else touched
// ---------------------------------------------------------------------------

/** Tokens after which a statement may end, so a following line break can matter. */
const CAN_END_STATEMENT = new Set([')', ']', '}', '++', '--']);
/** Statements cut short by a line break right after the keyword. */
const RESTRICTED = new Set(['return', 'break', 'continue', 'throw', 'yield', 'async']);
/** Tokens that can only continue the statement before them. */
const CONTINUES_STATEMENT = new Set([
  ')', ']', '}', ',', ';', ':', '.', '?', '=', '==', '===', '!=', '!==', '<', '>', '<=', '>=', '&&', '||', '*', '%',
  '&', '|', '^', '=>', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<=', '>>=', '>>>=', '**=', '<<', '>>',
  '>>>', '**',
]);
const CONTINUES_AFTER_BLOCK = new Set(['else', 'catch', 'finally']);

function lineBreakMatters(a, b) {
  if (a.type === 'word' && RESTRICTED.has(a.text)) return !(b.type === 'punct' && (b.text === ';' || b.text === '}'));
  if (a.type === 'punct' && !CAN_END_STATEMENT.has(a.text)) return false;
  if (b.type === 'punct' && CONTINUES_STATEMENT.has(b.text)) return false;
  if (a.text === '}' && b.type === 'word' && CONTINUES_AFTER_BLOCK.has(b.text)) return false;
  return true;
}

function spaceMatters(a, b) {
  const last = a.text[a.text.length - 1];
  const first = b.text[0];
  if (isWordChar(last) && isWordChar(first)) return true;
  if (a.type === 'regex' && isWordChar(first)) return true;
  if (a.type === 'number' && first === '.') return true;
  if ((last === '+' && first === '+') || (last === '-' && first === '-')) return true;
  if (last === '/' && (first === '/' || first === '*')) return true;
  // `<!--` and `-->` are comment markers in classic scripts.
  if (last === '<' && first === '!') return true;
  if (a.text === '--' && first === '>') return true;
  return false;
}

export function minifyTokens(tokens) {
  let out = '';
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (i > 0) {
      const prev = tokens[i - 1];
      if (token.newline && lineBreakMatters(prev, token)) out += '\n';
      else if (token.space && spaceMatters(prev, token)) out += ' ';
    }
    out += token.text;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Bundler
// ---------------------------------------------------------------------------

function stripTypes(source, file) {
  if (typeof nodeModule.stripTypeScriptTypes !== 'function') {
    throw new Error('build-sdk needs node:module.stripTypeScriptTypes (Node.js >= 22.13)');
  }
  try {
    return nodeModule.stripTypeScriptTypes(source, { mode: 'strip' });
  } catch (err) {
    throw new Error(`${file}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

const DECLARATION_WORDS = new Set(['function', 'class', 'const', 'let', 'var']);

/**
 * Parses one module: returns its tokens without import statements and
 * `export` keywords, the files it imports from and its top-level names.
 */
function parseModule(file) {
  const tokens = tokenize(stripTypes(readFileSync(file, 'utf8'), file), file);
  const body = [];
  const imports = [];
  const declared = [];
  const exported = new Set();
  const fail = (message) => {
    throw new Error(`${file}: ${message}`);
  };
  /** Moves the whitespace flags of a dropped token onto the token that follows it. */
  const inherit = (from, to) => {
    if (to) {
      to.space = to.space || from.space;
      to.newline = to.newline || from.newline;
    }
  };

  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.type === 'punct') {
      if (token.text === '{' || token.text === '(' || token.text === '[') depth++;
      else if (token.text === '}' || token.text === ')' || token.text === ']') depth--;
    }
    const afterDot = i > 0 && tokens[i - 1].text === '.';

    if (token.type === 'word' && token.text === 'import' && !afterDot) {
      if (depth !== 0 || tokens[i + 1]?.text !== '{') {
        fail('only `import { name } from "./file.ts"` is supported (and never a dynamic import)');
      }
      const names = [];
      let j = i + 2;
      for (; tokens[j] && tokens[j].text !== '}'; j++) {
        if (tokens[j].text === ',') continue;
        if (tokens[j].type !== 'word' || tokens[j].text === 'as') fail('import renames are not supported');
        names.push(tokens[j].text);
      }
      const from = tokens[j + 1];
      const specifier = tokens[j + 2];
      if (from?.text !== 'from' || specifier?.type !== 'string') fail('malformed import statement');
      const target = specifier.text.slice(1, -1);
      if (!target.startsWith('./') || !target.endsWith('.ts')) fail(`import of ${target}: only ./*.ts is bundled`);
      imports.push({ file: resolve(dirname(file), target), names });
      j += 2;
      if (tokens[j + 1]?.text === ';') j++;
      inherit(token, tokens[j + 1]);
      if (tokens[j + 1]) tokens[j + 1].newline = true;
      i = j;
      continue;
    }

    if (token.type === 'word' && token.text === 'export' && !afterDot) {
      let j = i + 1;
      if (tokens[j]?.text === 'async') j++;
      if (depth !== 0 || !DECLARATION_WORDS.has(tokens[j]?.text)) {
        fail('only `export function|const|let|class` declarations are supported');
      }
      if (tokens[j + 1]?.text === '*') j++;
      exported.add(tokens[j + 1].text);
      inherit(token, tokens[i + 1]);
      continue;
    }

    if (depth === 0 && token.type === 'word' && DECLARATION_WORDS.has(token.text) && !afterDot) {
      let j = i + 1;
      if (tokens[j]?.text === '*') j++;
      const name = tokens[j];
      if (name?.type === 'word') declared.push(name.text);
      else if (token.text !== 'function' && token.text !== 'class') fail('top-level destructuring is not supported');
    }
    body.push(token);
  }
  if (depth !== 0) fail('unbalanced brackets');
  return { file, tokens: body, imports, declared, exported };
}

/** Flattens the module graph below `entry` into one token stream, dependencies first. */
export function bundleTokens(entry) {
  const modules = new Map();
  const order = [];
  const visiting = new Set();

  const visit = (file) => {
    if (modules.has(file)) return;
    if (visiting.has(file)) throw new Error(`${file}: import cycle`);
    visiting.add(file);
    const parsed = parseModule(file);
    for (const dependency of parsed.imports) visit(dependency.file);
    visiting.delete(file);
    modules.set(file, parsed);
    order.push(parsed);
  };
  visit(entry);

  // One shared scope: every top-level name must be unique, and every imported
  // name must really be exported by the module it is imported from.
  const owners = new Map();
  for (const parsed of order) {
    for (const name of parsed.declared) {
      if (owners.has(name)) {
        throw new Error(`top-level name "${name}" is declared in both ${owners.get(name)} and ${parsed.file}`);
      }
      owners.set(name, parsed.file);
    }
    for (const dependency of parsed.imports) {
      const source = modules.get(dependency.file);
      for (const name of dependency.names) {
        if (!source.exported.has(name)) throw new Error(`${parsed.file}: "${name}" is not exported by ${source.file}`);
      }
    }
  }

  const tokens = [];
  for (const parsed of order) {
    if (parsed.tokens.length > 0) parsed.tokens[0].newline = true;
    tokens.push(...parsed.tokens);
  }
  return { tokens, files: order.map((parsed) => parsed.file) };
}

// ---------------------------------------------------------------------------
// Invariants of the shipped bundle
// ---------------------------------------------------------------------------

const FORBIDDEN_WORDS = new Map([
  ['import', 'module loading (the bundle must stay a single static file)'],
  ['eval', 'dynamic code evaluation'],
  ['Function', 'dynamic code evaluation'],
  ['prototype', 'prototype access (native prototypes are never touched)'],
  ['__proto__', 'prototype access (native prototypes are never touched)'],
  ['setPrototypeOf', 'prototype access (native prototypes are never touched)'],
  ['defineProperty', 'property redefinition on host objects'],
  ['defineProperties', 'property redefinition on host objects'],
  ['XMLHttpRequest', 'XMLHttpRequest (the SDK only calls fetch and sendBeacon)'],
  ['querySelector', 'lookups of the page\'s own elements'],
  ['querySelectorAll', 'lookups of the page\'s own elements'],
  ['getElementById', 'lookups of the page\'s own elements'],
  ['getElementsByTagName', 'lookups of the page\'s own elements'],
  ['getElementsByName', 'lookups of the page\'s own elements'],
  ['forms', 'lookups of the page\'s own elements'],
]);
/** ES2020+ operators: the bundle is shipped untranspiled and stays within ES2017 syntax. */
const FORBIDDEN_PUNCTUATORS = new Set(['?.', '??', '??=', '&&=', '||=', '**=']);
/** The complete list of DOM events the SDK may listen to. */
export const ALLOWED_EVENTS = ['pointerdown', 'visibilitychange', 'pagehide'];

export function checkInvariants(tokens) {
  const problems = [];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.type === 'word' && FORBIDDEN_WORDS.has(token.text)) {
      problems.push(`"${token.text}": ${FORBIDDEN_WORDS.get(token.text)}`);
    }
    if (token.type === 'punct' && FORBIDDEN_PUNCTUATORS.has(token.text)) {
      problems.push(`"${token.text}": syntax newer than ES2017`);
    }
    if (token.type === 'word' && token.text === 'fetch' && tokens[i + 1]?.text === '=') {
      problems.push('assignment to fetch');
    }
    if (token.type === 'word' && (token.text === 'addEventListener' || token.text === 'removeEventListener')) {
      const event = tokens[i + 2];
      const name = event?.type === 'string' ? event.text.slice(1, -1) : null;
      if (tokens[i + 1]?.text !== '(' || name === null || !ALLOWED_EVENTS.includes(name)) {
        problems.push(`${token.text}(${event?.text ?? '?'}): only ${ALLOWED_EVENTS.join(', ')} may be observed`);
      }
    }
  }
  return problems;
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

export function buildSdk(options = {}) {
  const outDir = resolve(options.outDir ?? join(REPO_DIR, 'dist', 'sdk'));
  const version = JSON.parse(readFileSync(join(PACKAGE_DIR, 'package.json'), 'utf8')).version;

  const { tokens, files } = bundleTokens(ENTRY);
  const problems = checkInvariants(tokens);
  if (problems.length > 0) throw new Error(`SDK invariants violated:\n  - ${problems.join('\n  - ')}`);

  const code =
    `/*! Checkout Doorman browser SDK v${version} */\n` + `(function(){"use strict";${minifyTokens(tokens)}})();\n`;
  // Syntax check of the final bytes; nothing is executed.
  new Script(code, { filename: 'sdk.js' });

  const bytes = Buffer.from(code, 'utf8');
  const gzipped = gzipSync(bytes, { level: 9 });
  if (gzipped.length >= GZIP_LIMIT_BYTES) {
    throw new Error(`sdk.js is ${gzipped.length} bytes gzipped; the budget is < ${GZIP_LIMIT_BYTES}`);
  }
  const manifest = {
    file: 'sdk.js',
    version,
    integrity: `sha384-${createHash('sha384').update(bytes).digest('base64')}`,
    sha256: createHash('sha256').update(bytes).digest('hex'),
    bytes: bytes.length,
    gzipBytes: gzipped.length,
    gzipLimitBytes: GZIP_LIMIT_BYTES,
  };

  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, 'sdk.js'), bytes);
  writeFileSync(join(outDir, 'sdk.js.gz'), gzipped);
  writeFileSync(join(outDir, 'sdk.sri.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  return { outDir, files, manifest };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const outDirAt = args.indexOf('--out-dir');
  // The type stripper announces itself as experimental on every run.
  process.removeAllListeners('warning');
  try {
    const { outDir, manifest } = buildSdk({ outDir: outDirAt === -1 ? undefined : args[outDirAt + 1] });
    if (!args.includes('--quiet')) {
      console.log(
        `sdk.js  ${manifest.bytes} bytes, ${manifest.gzipBytes} gzipped ` +
          `(${(manifest.gzipBytes / 1024).toFixed(2)} KB of ${GZIP_LIMIT_BYTES / 1024} KB)\n` +
          `sri     ${manifest.integrity}\n` +
          `out     ${outDir}`,
      );
    }
  } catch (err) {
    console.error(`build-sdk: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
