import { createHash } from 'node:crypto';
import { DISPOSABLE_DOMAINS, PRIVACY_RELAY_DOMAINS, domainOrParentIn } from './disposable-domains.ts';
import type { CanonicalEmailResult } from './types.ts';

/** Domains that are the same mailbox under another name. */
const DOMAIN_ALIASES: ReadonlyMap<string, string> = new Map([['googlemail.com', 'gmail.com']]);

/** Providers where dots in the local part are insignificant. */
const DOT_INSENSITIVE_DOMAINS: ReadonlySet<string> = new Set(['gmail.com']);

/** Providers that deliver `user+tag@` to the `user@` mailbox. */
const PLUS_TAG_DOMAINS: ReadonlySet<string> = new Set([
  'gmail.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'msn.com',
  'icloud.com',
  'me.com',
  'mac.com',
  'proton.me',
  'protonmail.com',
  'pm.me',
  'fastmail.com',
  'fastmail.fm',
  'yahoo.com',
]);

const CODE_0 = 48;
const CODE_9 = 57;
const CODE_A = 97;
const CODE_Z = 122;

function isVowel(code: number): boolean {
  // a e i o u y
  return code === 97 || code === 101 || code === 105 || code === 111 || code === 117 || code === 121;
}

/**
 * Heuristic for machine-generated local parts: long digit tails
 * (`name20054536`), letter/digit interleaving (`x7k2m9qp`) and consonant
 * mashing (`xkcdqwrtz`). Purely numeric local parts are left alone, since
 * phone-number mailboxes are common at several large providers.
 */
function looksGenerated(local: string): boolean {
  let letters = 0;
  let digits = 0;
  let vowels = 0;
  let digitRun = 0;
  let maxDigitRun = 0;
  let consonantRun = 0;
  let maxConsonantRun = 0;
  let transitions = 0;
  let previous = 0; // 0 other, 1 letter, 2 digit

  for (let i = 0; i < local.length; i++) {
    const code = local.charCodeAt(i);
    if (code >= CODE_0 && code <= CODE_9) {
      digits++;
      digitRun++;
      if (digitRun > maxDigitRun) maxDigitRun = digitRun;
      consonantRun = 0;
      if (previous === 1) transitions++;
      previous = 2;
    } else if (code >= CODE_A && code <= CODE_Z) {
      letters++;
      digitRun = 0;
      if (isVowel(code)) {
        vowels++;
        consonantRun = 0;
      } else {
        consonantRun++;
        if (consonantRun > maxConsonantRun) maxConsonantRun = consonantRun;
      }
      if (previous === 2) transitions++;
      previous = 1;
    } else {
      digitRun = 0;
      consonantRun = 0;
      previous = 0;
    }
  }

  if (letters === 0) return false;
  if (maxDigitRun >= 6) return true;
  if (digits >= 3 && transitions >= 5) return true;
  if (maxConsonantRun >= 6) return true;
  if (letters >= 10 && vowels / letters < 0.15) return true;
  return false;
}

/**
 * Canonicalizes an e-mail address and classifies its domain.
 *
 * Never throws: malformed input yields an empty `rawDomain` and all flags
 * `false`, with the hash taken over the normalized input.
 */
export function analyzeEmail(email: string): CanonicalEmailResult {
  const normalized = (typeof email === 'string' ? email : '').trim().toLowerCase();
  const at = normalized.lastIndexOf('@');
  if (at <= 0 || at === normalized.length - 1) {
    return {
      rawDomain: '',
      canonicalEmail: normalized,
      canonicalHash: createHash('sha256').update(normalized).digest('hex'),
      isDisposableDomain: false,
      isPrivacyRelayDomain: false,
      isGeneratedPattern: false,
    };
  }

  const rawLocal = normalized.slice(0, at);
  const rawDomain = normalized.slice(at + 1).replace(/\.+$/, '');
  const canonicalDomain = DOMAIN_ALIASES.get(rawDomain) ?? rawDomain;

  let local = rawLocal;
  if (PLUS_TAG_DOMAINS.has(canonicalDomain)) {
    const plus = local.indexOf('+');
    if (plus > 0) local = local.slice(0, plus);
  }
  if (DOT_INSENSITIVE_DOMAINS.has(canonicalDomain)) {
    const withoutDots = local.replaceAll('.', '');
    if (withoutDots !== '') local = withoutDots;
  }

  const canonicalEmail = `${local}@${canonicalDomain}`;
  const isPrivacyRelayDomain = domainOrParentIn(PRIVACY_RELAY_DOMAINS, canonicalDomain);
  const isDisposableDomain = !isPrivacyRelayDomain && domainOrParentIn(DISPOSABLE_DOMAINS, canonicalDomain);

  return {
    rawDomain,
    canonicalEmail,
    canonicalHash: createHash('sha256').update(canonicalEmail).digest('hex'),
    isDisposableDomain,
    isPrivacyRelayDomain,
    // Relay aliases are random by design and say nothing about their owner.
    isGeneratedPattern: !isPrivacyRelayDomain && looksGenerated(local),
  };
}

/** Letters that Unicode decomposition does not reduce to a base letter. */
const LETTER_FOLDS: Readonly<Record<string, string>> = {
  Ł: 'L',
  Ø: 'O',
  Đ: 'D',
  Ð: 'D',
  Þ: 'TH',
  Æ: 'AE',
  Œ: 'OE',
  ẞ: 'SS',
  İ: 'I',
};

const HONORIFICS: ReadonlySet<string> = new Set(['MR', 'MRS', 'MS', 'MISS', 'MX', 'DR', 'PROF', 'SIR']);

/**
 * Stable hash of a cardholder name.
 *
 * Diacritics, punctuation, case, spacing, honorifics and token order are
 * normalized away, so `"José  O'Neil"`, `"ONEIL JOSE"` and `"Mr. Jose Oneil"`
 * hash identically. Returns `''` for a blank name.
 */
export function normalizeCardholderHash(name: string, salt?: string): string {
  if (typeof name !== 'string') return '';
  const folded = name
    .normalize('NFD')
    .replace(/\p{M}+/gu, '')
    .toUpperCase()
    .replace(/[ŁØĐÐÞÆŒẞİ]/g, (letter) => LETTER_FOLDS[letter] ?? letter)
    // Apostrophes join name parts (O'Neil -> ONEIL); other punctuation separates them.
    .replace(/['’`]/g, '')
    .replace(/[^\p{L}\p{N}]+/gu, ' ')
    .trim();
  if (folded === '') return '';

  let tokens = folded.split(' ');
  const withoutHonorifics = tokens.filter((token) => !HONORIFICS.has(token));
  if (withoutHonorifics.length >= 2) tokens = withoutHonorifics;
  tokens.sort();

  const hash = createHash('sha256');
  hash.update(salt ?? '');
  hash.update('\u0000');
  hash.update(tokens.join(' '));
  return `ch_${hash.digest('hex').slice(0, 24)}`;
}
