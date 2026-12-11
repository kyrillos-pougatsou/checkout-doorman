import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import type { CollisionTier, SealedTokenPayload } from './types.ts';

/**
 * Constant-length AEAD session token (AES-256-GCM).
 *
 * Wire format, base64url without padding:
 *
 *     iv (12) || ciphertext (144) || auth tag (16)   = 172 bytes = 230 chars
 *
 * The plaintext is always exactly 144 bytes, so the token length carries no
 * information about its content:
 *
 *     0       version (1)
 *     1       flags: bit0 fastAllow, bit1 envClean, bit2 graphClean, bit3 cookieId present
 *     2       collision tier (0 UNKNOWN, 1 TIER_HIGH_COLLISION, 2 TIER_DEDICATED_DESKTOP)
 *     3..5    byte lengths of siteId, sessionToken, cookieId
 *     6..11   issuedAtMs (uint48 BE)
 *     12..17  expMs (uint48 BE)
 *     18..143 siteId || sessionToken || cookieId (UTF-8), zero padded
 */

export const SEALED_TOKEN_PLAINTEXT_BYTES = 144;
export const SEALED_TOKEN_RAW_BYTES = 172;
export const SEALED_TOKEN_LENGTH = 230;

const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const HEADER_BYTES = 18;
const STRING_AREA_BYTES = SEALED_TOKEN_PLAINTEXT_BYTES - HEADER_BYTES;
const MAX_UINT48 = 2 ** 48 - 1;

const HKDF_SALT = Buffer.from('doorman/sealed-token/salt/v1', 'utf8');
const HKDF_INFO = Buffer.from('doorman/sealed-token/aes-256-gcm/v1', 'utf8');
const AAD = Buffer.from('dm_st_v1', 'utf8');

const FLAG_FAST_ALLOW = 1;
const FLAG_ENV_CLEAN = 2;
const FLAG_GRAPH_CLEAN = 4;
const FLAG_HAS_COOKIE = 8;

const TIER_CODES: Readonly<Record<CollisionTier, number>> = {
  UNKNOWN: 0,
  TIER_HIGH_COLLISION: 1,
  TIER_DEDICATED_DESKTOP: 2,
};
const TIERS_BY_CODE: readonly CollisionTier[] = ['UNKNOWN', 'TIER_HIGH_COLLISION', 'TIER_DEDICATED_DESKTOP'];

/** Random IVs are drawn in batches: one CSPRNG call serves many tokens. */
const IV_POOL_BYTES = IV_BYTES * 256;
let ivPool = randomBytes(IV_POOL_BYTES);
let ivPoolOffset = 0;

/** 172 bytes leave one byte in the last base64 group: its 2nd char holds 4 zero bits. */
const CANONICAL_LAST_CHARS = 'AQgw';

/** Derives the per-site 32-byte AES-256-GCM key from the site signing secret. */
export function deriveSiteAeadKey(secret: string): Buffer {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new TypeError('deriveSiteAeadKey: secret must be a non-empty string');
  }
  return Buffer.from(hkdfSync('sha256', Buffer.from(secret, 'utf8'), HKDF_SALT, HKDF_INFO, KEY_BYTES));
}

function assertTimestamp(name: string, value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > MAX_UINT48) {
    throw new RangeError(`mintSealedToken: ${name} must be an integer millisecond timestamp`);
  }
}

/**
 * Seals a payload into a 230-character token.
 *
 * @throws RangeError when the identifiers do not fit the fixed-size plaintext
 *   (their UTF-8 lengths must total at most 126 bytes) or a timestamp is not
 *   an integer. A token is never emitted at any other length.
 */
export function mintSealedToken(payload: SealedTokenPayload, key: Buffer): string {
  if (key.length !== KEY_BYTES) throw new RangeError('mintSealedToken: key must be 32 bytes');
  if (payload.v !== 1) throw new RangeError('mintSealedToken: unsupported payload version');
  assertTimestamp('issuedAtMs', payload.issuedAtMs);
  assertTimestamp('expMs', payload.expMs);
  const tierCode = TIER_CODES[payload.collisionTier];
  if (tierCode === undefined) throw new RangeError('mintSealedToken: unknown collision tier');

  const plain = Buffer.alloc(SEALED_TOKEN_PLAINTEXT_BYTES);
  const cookieId = payload.cookieId;
  const siteLen = Buffer.byteLength(payload.siteId, 'utf8');
  const sessionLen = Buffer.byteLength(payload.sessionToken, 'utf8');
  const cookieLen = cookieId === null ? 0 : Buffer.byteLength(cookieId, 'utf8');
  if (siteLen + sessionLen + cookieLen > STRING_AREA_BYTES) {
    throw new RangeError(
      `mintSealedToken: siteId + sessionToken + cookieId take ${siteLen + sessionLen + cookieLen} bytes, ` +
        `the fixed-size token holds at most ${STRING_AREA_BYTES}`,
    );
  }

  plain[0] = 1;
  plain[1] =
    (payload.fastAllow ? FLAG_FAST_ALLOW : 0) |
    (payload.envClean ? FLAG_ENV_CLEAN : 0) |
    (payload.graphClean ? FLAG_GRAPH_CLEAN : 0) |
    (cookieId !== null ? FLAG_HAS_COOKIE : 0);
  plain[2] = tierCode;
  plain[3] = siteLen;
  plain[4] = sessionLen;
  plain[5] = cookieLen;
  plain.writeUIntBE(payload.issuedAtMs, 6, 6);
  plain.writeUIntBE(payload.expMs, 12, 6);
  let offset = HEADER_BYTES;
  offset += plain.write(payload.siteId, offset, siteLen, 'utf8');
  offset += plain.write(payload.sessionToken, offset, sessionLen, 'utf8');
  if (cookieId !== null) plain.write(cookieId, offset, cookieLen, 'utf8');

  if (ivPoolOffset === IV_POOL_BYTES) {
    ivPool = randomBytes(IV_POOL_BYTES);
    ivPoolOffset = 0;
  }
  const raw = Buffer.allocUnsafe(SEALED_TOKEN_RAW_BYTES);
  ivPool.copy(raw, 0, ivPoolOffset, ivPoolOffset + IV_BYTES);
  ivPoolOffset += IV_BYTES;

  const cipher = createCipheriv('aes-256-gcm', key, raw.subarray(0, IV_BYTES));
  cipher.setAAD(AAD);
  cipher.update(plain).copy(raw, IV_BYTES);
  cipher.final();
  cipher.getAuthTag().copy(raw, SEALED_TOKEN_RAW_BYTES - TAG_BYTES);
  return raw.toString('base64url');
}

/**
 * Opens a sealed token. Returns `null` for anything that is not an authentic,
 * unexpired token minted with `key`: wrong length or encoding, a failed auth
 * tag, a malformed plaintext, or `expMs <= nowMs`.
 */
export function verifySealedToken(token: string, key: Buffer, nowMs: number = Date.now()): SealedTokenPayload | null {
  if (typeof token !== 'string' || token.length !== SEALED_TOKEN_LENGTH) return null;
  if (key.length !== KEY_BYTES) return null;
  // Reject the non-canonical encodings of the final byte, so a token has exactly one spelling.
  if (!CANONICAL_LAST_CHARS.includes(token[SEALED_TOKEN_LENGTH - 1]!)) return null;

  const raw = Buffer.from(token, 'base64url');
  if (raw.length !== SEALED_TOKEN_RAW_BYTES) return null;

  let plain: Buffer;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, IV_BYTES));
    decipher.setAAD(AAD);
    decipher.setAuthTag(raw.subarray(SEALED_TOKEN_RAW_BYTES - TAG_BYTES));
    plain = decipher.update(raw.subarray(IV_BYTES, SEALED_TOKEN_RAW_BYTES - TAG_BYTES));
    decipher.final();
  } catch {
    return null;
  }

  if (plain.length !== SEALED_TOKEN_PLAINTEXT_BYTES || plain[0] !== 1) return null;
  const flags = plain[1]!;
  const collisionTier = TIERS_BY_CODE[plain[2]!];
  const siteLen = plain[3]!;
  const sessionLen = plain[4]!;
  const cookieLen = plain[5]!;
  if (collisionTier === undefined || siteLen + sessionLen + cookieLen > STRING_AREA_BYTES) return null;

  const expMs = plain.readUIntBE(12, 6);
  if (!(expMs > nowMs)) return null;

  const siteEnd = HEADER_BYTES + siteLen;
  const sessionEnd = siteEnd + sessionLen;
  const hasCookie = (flags & FLAG_HAS_COOKIE) !== 0;
  return {
    v: 1,
    siteId: plain.toString('utf8', HEADER_BYTES, siteEnd),
    sessionToken: plain.toString('utf8', siteEnd, sessionEnd),
    cookieId: hasCookie ? plain.toString('utf8', sessionEnd, sessionEnd + cookieLen) : null,
    fastAllow: (flags & FLAG_FAST_ALLOW) !== 0,
    envClean: (flags & FLAG_ENV_CLEAN) !== 0,
    graphClean: (flags & FLAG_GRAPH_CLEAN) !== 0,
    collisionTier,
    issuedAtMs: plain.readUIntBE(6, 6),
    expMs,
  };
}
