import { normalizeCardholderHash } from '../engine/index.ts';
import type { PaymentRail } from '../engine/index.ts';
import { upperCountry } from './util.ts';

/** Card / wallet attributes as the merchant backend reports them. */
export interface CardInput {
  psp_card_fingerprint?: string | null;
  /** PSP merchant account that scopes the fingerprint (Stripe `acct_...`). */
  psp_account_id?: string | null;
  /** Wallet payer id on rails without a card fingerprint. */
  payer_id?: string | null;
  brand?: string | null;
  last4?: string | null;
  exp_ym?: string | null;
  country?: string | null;
  funding?: 'credit' | 'debit' | 'prepaid' | 'virtual' | 'unknown' | null;
  wallet_type?: 'none' | 'apple_pay' | 'google_pay' | 'paypal_wallet' | 'other' | null;
  cardholder_name?: string | null;
  three_ds_status?: 'authenticated' | 'attempted' | 'not_supported' | 'failed' | 'none' | null;
}

export const cardSchema = {
  type: 'object',
  nullable: true,
  properties: {
    psp_card_fingerprint: { type: 'string', nullable: true, maxLength: 200 },
    psp_account_id: { type: 'string', nullable: true, maxLength: 120 },
    payer_id: { type: 'string', nullable: true, maxLength: 200 },
    brand: { type: 'string', nullable: true, maxLength: 40 },
    last4: { type: 'string', nullable: true, maxLength: 4 },
    exp_ym: { type: 'string', nullable: true, maxLength: 7 },
    country: { type: 'string', nullable: true, maxLength: 2 },
    funding: { type: 'string', nullable: true, enum: ['credit', 'debit', 'prepaid', 'virtual', 'unknown', null] },
    wallet_type: {
      type: 'string',
      nullable: true,
      enum: ['none', 'apple_pay', 'google_pay', 'paypal_wallet', 'other', null],
    },
    cardholder_name: { type: 'string', nullable: true, maxLength: 200 },
    three_ds_status: {
      type: 'string',
      nullable: true,
      enum: ['authenticated', 'attempted', 'not_supported', 'failed', 'none', null],
    },
  },
} as const;

export const RAILS = ['stripe', 'paddle', 'paypal', 'crypto', 'bank_transfer', 'other'] as const;

export type AnchorClass = 'hard' | 'soft' | 'irreversible';

export interface DerivedInstrument {
  rail: PaymentRail;
  instrumentKey: string;
  anchorClass: AnchorClass;
  /** Graph node of the instrument; null for irreversible rails, which have no card to link. */
  entityType: 'psp_card_fp' | 'weak_card_tuple' | null;
  entityKey: string | null;
  linkType: 'psp_card_fingerprint' | 'weak_card_tuple' | null;
  pspAccountId: string | null;
  pspCardFingerprint: string | null;
  brand: string | null;
  last4: string | null;
  expYm: string | null;
  country: string | null;
  funding: 'credit' | 'debit' | 'prepaid' | 'virtual' | 'unknown';
  walletType: 'none' | 'apple_pay' | 'google_pay' | 'paypal_wallet' | 'other';
  cardholderHash: string | null;
}

function clean(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length === 0 ? null : trimmed;
}

/** Cardholder names are hashed with the site as salt, so hashes never compare across sites. */
export function cardholderHashFor(siteId: string, name: string | null | undefined): string | null {
  const hash = typeof name === 'string' ? normalizeCardholderHash(name, siteId) : '';
  return hash === '' ? null : hash;
}

export function isIrreversibleRail(rail: string): boolean {
  return rail === 'crypto' || rail === 'bank_transfer';
}

/**
 * Maps what a PSP exposes about a payment method onto an instrument key and
 * its anchor strength:
 *
 *   - a card fingerprint scoped to the PSP merchant account
 *     (`stripe:<acct>:<fp>`) or a wallet payer id is a hard anchor;
 *   - where no fingerprint exists, `<rail>:<brand>:<last4>:<exp>` is only a
 *     soft anchor (many cards share one tuple);
 *   - crypto and bank transfer are irreversible rails keyed by the paying
 *     account, with nothing to link.
 *
 * Returns null when the request carries nothing that identifies an instrument.
 */
export function deriveInstrument(
  siteId: string,
  rail: PaymentRail,
  card: CardInput | null | undefined,
  accountId: string | null | undefined,
  pspAccountId?: string | null,
): DerivedInstrument | null {
  const fingerprint = clean(card?.psp_card_fingerprint) ?? clean(card?.payer_id);
  const brand = clean(card?.brand)?.toLowerCase() ?? null;
  const last4 = clean(card?.last4);
  const expYm = clean(card?.exp_ym);
  const acct = clean(pspAccountId) ?? clean(card?.psp_account_id) ?? 'default';
  const base = {
    rail,
    pspCardFingerprint: clean(card?.psp_card_fingerprint),
    brand,
    last4,
    expYm,
    country: upperCountry(card?.country),
    funding: card?.funding ?? 'unknown',
    walletType: card?.wallet_type ?? 'none',
    cardholderHash: cardholderHashFor(siteId, card?.cardholder_name),
  } as const;

  if (isIrreversibleRail(rail)) {
    const subject = fingerprint ?? clean(accountId);
    if (subject === null) return null;
    return {
      ...base,
      instrumentKey: `${rail}:${fingerprint === null ? 'acct:' : ''}${subject}`,
      anchorClass: 'irreversible',
      entityType: null,
      entityKey: null,
      linkType: null,
      pspAccountId: null,
    };
  }
  if (fingerprint !== null) {
    const instrumentKey = rail === 'paypal' ? `paypal:${fingerprint}` : `${rail}:${acct}:${fingerprint}`;
    return {
      ...base,
      instrumentKey,
      anchorClass: 'hard',
      entityType: 'psp_card_fp',
      entityKey: instrumentKey,
      linkType: 'psp_card_fingerprint',
      pspAccountId: acct,
    };
  }
  if (brand !== null && last4 !== null && expYm !== null) {
    const instrumentKey = `${rail}:${brand}:${last4}:${expYm}`;
    return {
      ...base,
      instrumentKey,
      anchorClass: 'soft',
      entityType: 'weak_card_tuple',
      entityKey: instrumentKey,
      linkType: 'weak_card_tuple',
      pspAccountId: null,
    };
  }
  return null;
}
