// LeakLens — UPIDetector
// Detects Unified Payment Interface (UPI) IDs.
//
// UPI ID format: <handle>@<provider>
//   - Handle: alphanumeric + dots/hyphens/underscores (mobile number or name)
//   - Provider (Virtual Payment Address suffix): known PSP identifiers
//
// Known PSPs: okaxis, okhdfcbank, okicici, oksbi, upi, paytm, ybl, ibl,
//             apl, axl, barodampay, cnrb, csbpay, dbs, dlb, ezeepay,
//             fbl, federal, finobank, hdfcbank, icici, idbi, idfcbank,
//             ikwik, indus, jkb, kbl, kotak, lvb, mahb, myicici,
//             nsdl, payzapp, pingpay, pnb, rbl, sbi, scb, tjsb, ucobank,
//             unionbank, utbi, waaxis, yapl, yesbank, yesb

import type { Detector } from '../Detector.js';
import { matchContextKeywords } from '../Detector.js';
import type { DetectionResult, FieldContext, RawFieldValue } from '../../types/index.js';

// Authoritative list of VPA suffixes (NPCI registered PSPs)
export const UPI_PSP_SUFFIXES = [
  'okaxis', 'okhdfcbank', 'okicici', 'oksbi', 'upi', 'paytm',
  'ybl', 'ibl', 'apl', 'axl', 'barodampay', 'cnrb', 'csbpay',
  'dbs', 'dlb', 'ezeepay', 'fbl', 'federal', 'finobank', 'hdfcbank',
  'icici', 'idbi', 'idfcbank', 'ikwik', 'indus', 'jkb', 'kbl',
  'kotak', 'lvb', 'mahb', 'myicici', 'nsdl', 'payzapp', 'pingpay',
  'pnb', 'rbl', 'sbi', 'scb', 'tjsb', 'ucobank', 'unionbank',
  'utbi', 'waaxis', 'yapl', 'yesbank', 'yesb', 'axisbank',
  'equitas', 'airtel', 'airtelpaymentsbank', 'juspay', 'gpay',
  'iciciprulife', 'allbank', 'andb', 'aubank',
  'ptaxis', 'pthdfc', 'ptsbi', 'ptyes', 'pz',
  'sib', 'yespay', 'shriramhdfcbank', 'uboi', 'unionbankofindia',
] as const;

export const UPI_PSP_COUNT = UPI_PSP_SUFFIXES.length;

// Build regex: handle@(known_psps) — avoid matching email addresses like user@icici.com
const PSP_PATTERN = UPI_PSP_SUFFIXES.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
// eslint-disable-next-line security/detect-non-literal-regexp -- Built from static allowlist of escaped NPCI PSP suffixes
const UPI_REGEX = new RegExp(
  `\\b([a-zA-Z0-9._-]{3,50}@(?:${PSP_PATTERN}))\\b(?!\\.[a-zA-Z])`,
  'gi',
);

// Also match phone@handle format (avoiding phone@domain.tld email addresses)
const UPI_PHONE_REGEX = /\b([6-9]\d{9}@[a-z]{2,20})\b(?!\.[a-zA-Z])/gi;

const CONTEXT_HIGH = ['upi', 'vpa', 'virtual payment', 'bhim', 'gpay', 'paytm', 'phonepe'];
const CONTEXT_MEDIUM = ['payment', 'pay', 'transfer', 'send money'];
const CONTEXT_ALL = [...CONTEXT_HIGH, ...CONTEXT_MEDIUM];

export class UPIDetector implements Detector {
  readonly id = 'upi-v1';
  readonly version = '1.0.0';
  readonly category = 'PAYMENT_UPI' as const;
  readonly regions = ['IN'] as const;
  readonly severityHint = 'medium' as const;

  detect(value: RawFieldValue, context: FieldContext): DetectionResult[] {
    if (context.isPasswordField) return [];
    const text = value as string;
    const contextSignals = matchContextKeywords(context, CONTEXT_ALL);
    const seen = new Set<string>();
    const results: DetectionResult[] = [];

    for (const [isKnownHandle, regex] of [
      [true, UPI_REGEX],
      [false, UPI_PHONE_REGEX],
    ] as const) {
      regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = regex.exec(text)) !== null) {
        const upi = match[1]?.toLowerCase();
        if (!upi || seen.has(upi)) continue;
        seen.add(upi);

        // Known NPCI PSP handles score HIGH (even unlabelled, so they open the modal >= 31);
        // unknown phone@handle matches stay MEDIUM (badge-only in unlabelled contexts).
        const confidence: DetectionResult['confidence'] = isKnownHandle ? 'high' : 'medium';

        results.push({
          detectorId: this.id,
          category: this.category,
          confidence,
          maskedPreview: this.mask(upi),
          matchCount: 1,
          contextSignals,
        });
      }
    }

    return results;
  }

  private mask(upi: string): string {
    const atIdx = upi.indexOf('@');
    if (atIdx < 0) return '•••@•••';
    const handle = upi.slice(0, atIdx);
    const suffix = upi.slice(atIdx);
    const masked = handle.length > 4
      ? handle.slice(0, 2) + '•'.repeat(handle.length - 4) + handle.slice(-2)
      : '••••';
    return `${masked}${suffix}`;
  }
}
