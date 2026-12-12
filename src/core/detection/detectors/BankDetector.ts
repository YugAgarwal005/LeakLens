// LeakLens — BankDetector
// Detects Indian bank account numbers and IFSC codes.
//
// IFSC format: AAAA0XXXXXX
//   - 4 uppercase bank code letters
//   - 0 (literal zero, reserved)
//   - 6 alphanumeric branch code characters
//
// Bank Account Numbers:
//   - Vary by bank: 9–18 digits typically
//   - SBI: 11 digits; HDFC: 14 digits; ICICI: 12 digits; Axis: 15 digits
//   - No universal checksum — rely heavily on context
//   - Only flag account numbers when IFSC or strong context is nearby

import type { Detector } from '../Detector.js';
import { maskValue, matchContextKeywords } from '../Detector.js';
import type { DetectionResult, FieldContext, RawFieldValue } from '../../types/index.js';

/** IFSC format: 4 alpha + '0' + 6 alphanumeric (case-insensitive) */
const IFSC_REGEX = /\b([A-Za-z]{4}0[A-Za-z0-9]{6})\b/g;

/** Bank account number: 9–18 digits, not adjacent to more digits */
const ACCT_REGEX = /\b(\d{9,18})\b/g;

const IFSC_CONTEXT = ['ifsc', 'ifsc code', 'bank code', 'branch code'];
const ACCT_CONTEXT_HIGH = ['account number', 'account no', 'a/c number', 'a/c no', 'acct', 'bank account'];
const ACCT_CONTEXT_MEDIUM = ['account', 'bank', 'neft', 'rtgs', 'imps', 'transfer'];
const ACCOUNT_EVIDENCE_SIGNALS = [
  ...ACCT_CONTEXT_HIGH,
  'account', 'neft', 'rtgs', 'imps', 'transfer',
];

export class BankDetector implements Detector {
  readonly id = 'bank-v1';
  readonly version = '1.0.0';
  readonly category = 'PAYMENT_BANK' as const;
  readonly regions = ['IN'] as const;
  readonly severityHint = 'high' as const;

  detect(value: RawFieldValue, context: FieldContext): DetectionResult[] {
    if (context.isPasswordField) return [];
    const text = value as string;
    const results: DetectionResult[] = [];

    const ifscMatches: string[] = [];
    IFSC_REGEX.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = IFSC_REGEX.exec(text)) !== null) {
      if (match[1]) ifscMatches.push(match[1]);
    }

    const acctSignalsHigh = matchContextKeywords(context, ACCT_CONTEXT_HIGH);
    const acctSignalsMed = matchContextKeywords(context, ACCT_CONTEXT_MEDIUM);
    const hasAccountFieldContext = matchContextKeywords(context, ACCOUNT_EVIDENCE_SIGNALS).length > 0;
    const hasIfsc = ifscMatches.length > 0;

    // ── Account Number Detection ──
    // Fire when field context suggests an account OR when paired with an IFSC code in text
    const acctDetections: DetectionResult[] = [];
    if (acctSignalsHigh.length > 0 || acctSignalsMed.length > 0 || hasIfsc) {
      ACCT_REGEX.lastIndex = 0;
      while ((match = ACCT_REGEX.exec(text)) !== null) {
        const acct = match[1];
        if (!acct) continue;
        // Skip if it looks like a phone number (10 digits starting with 6-9)
        if (/^[6-9]\d{9}$/.test(acct)) continue;
        // Skip if it looks like a card number (Luhn would be checked by CardDetector)
        if (acct.length === 16) continue;

        acctDetections.push({
          detectorId: this.id,
          category: this.category,
          confidence: acctSignalsHigh.length > 0 ? 'high' : 'medium',
          maskedPreview: maskValue(acct),
          matchCount: 1,
          contextSignals:
            acctSignalsHigh.length > 0 || acctSignalsMed.length > 0
              ? [...acctSignalsHigh, ...acctSignalsMed]
              : ['ifsc-paired'],
        });
      }
    }

    // ── IFSC Detection ──
    // IFSC alone is a public branch code → LOW confidence (badge only, no modal).
    // Upgrade when paired with an account number or account context.
    const ifscContextSignals = matchContextKeywords(context, IFSC_CONTEXT);
    const hasAccountEvidence = acctDetections.length > 0 || hasAccountFieldContext;

    for (const ifsc of ifscMatches) {
      let confidence: DetectionResult['confidence'];
      if (hasAccountEvidence) {
        confidence = ifscContextSignals.length > 0 || acctSignalsHigh.length > 0 ? 'high' : 'medium';
      } else {
        confidence = 'low';
      }

      results.push({
        detectorId: this.id,
        category: this.category,
        confidence,
        maskedPreview: `${ifsc.slice(0, 4).toUpperCase()}0XXXXXX`,
        matchCount: 1,
        contextSignals: [...ifscContextSignals, 'IFSC'],
      });
    }

    results.push(...acctDetections);
    return results;
  }
}
