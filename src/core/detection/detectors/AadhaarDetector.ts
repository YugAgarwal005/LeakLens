// LeakLens — AadhaarDetector
// Detects 12-digit Aadhaar numbers using format matching and Verhoeff checksum.
//
// Key design decisions:
// - Regex finds candidates (12 consecutive digits, with optional separators).
// - Verhoeff validates the checksum — dramatically reduces false positives.
// - Context signals from label/placeholder boost or reduce confidence.
// - The first digit of a valid Aadhaar must be 2–9 (UIDAI specification).

import type { Detector } from '../Detector.js';
import { maskValue, matchContextKeywords } from '../Detector.js';
import type { DetectionResult, FieldContext, RawFieldValue } from '../../types/index.js';
import { verhoeffValidate } from '../algorithms/verhoeff.js';
import { luhnValidate } from '../algorithms/luhn.js';

/** Matches 12-digit Aadhaar candidates (starting with 2-9) on word boundaries */
const AADHAAR_REGEX = /\b([2-9]\d{3}[ \t-]?\d{4}[ \t-]?\d{4})\b/g;

/** Preceding date/decimal separator guard for typo-level (non-checksum) candidates */
const PRECEDING_DATE_OR_DECIMAL = /^\d[/.]/;

/**
 * Matches standalone 16-digit card-like spans (excluding sequences attached to
 * date/decimal slashes or dots such as "12/03/2001 2345 6789 0124").
 */
const CARD_16_SPAN_REGEX =
  /(?<!\d[ \t/.-])\b(\d{4}[ \t-]?\d{4}[ \t-]?\d{4}[ \t-]?\d{4})\b(?![ \t/.-]\d)/g;

function findLuhnValid16CardSpans(text: string): Array<readonly [number, number]> {
  if (text.length < 16) return [];
  const spans: Array<readonly [number, number]> = [];
  CARD_16_SPAN_REGEX.lastIndex = 0;
  let cardMatch: RegExpExecArray | null;
  while ((cardMatch = CARD_16_SPAN_REGEX.exec(text)) !== null) {
    const rawCard = cardMatch[1];
    if (!rawCard) continue;
    const cardDigits = rawCard.replace(/[ \t-]/g, '');
    if (cardDigits.length === 16 && luhnValidate(cardDigits)) {
      spans.push([cardMatch.index, cardMatch.index + rawCard.length]);
    }
  }
  return spans;
}

/** First digit must be 2–9 per UIDAI specification */
const VALID_FIRST_DIGIT = /^[2-9]/;

/** Reject trivial all-identical digits (e.g. 222222222222) */
const ALL_SAME_DIGIT = /^(\d)\1{11}$/;

/** Context signals that increase confidence */
const CONTEXT_SIGNALS_HIGH = [
  'aadhaar', 'aadhar', 'uid', 'unique id', 'unique identification',
  'uidai', 'enrollment', 'enrolment',
];

/** Context signals that provide some confidence */
const CONTEXT_SIGNALS_MEDIUM = [
  'identity', 'id number', 'id no', 'government id', 'govt id', 'kyc',
];

export class AadhaarDetector implements Detector {
  readonly id = 'aadhaar-v1';
  readonly version = '1.0.0';
  readonly category = 'IDENTITY_GOV_IN' as const;
  readonly regions = ['IN'] as const;
  readonly severityHint = 'high' as const;

  detect(value: RawFieldValue, context: FieldContext): DetectionResult[] {
    // Skip password fields — Aadhaar in a password field is a credentials issue
    if (context.isPasswordField) return [];

    const results: DetectionResult[] = [];
    const text = value as string;
    const contextSignals = matchContextKeywords(context, [
      ...CONTEXT_SIGNALS_HIGH,
      ...CONTEXT_SIGNALS_MEDIUM,
    ]);

    interface Candidate {
      start: number;
      end: number;
      digits: string;
      checksumValid: boolean;
      confidence: DetectionResult['confidence'];
    }

    // Collect all valid/typo candidates using single-step advance so an invalid
    // preceding 4-digit group (e.g. "2001 2345 6789" in "DOB 12/03/2001 2345 6789 0124")
    // does not swallow the valid Aadhaar right after it.
    const luhnCardSpans = findLuhnValid16CardSpans(text);
    const candidates: Candidate[] = [];
    let match: RegExpExecArray | null;
    AADHAAR_REGEX.lastIndex = 0;

    while ((match = AADHAAR_REGEX.exec(text)) !== null) {
      const raw = match[1];
      const matchStart = match.index;
      // Advance by 1 char so overlapping 4-digit groups remain inspectable
      AADHAAR_REGEX.lastIndex = matchStart + 1;
      if (!raw) continue;

      const matchEnd = matchStart + raw.length;
      if (luhnCardSpans.some(([start, end]) => matchStart >= start && matchEnd <= end)) {
        continue;
      }

      // Strip separators to get pure digits
      const digits = raw.replace(/[ \t-]/g, '');
      if (digits.length !== 12) continue;
      if (ALL_SAME_DIGIT.test(digits)) continue;
      if (!VALID_FIRST_DIGIT.test(digits)) continue;

      const checksumValid = verhoeffValidate(digits);

      let confidence: DetectionResult['confidence'];
      if (checksumValid && contextSignals.length > 0) {
        confidence = 'high';
      } else if (checksumValid) {
        confidence = 'medium';
      } else if (
        contextSignals.length > 0 &&
        !(matchStart >= 2 && PRECEDING_DATE_OR_DECIMAL.test(text.slice(matchStart - 2, matchStart)))
      ) {
        // Context suggests Aadhaar but checksum is wrong — could be typo
        confidence = 'low';
      } else {
        continue;
      }

      candidates.push({ start: matchStart, end: matchEnd, digits, checksumValid, confidence });
    }

    // Resolve overlaps: prefer Verhoeff-valid matches over invalid-checksum typos, then left-to-right
    const sorted = [...candidates].sort((a, b) => {
      if (a.checksumValid !== b.checksumValid) return a.checksumValid ? -1 : 1;
      return a.start - b.start;
    });

    const accepted: Candidate[] = [];
    for (const c of sorted) {
      const overlapsAccepted = accepted.some((k) => c.start < k.end && c.end > k.start);
      if (!overlapsAccepted) {
        accepted.push(c);
      }
    }

    accepted.sort((a, b) => a.start - b.start);
    for (const c of accepted) {
      results.push({
        detectorId: this.id,
        category: this.category,
        confidence: c.confidence,
        maskedPreview: maskValue(c.digits),
        matchCount: 1,
        contextSignals,
      });
    }

    return results;
  }
}
