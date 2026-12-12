// LeakLens — Detector Interface
// All detectors implement this interface. The DetectorRegistry discovers and
// runs them. No detector may retain or log raw field values.

import type {
  DataCategory,
  Region,
  SeverityHint,
  DetectionResult,
  FieldContext,
  RawFieldValue,
} from '../types/index.js';

// ---------------------------------------------------------------------------
// Core detector interface
// ---------------------------------------------------------------------------

export interface Detector {
  /** Unique, stable identifier for this detector (e.g. "aadhaar-v1") */
  readonly id: string;
  /** Semver string */
  readonly version: string;
  /** Broad data category this detector targets */
  readonly category: DataCategory;
  /** Geographic regions where this detector is relevant */
  readonly regions: readonly Region[];
  /** Suggested severity when this detector fires at HIGH confidence */
  readonly severityHint: SeverityHint;

  /**
   * Analyse a raw field value and return any detections.
   *
   * IMPORTANT: This function receives the raw field value as RawFieldValue.
   * - It MUST NOT store the value beyond this call.
   * - It MUST NOT log the value.
   * - It MUST NOT include the value in DetectionResult — only masked previews.
   *
   * @param value  The raw field value (branded — cannot be stored/sent accidentally)
   * @param context Sanitized field metadata (no raw value inside)
   * @returns Array of detection results (possibly empty)
   */
  detect(_value: RawFieldValue, _context: FieldContext): DetectionResult[];
}

// ---------------------------------------------------------------------------
// Masking utility — used by all detectors to produce safe previews
// ---------------------------------------------------------------------------

/**
 * Produce a masked preview of a matched string.
 * Shows at most 4 leading + 4 trailing characters, with Xs in between.
 * For values shorter than 8 characters, shows only the category name.
 *
 * @param matched  The matched portion of the raw value (NOT the full value)
 * @param minLen   Minimum length to show any preview (default 8)
 * @returns A safe preview string — never more than 8 real characters exposed
 */
export function maskValue(matched: string, minLen = 8): string {
  if (matched.length < minLen) {
    return '•••••••••';
  }
  const lead = matched.slice(0, 4);
  const tail = matched.slice(-4);
  const middle = 'X'.repeat(Math.max(2, matched.length - 8));
  return `${lead}${middle}${tail}`;
}

// ---------------------------------------------------------------------------
// Shared whole-word context matcher — used by all detectors
// ---------------------------------------------------------------------------

/**
 * Splits camelCase, underscores, and hyphens into space-separated words and
 * lowercases the result. Callers that lowercase raw metadata (such as
 * FieldObserver.buildContext) must run this BEFORE lowercasing so camelCase
 * boundaries (e.g. "panNumber" -> "pan number") are preserved.
 */
export function normalizeContextText(text: string): string {
  return text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function isAlphaNumChar(ch: string | undefined): boolean {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 97 && c <= 122) || (c >= 65 && c <= 90);
}

/**
 * Checks whether a normalized keyword appears as a whole word (bounded by
 * non-alphanumeric characters or string boundaries) inside normalizedText.
 */
export function containsWholeWord(normalizedText: string, normalizedKeyword: string): boolean {
  if (!normalizedKeyword) return false;
  let idx = 0;
  while ((idx = normalizedText.indexOf(normalizedKeyword, idx)) !== -1) {
    const before = idx > 0 ? normalizedText[idx - 1] : undefined;
    const afterIdx = idx + normalizedKeyword.length;
    const after = afterIdx < normalizedText.length ? normalizedText[afterIdx] : undefined;
    if (!isAlphaNumChar(before) && !isAlphaNumChar(after)) {
      return true;
    }
    idx += 1;
  }
  return false;
}

/**
 * Returns every keyword from `keywords` that appears as a whole word inside
 * the normalized `FieldContext` (or raw text string).
 */
export function matchContextKeywords(
  source: FieldContext | string,
  keywords: readonly string[],
  includeAutocomplete = true,
): string[] {
  const rawSource =
    typeof source === 'string'
      ? source
      : [
          source.labelText,
          source.placeholder,
          source.fieldName,
          ...(includeAutocomplete ? [source.autocomplete] : []),
        ].join(' ');

  const normalized = normalizeContextText(rawSource);
  if (!normalized) return [];

  const matched: string[] = [];
  for (const kw of keywords) {
    const normKw = normalizeContextText(kw);
    if (normKw && containsWholeWord(normalized, normKw)) {
      matched.push(kw);
    }
  }
  return matched;
}
