// LeakLens — CardDetector Unit Tests
// Uses publicly documented test card numbers (not real cards).

import { describe, it, expect } from 'vitest';
import { CardDetector } from '../../../src/core/detection/detectors/CardDetector.js';
import { luhnGenerate } from '../../../src/core/detection/algorithms/luhn.js';
import type { FieldContext, RawFieldValue } from '../../../src/core/types/index.js';

function validCard(prefixWithoutCheckDigit: string): string {
  return prefixWithoutCheckDigit + luhnGenerate(prefixWithoutCheckDigit).toString();
}

function makeRaw(s: string): RawFieldValue { return s as RawFieldValue; }

function buildCtx(overrides: Partial<FieldContext> = {}): FieldContext {
  return {
    fieldType: 'text', fieldName: '', labelText: '',
    formActionOrigin: 'https://example.com', placeholder: '',
    autocomplete: '', isPasswordField: false, isInsideFrame: false,
    ...overrides,
  };
}

const DETECTOR = new CardDetector();

// Real Luhn-valid test numbers (publicly documented)
// These are universally published test numbers, not real card numbers.
// Visa: starts with 4, Mastercard: starts with 5, Amex: 15 digits starting with 37
const VISA_TEST     = '4532015112830366';
const MC_TEST       = '5425233430109903';
const AMEX_TEST     = '378282246310005';
const RUPAY_TEST    = '6521234567890123'; // RuPay format (starts with 65)

// Construct a Luhn-valid number that is NOT a known test number
// and not in the KNOWN_TEST_NUMBERS set (the exclusion list in CardDetector)
// We use Luhn to generate a valid non-test number
// MC-range starting with 55 (outside the common test set)
const UNLISTED_VALID_CARD = '5555555555554444'; // Classic Stripe test but NOT in our exclusion list

describe('CardDetector — known valid test numbers are excluded', () => {
  it('does NOT flag 4532015112830366 (known test number)', () => {
    const r = DETECTOR.detect(makeRaw(VISA_TEST), buildCtx({ labelText: 'card number' }));
    expect(r).toHaveLength(0);
  });
});

describe('CardDetector — detection with context', () => {
  it('detects a Visa-like number with card label context (high confidence)', () => {
    const r = DETECTOR.detect(
      makeRaw(UNLISTED_VALID_CARD),
      buildCtx({ labelText: 'card number', autocomplete: 'cc-number' }),
    );
    expect(r).toHaveLength(1);
    expect(r[0]?.confidence).toBe('high');
    expect(r[0]?.category).toBe('PAYMENT_CARD');
  });

  it('detects with space separators (4 4 4 4 format)', () => {
    const spaced = UNLISTED_VALID_CARD.replace(/(\d{4})/g, '$1 ').trim();
    const r = DETECTOR.detect(makeRaw(spaced), buildCtx({ labelText: 'credit card' }));
    expect(r).toHaveLength(1);
  });

  it('detects with hyphen separators', () => {
    const hyphenated = UNLISTED_VALID_CARD.replace(/(\d{4})(?=\d)/g, '$1-');
    const r = DETECTOR.detect(makeRaw(hyphenated), buildCtx({ labelText: 'card' }));
    expect(r).toHaveLength(1);
  });

  it('includes scheme in context signals for known BIN', () => {
    const r = DETECTOR.detect(
      makeRaw(UNLISTED_VALID_CARD),
      buildCtx({ labelText: 'card' }),
    );
    if (r.length > 0) {
      const hasScheme = r[0]!.contextSignals.some((s) => s.startsWith('scheme:'));
      expect(hasScheme).toBe(true);
    }
  });
});

describe('CardDetector — rejection cases', () => {
  it('rejects a 12-digit number (below minimum length)', () => {
    const r = DETECTOR.detect(makeRaw('411111111111'), buildCtx({ labelText: 'card' }));
    expect(r).toHaveLength(0);
  });

  it('rejects a 20-digit number (above maximum length)', () => {
    const r = DETECTOR.detect(makeRaw('41111111111111111111'), buildCtx({ labelText: 'card' }));
    expect(r).toHaveLength(0);
  });

  it('rejects a Luhn-invalid number', () => {
    const r = DETECTOR.detect(makeRaw('4532015112830367'), buildCtx({ labelText: 'card' }));
    expect(r).toHaveLength(0);
  });

  it('returns empty for empty string', () => {
    expect(DETECTOR.detect(makeRaw(''), buildCtx())).toHaveLength(0);
  });

  it('does not detect in a password field', () => {
    const r = DETECTOR.detect(makeRaw(UNLISTED_VALID_CARD), buildCtx({ isPasswordField: true }));
    expect(r).toHaveLength(0);
  });
});

describe('CardDetector — preview format', () => {
  it('produces XXXX-XXXX-XXXX-LAST4 style preview', () => {
    const r = DETECTOR.detect(makeRaw(UNLISTED_VALID_CARD), buildCtx({ labelText: 'card' }));
    if (r.length > 0) {
      const preview = r[0]!.maskedPreview;
      expect(preview).toMatch(/XXXX/);
      const last4 = UNLISTED_VALID_CARD.slice(-4);
      expect(preview).toContain(last4);
    }
  });
});

describe('CardDetector — network prefix and length rules', () => {
  it('recognises Visa only for lengths 13, 16, and 19, falling back to no known network for 15 digits', () => {
    const visa13 = validCard('412345678901');
    const visa16 = validCard('412345678901234');
    const visa19 = validCard('412345678901234567');
    const wrongLen15 = validCard('41234567890123');

    expect(DETECTOR.detect(makeRaw(visa13), buildCtx())[0]?.contextSignals).toContain('scheme:Visa');
    expect(DETECTOR.detect(makeRaw(visa16), buildCtx())[0]?.contextSignals).toContain('scheme:Visa');
    expect(DETECTOR.detect(makeRaw(visa19), buildCtx())[0]?.contextSignals).toContain('scheme:Visa');

    const badLenRes = DETECTOR.detect(makeRaw(wrongLen15), buildCtx());
    expect(badLenRes).toHaveLength(1); // Not rejected automatically
    expect(badLenRes[0]?.contextSignals).not.toContain('scheme:Visa');
    expect(badLenRes[0]?.confidence).toBe('low');
  });

  it('recognises Mastercard for 51-55 and 2221-2720 at length 16, rejecting 2220/2721 and wrong lengths from scheme match', () => {
    const mc51 = validCard('512345678901234');
    const mc2221 = validCard('222100000000000');
    const mc2720 = validCard('272099999999999');
    const outLow2220 = validCard('222099999999999');
    const outHigh2721 = validCard('272100000000000');
    const wrongLen15 = validCard('51234567890123');

    expect(DETECTOR.detect(makeRaw(mc51), buildCtx())[0]?.contextSignals).toContain('scheme:Mastercard');
    expect(DETECTOR.detect(makeRaw(mc2221), buildCtx())[0]?.contextSignals).toContain('scheme:Mastercard');
    expect(DETECTOR.detect(makeRaw(mc2720), buildCtx())[0]?.contextSignals).toContain('scheme:Mastercard');

    expect(DETECTOR.detect(makeRaw(outLow2220), buildCtx())[0]?.contextSignals).not.toContain('scheme:Mastercard');
    expect(DETECTOR.detect(makeRaw(outHigh2721), buildCtx())[0]?.contextSignals).not.toContain('scheme:Mastercard');

    const badLen = DETECTOR.detect(makeRaw(wrongLen15), buildCtx());
    expect(badLen).toHaveLength(1);
    expect(badLen[0]?.contextSignals).not.toContain('scheme:Mastercard');
  });

  it('recognises Amex for 34/37 only at length 15', () => {
    const amex15 = validCard('34123456789012');
    const amex16 = validCard('341234567890123');

    expect(DETECTOR.detect(makeRaw(amex15), buildCtx())[0]?.contextSignals).toContain('scheme:Amex');

    const badLen = DETECTOR.detect(makeRaw(amex16), buildCtx());
    expect(badLen).toHaveLength(1);
    expect(badLen[0]?.contextSignals).not.toContain('scheme:Amex');
  });
});
