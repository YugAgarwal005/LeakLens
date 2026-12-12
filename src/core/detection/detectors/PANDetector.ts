// LeakLens — PANDetector
// Detects Indian Permanent Account Numbers (PAN) issued by the Income Tax Dept.
//
// PAN format: AAAAA9999A
//   - Characters 1–3: alphabetic series (AAA–ZZZ)
//   - Character 4: taxpayer category [A, B, C, F, G, H, J, L, P, T]
//   - Character 5: first letter of surname / entity name
//   - Characters 6–9: sequential digits 0001–9999 (0000 rejected)
//   - Character 10: alphabetic check character

import type { Detector } from '../Detector.js';
import { matchContextKeywords } from '../Detector.js';
import type { DetectionResult, FieldContext, RawFieldValue } from '../../types/index.js';

/** PAN regex: enforces valid 4th-char category [ABCFGHJLPT] and excludes 0000 */
const PAN_REGEX = /\b([A-Z]{3}[ABCFGHJLPT][A-Z](?!0000)\d{4}[A-Z])\b/g;

const CONTEXT_HIGH = ['pan', 'permanent account', 'income tax', 'pan card', 'pan number', 'pancard'];
const CONTEXT_MEDIUM = ['tax', 'kyc', 'identity', 'id proof', 'id number', 'id no'];
const CONTEXT_ALL = [...CONTEXT_HIGH, ...CONTEXT_MEDIUM];

export class PANDetector implements Detector {
  readonly id = 'pan-v1';
  readonly version = '1.0.0';
  readonly category = 'IDENTITY_GOV_IN' as const;
  readonly regions = ['IN'] as const;
  readonly severityHint = 'high' as const;

  detect(value: RawFieldValue, context: FieldContext): DetectionResult[] {
    if (context.isPasswordField) return [];
    const text = (value as string).toUpperCase();
    const contextSignals = matchContextKeywords(context, CONTEXT_ALL);
    const results: DetectionResult[] = [];

    let match: RegExpExecArray | null;
    PAN_REGEX.lastIndex = 0;

    while ((match = PAN_REGEX.exec(text)) !== null) {
      const pan = match[1];
      if (!pan) continue;

      const confidence: DetectionResult['confidence'] =
        contextSignals.length > 0 ? 'high' : 'medium';

      results.push({
        detectorId: this.id,
        category: this.category,
        confidence,
        maskedPreview: `${pan.slice(0, 5)}XXXX${pan[9] ?? ''}`,
        matchCount: 1,
        contextSignals,
      });
    }

    return results;
  }
}
