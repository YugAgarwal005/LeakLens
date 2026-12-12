// LeakLens — CustomRuleDetector
// Interprets a declarative CustomDetectorRule config object at runtime and
// presents itself as a standard Detector. This is what allows users to add
// their own patterns through the options page without any code execution.
//
// Security properties:
// 1. The regex is compiled once at construction time and reused.
// 2. Only 'i' and 'm' flags are allowed — 'g' is managed internally.
// 3. Optional Luhn validation is applied via the shared algorithm module.
// 4. Pattern length is capped at MAX_CUSTOM_PATTERN_LENGTH (500 chars) and
//    empty-match patterns are rejected as input guards (note: length caps
//    alone do not prevent catastrophic backtracking on ambiguous quantifiers).
// 5. Construction throws if the pattern is invalid — the caller must catch.

import type { Detector } from '../Detector.js';
import { maskValue, matchContextKeywords } from '../Detector.js';
import { luhnValidate } from '../algorithms/luhn.js';
import { MAX_CUSTOM_PATTERN_LENGTH } from '../../storage/schema.js';
import type {
  DetectionResult,
  FieldContext,
  RawFieldValue,
  CustomDetectorRule,
  Region,
} from '../../types/index.js';

const ALLOWED_FLAGS = /^[im]*$/;

export class CustomRuleDetector implements Detector {
  readonly id: string;
  readonly version = '1.0.0';
  readonly category: CustomDetectorRule['category'];
  readonly regions: readonly Region[];
  readonly severityHint: CustomDetectorRule['severity'];

  private readonly regex: RegExp;
  private readonly rule: CustomDetectorRule;

  constructor(rule: CustomDetectorRule) {
    if (rule.pattern.length > MAX_CUSTOM_PATTERN_LENGTH) {
      throw new Error(`Custom rule "${rule.name}": pattern exceeds max length of ${MAX_CUSTOM_PATTERN_LENGTH}`);
    }
    if (!ALLOWED_FLAGS.test(rule.flags)) {
      throw new Error(`Custom rule "${rule.name}": only flags 'i' and 'm' are allowed`);
    }

    // Always add 'g' internally for exec loop — never expose to user input
    // eslint-disable-next-line security/detect-non-literal-regexp -- User rule pattern is length-capped and validated via SafeRegexPatternSchema
    this.regex = new RegExp(rule.pattern, rule.flags + 'g');
    this.rule = rule;
    this.id = rule.id;
    this.category = rule.category;
    this.regions = [rule.region];
    this.severityHint = rule.severity;
  }

  detect(value: RawFieldValue, context: FieldContext): DetectionResult[] {
    if (context.isPasswordField && this.category !== 'AUTH_SECRET') return [];
    const text = value as string;

    const results: DetectionResult[] = [];
    this.regex.lastIndex = 0;

    let match: RegExpExecArray | null;
    let count = 0;

    while ((match = this.regex.exec(text)) !== null) {
      const raw = match[1] ?? match[0]; // Prefer capture group 1 if present
      if (!raw) continue;

      // Optional Luhn validation
      if (this.rule.luhnValidate) {
        const digits = raw.replace(/\D/g, '');
        if (!luhnValidate(digits)) continue;
      }

      // Context-driven confidence
      const contextSignals = matchContextKeywords(context, this.rule.requireContext);
      let confidence: DetectionResult['confidence'];
      if (contextSignals.length > 0) {
        confidence = 'high';
      } else if (this.rule.requireContext.length > 0) {
        // Rule requires context but none found — suppress at low confidence
        confidence = 'low';
      } else {
        confidence = 'medium';
      }

      count++;
      results.push({
        detectorId: this.id,
        category: this.category,
        confidence,
        maskedPreview: maskValue(raw),
        matchCount: 1,
        contextSignals: contextSignals.length > 0 ? contextSignals : [`rule:${this.rule.name}`],
      });

      // Prevent runaway on pathological inputs
      if (count >= 10) break;
    }

    // Collapse multiple matches into a single result with a count
    const first = results[0];
    if (results.length > 1 && first) {
      return [{
        ...first,
        matchCount: results.length,
        maskedPreview: `${first.maskedPreview} +${results.length - 1} more`,
      }];
    }

    return results;
  }
}

/**
 * Safe factory: attempts to construct a CustomRuleDetector and returns null
 * if the rule's pattern is invalid. Prevents a bad rule from crashing the
 * entire registry.
 */
export function tryCreateCustomDetector(rule: CustomDetectorRule): CustomRuleDetector | null {
  try {
    return new CustomRuleDetector(rule);
  } catch (err) {
    console.warn(`[LeakLens] Skipping custom rule "${rule.name}":`, err);
    return null;
  }
}
