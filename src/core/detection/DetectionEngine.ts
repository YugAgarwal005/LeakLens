// LeakLens — DetectionEngine
// Orchestrates the DetectorRegistry + RiskScorer for a single field analysis.
// This is the single entry point used by FieldObserver.

import type {
  RiskAssessment,
  RawFieldValue,
  FieldContext,
  DomainPolicyType,
  DetectionResult,
} from '../types/index.js';
import type { DetectorRegistry } from './DetectorRegistry.js';
import { RiskScorer } from '../risk/RiskScorer.js';

function getPageOrigin(): string {
  return typeof window !== 'undefined' ? window.location.origin : '';
}

export class DetectionEngine {
  private registry: DetectorRegistry;
  private scorer: RiskScorer;

  constructor(registry: DetectorRegistry) {
    this.registry = registry;
    this.scorer = new RiskScorer();
  }

  /**
   * Analyze a single field value and return a risk assessment.
   * The raw value is consumed here and must not be stored or propagated.
   *
   * @param value          Raw field value (branded)
   * @param context        Sanitized field metadata
   * @param domainPolicy   Resolved policy for the page origin
   * @param isSubmitAction True during form submit, false during typing/paste
   */
  analyze(
    value: RawFieldValue,
    context: FieldContext,
    domainPolicy: DomainPolicyType,
    isSubmitAction: boolean,
  ): RiskAssessment {
    const origin = context.formActionOrigin || getPageOrigin();

    // Skip if excluded at the policy level
    if (domainPolicy === 'excluded') {
      return this.emptyAssessment(origin);
    }

    // Skip very short values — no valid sensitive identifier is < 8 chars
    if ((value as string).trim().length < 8) {
      return this.emptyAssessment(origin);
    }

    const detections = this.registry.runAll(value, context);

    if (detections.length === 0) {
      return this.emptyAssessment(origin);
    }

    return this.scorer.score(
      detections,
      context,
      domainPolicy,
      origin,
      isSubmitAction,
    );
  }

  /**
   * Re-score an aggregated list of detections (e.g. merged across fields in a form).
   */
  scoreDetections(
    detections: readonly DetectionResult[],
    context: FieldContext,
    domainPolicy: DomainPolicyType,
    isSubmitAction: boolean,
  ): RiskAssessment {
    const origin = context.formActionOrigin || getPageOrigin();
    if (domainPolicy === 'excluded' || detections.length === 0) {
      return this.emptyAssessment(origin);
    }
    return this.scorer.score(detections, context, domainPolicy, origin, isSubmitAction);
  }

  private emptyAssessment(origin = getPageOrigin()): RiskAssessment {
    return {
      riskLevel: 'none',
      score: 0,
      detections: [],
      destinationOrigin: origin,
      shouldShowBadge: false,
      shouldShowModal: false,
    };
  }
}
