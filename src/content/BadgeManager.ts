// LeakLens — BadgeManager
// Injects and manages a floating warning badge on fields with detected sensitive data.
//
// Key design decisions:
// - Uses a top-level viewport container attached to document.documentElement.
//   This ensures the badge is NEVER clipped by parent containers with `overflow: hidden`,
//   `display: flex`, or fixed heights (critical for Google Search, Amazon, etc.).
// - Uses `pointer-events: none` so the badge never blocks clicks on input controls
//   (clear buttons, send icons, voice search buttons, or focusing the field).
// - Positions dynamically via getBoundingClientRect() relative to viewport and prunes
//   stale badges automatically when fields unmount (critical for SPAs).

import type { RiskAssessment } from '../core/types/index.js';

const BADGE_CLASS = 'leaklens-badge';
const BADGE_CONTAINER_ID = 'leaklens-badge-container';
const BADGE_STYLE_ATTR = 'data-leaklens';
const BADGE_ID_PREFIX = 'leaklens-badge-';

let badgeCounter = 0;

const BADGE_STYLES = `
#leaklens-badge-container {
  position: fixed;
  inset: 0;
  pointer-events: none;
  z-index: 2147483646;
  overflow: visible;
}
.leaklens-badge {
  position: fixed;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: 12px;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.2px;
  line-height: 1.4;
  pointer-events: none;
  z-index: 2147483646;
  opacity: 0;
  transition: opacity 0.18s ease;
  user-select: none;
  white-space: nowrap;
  box-shadow: 0 2px 10px rgba(0, 0, 0, 0.35);
}
.leaklens-badge.visible {
  opacity: 1;
}
.leaklens-badge[data-risk="low"] {
  background: #4338ca !important;
  color: #ffffff !important;
  border: 1px solid #6366f1 !important;
}
.leaklens-badge[data-risk="medium"] {
  background: #b45309 !important;
  color: #ffffff !important;
  border: 1px solid #f59e0b !important;
}
.leaklens-badge[data-risk="high"] {
  background: #b91c1c !important;
  color: #ffffff !important;
  border: 1px solid #ef4444 !important;
}
`;

export class BadgeManager {
  private fieldBadges = new WeakMap<Element, HTMLElement>();
  private activeFields = new Set<Element>();
  private container: HTMLElement | null = null;
  private styleInjected = false;
  private enabled = true;
  private repositionHandler: (() => void) | null = null;

  constructor(enabled = true) {
    this.enabled = enabled;
    this.injectStyles();
    this.attachGlobalRepositionListeners();
  }

  /** Enable or disable inline badge display at runtime. */
  setEnabled(enabled: boolean): void {
    this.enabled = enabled;
    if (!enabled) {
      this.removeAll();
    } else {
      this.attachGlobalRepositionListeners();
    }
  }

  /**
   * Update (or remove) the badge for a given field based on an assessment.
   */
  update(field: Element, assessment: RiskAssessment): void {
    if (!this.enabled || !assessment.shouldShowBadge) {
      this.removeBadge(field);
      return;
    }
    this.showBadge(field, assessment);
  }

  /** Remove badges belonging to fields that were unmounted from the DOM (SPAs). */
  pruneDisconnected(): void {
    for (const field of Array.from(this.activeFields)) {
      if (!field.isConnected) {
        this.removeBadge(field);
      } else {
        const badge = this.fieldBadges.get(field);
        if (badge && badge.isConnected) {
          this.positionBadge(field, badge);
        }
      }
    }
  }

  /** Remove all badges (called when extension or badges are disabled). */
  removeAll(): void {
    this.activeFields.forEach((field) => {
      const badge = this.fieldBadges.get(field);
      badge?.remove();
      this.fieldBadges.delete(field);
    });
    this.activeFields.clear();
    document.getElementById(BADGE_CONTAINER_ID)?.remove();
    this.container = null;
  }

  /** Clean up all listeners and DOM nodes (called on teardown). */
  destroy(): void {
    this.removeAll();
    if (this.repositionHandler && typeof window !== 'undefined') {
      window.removeEventListener('scroll', this.repositionHandler, { capture: true });
      window.removeEventListener('resize', this.repositionHandler);
      this.repositionHandler = null;
    }
  }

  // ---------------------------------------------------------------------------
  // Private
  // ---------------------------------------------------------------------------

  private getContainer(): HTMLElement {
    if (this.container && this.container.isConnected) {
      return this.container;
    }
    let el = document.getElementById(BADGE_CONTAINER_ID);
    if (!el) {
      el = document.createElement('div');
      el.id = BADGE_CONTAINER_ID;
      (document.body || document.documentElement).appendChild(el);
    }
    this.container = el;
    return el;
  }

  private showBadge(field: Element, assessment: RiskAssessment): void {
    if (!field.isConnected) return;
    let badge = this.fieldBadges.get(field);

    if (!badge || !badge.isConnected) {
      badge = this.createBadge();
      this.fieldBadges.set(field, badge);
      this.activeFields.add(field);
      this.getContainer().appendChild(badge);
    }

    const riskLevel = assessment.riskLevel === 'none' ? 'medium' : assessment.riskLevel;
    badge.setAttribute('data-risk', riskLevel);
    badge.textContent = this.badgeLabel(assessment);

    this.positionBadge(field, badge);
    badge.classList.add('visible');
  }

  private removeBadge(field: Element): void {
    const badge = this.fieldBadges.get(field);
    this.fieldBadges.delete(field);
    this.activeFields.delete(field);
    if (badge) {
      badge.classList.remove('visible');
      setTimeout(() => badge.remove(), 200);
    }
  }

  private positionBadge(field: Element, badge: HTMLElement): void {
    if (!field.isConnected) {
      this.removeBadge(field);
      return;
    }

    const rect = field.getBoundingClientRect();
    const isOffscreen =
      (rect.width === 0 && rect.height === 0) ||
      rect.bottom < 0 ||
      rect.top > window.innerHeight ||
      rect.right < 0 ||
      rect.left > window.innerWidth;

    if (isOffscreen) {
      badge.style.display = 'none';
      return;
    }

    badge.style.display = 'inline-flex';
    const isMultiline = rect.height > 50;

    if (isMultiline) {
      badge.style.top = `${rect.top + 8}px`;
      badge.style.left = `${rect.right - 10}px`;
      badge.style.transform = 'translate(-100%, 0)';
    } else {
      badge.style.top = `${rect.top + rect.height / 2}px`;
      badge.style.left = `${rect.right - 10}px`;
      badge.style.transform = 'translate(-100%, -50%)';
    }
  }

  private createBadge(): HTMLElement {
    const badge = document.createElement('span');
    badge.className = BADGE_CLASS;
    badge.id = `${BADGE_ID_PREFIX}${badgeCounter++}`;
    badge.setAttribute('role', 'status');
    badge.setAttribute('aria-live', 'polite');
    return badge;
  }

  private badgeLabel(assessment: RiskAssessment): string {
    const first = assessment.detections[0];
    if (!first) return '🛡 ⚠ Sensitive Data';

    let base: string;
    switch (first.category) {
      case 'IDENTITY_GOV_IN':
        base =
          first.detectorId === 'aadhaar-v1'
            ? '🛡 ⚠ Aadhaar'
            : first.detectorId === 'pan-v1'
            ? '🛡 ⚠ PAN Card'
            : '🛡 ⚠ Gov ID';
        break;
      case 'PAYMENT_CARD':
        base = '🛡 ⚠ Payment Card';
        break;
      case 'PAYMENT_UPI':
        base = '🛡 ⚠ UPI ID';
        break;
      case 'PAYMENT_BANK':
        base = '🛡 ⚠ Bank Account';
        break;
      case 'AUTH_SECRET':
        base = first.detectorId === 'password-heuristic-v1' ? '🛡 ⚠ Secret' : '🛡 ⚠ API Secret';
        break;
      case 'PERSONAL_CONTACT':
        base = '🛡 • Contact Info';
        break;
      case 'CUSTOM':
        base = '🛡 ⚠ Sensitive Rule';
        break;
    }

    const extra = assessment.detections.length - 1;
    return extra > 0 ? `${base} +${extra}` : base;
  }

  private attachGlobalRepositionListeners(): void {
    if (this.repositionHandler || typeof window === 'undefined') return;

    this.repositionHandler = () => {
      this.pruneDisconnected();
    };

    window.addEventListener('scroll', this.repositionHandler, { passive: true, capture: true });
    window.addEventListener('resize', this.repositionHandler, { passive: true });
  }

  private injectStyles(): void {
    if (this.styleInjected || typeof document === 'undefined') return;
    const existing = document.querySelector(`style[${BADGE_STYLE_ATTR}="badge-styles"]`);
    if (existing) {
      this.styleInjected = true;
      return;
    }
    const style = document.createElement('style');
    style.setAttribute(BADGE_STYLE_ATTR, 'badge-styles');
    style.textContent = BADGE_STYLES;
    (document.head ?? document.documentElement).appendChild(style);
    this.styleInjected = true;
  }
}
