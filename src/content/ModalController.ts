// LeakLens — ModalController
// Shows a blocking warning modal using an isolated Shadow DOM container.
//
// Key security & UX properties:
// - Immune to host-page CSP (Content-Security-Policy: frame-src) that blocks
//   extension iframes on sites like ChatGPT, GitHub, and banking portals.
// - Uses only extension-controlled DOM APIs (createElement + textContent) — NO innerHTML.
// - Scoped Shadow DOM CSS prevents host page styles from leaking in or out.
// - Accessible: Escape to dismiss, Tab focus-trapping, focus restoration on cancel.

import type { RiskAssessment, DataCategory } from '../core/types/index.js';

const MODAL_Z_INDEX = 2_147_483_647; // Maximum browser z-index
const MODAL_TIMEOUT_MS = 5 * 60 * 1000; // 5-minute safety timeout

const CATEGORY_META: Record<DataCategory, { label: string; icon: string }> = {
  IDENTITY_GOV_IN:  { label: 'Government ID (Aadhaar / PAN)', icon: '🪪' },
  PAYMENT_CARD:     { label: 'Payment Card',                  icon: '💳' },
  PAYMENT_UPI:      { label: 'UPI ID',                        icon: '📱' },
  PAYMENT_BANK:     { label: 'Bank Account / IFSC',           icon: '🏦' },
  PERSONAL_CONTACT: { label: 'Contact Information',           icon: '📧' },
  AUTH_SECRET:      { label: 'Password / API Key Secret',     icon: '🔑' },
  CUSTOM:           { label: 'Custom Security Rule',          icon: '⚙️' },
};

function createEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

function buildModalStyles(riskColor: string): string {
  return `
    *, *::before, *::after {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    @keyframes fadeIn {
      from { opacity: 0; }
      to { opacity: 1; }
    }

    @keyframes slideUp {
      from { opacity: 0; transform: translateY(12px) scale(0.98); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }

    .backdrop {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.72);
      backdrop-filter: blur(5px);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
      animation: fadeIn 0.18s ease-out;
    }

    .dialog {
      background: #0f0f18;
      border: 1px solid #2a2a40;
      border-top: 4px solid ${riskColor};
      border-radius: 16px;
      width: 100%;
      max-width: 440px;
      color: #e5e7eb;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
      box-shadow: 0 24px 70px rgba(0, 0, 0, 0.85);
      overflow: hidden;
      position: relative;
      animation: slideUp 0.22s cubic-bezier(0.16, 1, 0.3, 1);
    }

    .header {
      padding: 20px 20px 14px;
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      border-bottom: 1px solid #1f1f30;
      background: linear-gradient(180deg, ${riskColor}14 0%, transparent 100%);
    }

    .header-content {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .header-icon {
      font-size: 26px;
      line-height: 1;
    }

    .title {
      font-size: 16px;
      font-weight: 700;
      color: #ffffff;
      line-height: 1.25;
    }

    .risk-badge {
      display: inline-block;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      color: ${riskColor};
      margin-top: 4px;
    }

    .close-btn {
      background: #1a1a28;
      border: 1px solid #2e2e45;
      color: #9ca3af;
      width: 28px;
      height: 28px;
      border-radius: 8px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 18px;
      cursor: pointer;
      transition: all 0.15s;
      line-height: 1;
    }

    .close-btn:hover, .close-btn:focus-visible {
      background: #2a2a3e;
      color: #ffffff;
      outline: 2px solid #7c6af7;
      outline-offset: 2px;
    }

    .body {
      padding: 16px 20px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .destination-bar {
      background: #151522;
      border: 1px solid #242438;
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 12px;
      display: flex;
      align-items: center;
      gap: 6px;
      color: #9ca3af;
    }

    .destination-bar strong {
      color: #e5e7eb;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .detections-title {
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.6px;
      color: #6b7280;
      margin-top: 4px;
    }

    .detections-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
      max-height: 210px;
      overflow-y: auto;
    }

    .detection-row {
      background: #151522;
      border: 1px solid #242438;
      border-radius: 10px;
      padding: 10px 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .detection-label {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 13px;
      font-weight: 600;
      color: #f3f4f6;
      min-width: 0;
    }

    .detection-icon {
      font-size: 16px;
      flex-shrink: 0;
    }

    .detection-preview {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      color: #c7d2fe;
      background: rgba(49, 46, 129, 0.25);
      border: 1px solid rgba(67, 56, 202, 0.4);
      padding: 3px 8px;
      border-radius: 6px;
      letter-spacing: 0.5px;
      max-width: 170px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      flex-shrink: 0;
    }

    .privacy-guarantee {
      font-size: 11px;
      color: #6b7280;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding-top: 2px;
    }

    .footer {
      padding: 14px 20px 20px;
      display: flex;
      flex-direction: column;
      gap: 8px;
      border-top: 1px solid #1f1f30;
      background: #12121e;
    }

    .btn-cancel {
      background: #7c6af7;
      color: #ffffff;
      border: none;
      padding: 11px 16px;
      border-radius: 10px;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
      transition: all 0.15s;
      box-shadow: 0 4px 16px rgba(124, 106, 247, 0.35);
    }

    .btn-cancel:hover, .btn-cancel:focus-visible {
      background: #9081f9;
      transform: translateY(-1px);
      outline: 2px solid #c4b5fd;
      outline-offset: 2px;
    }

    .btn-proceed {
      background: transparent;
      color: #9ca3af;
      border: 1px solid #2e2e45;
      padding: 9px 16px;
      border-radius: 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s;
    }

    .btn-proceed:hover, .btn-proceed:focus-visible {
      background: rgba(239, 68, 68, 0.1);
      color: #ef4444;
      border-color: rgba(239, 68, 68, 0.3);
      outline: 2px solid rgba(239, 68, 68, 0.5);
      outline-offset: 2px;
    }
  `;
}

export class ModalController {
  private hostElement: HTMLElement | null = null;
  private shadowRootRef: ShadowRoot | null = null;
  private currentResolve: ((_decision: 'proceed' | 'cancel') => void) | null = null;
  private keydownListener: ((_e: KeyboardEvent) => void) | null = null;
  private timeoutId: ReturnType<typeof setTimeout> | null = null;
  private previouslyFocused: HTMLElement | null = null;

  /** Whether a warning modal is currently visible. */
  get isOpen(): boolean {
    return this.hostElement !== null && this.hostElement.isConnected;
  }

  /**
   * Returns the closed ShadowRoot instance for extension/test inspection inside
   * the isolated world. Never exposed on DOM elements (`hostElement.shadowRoot === null`).
   */
  getContentRoot(): ShadowRoot | null {
    return this.isOpen ? this.shadowRootRef : null;
  }

  /**
   * Show the warning modal and wait for the user's decision.
   * Resolves with 'proceed' if user accepted, or 'cancel' to stay on page.
   */
  async show(assessment: RiskAssessment): Promise<'proceed' | 'cancel'> {
    this.dismiss('cancel');

    return new Promise<'proceed' | 'cancel'>((resolve) => {
      this.currentResolve = resolve;
      this.renderModal(assessment);

      // Auto-cancel after timeout — cleared in cleanup() so old timers never kill new modals
      this.timeoutId = setTimeout(() => {
        if (this.currentResolve) {
          this.dismiss('cancel');
        }
      }, MODAL_TIMEOUT_MS);
    });
  }

  /** Dismiss the modal with a given decision */
  dismiss(decision: 'proceed' | 'cancel'): void {
    const resolve = this.currentResolve;
    this.currentResolve = null;
    const prevFocus = this.previouslyFocused;
    this.previouslyFocused = null;
    this.cleanup();

    if (decision === 'cancel' && prevFocus && prevFocus.isConnected) {
      try {
        prevFocus.focus();
      } catch {
        // Ignore if element is no longer focusable
      }
    }

    if (resolve) {
      resolve(decision);
    }
  }

  // ---------------------------------------------------------------------------
  // Private — DOM rendering via Shadow Root (strictly no innerHTML)
  // ---------------------------------------------------------------------------

  private renderModal(assessment: RiskAssessment): void {
    // Remove any stale modal left by a reloaded extension context
    document.getElementById('leaklens-modal-host')?.remove();

    this.previouslyFocused =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;

    const host = createEl('div');
    host.id = 'leaklens-modal-host';
    host.style.position = 'fixed';
    host.style.zIndex = String(MODAL_Z_INDEX);
    host.style.inset = '0';
    host.style.pointerEvents = 'auto';

    const shadow = host.attachShadow({ mode: 'closed' });
    this.hostElement = host;
    this.shadowRootRef = shadow;

    const riskColor =
      assessment.riskLevel === 'high'
        ? '#ef4444'
        : assessment.riskLevel === 'medium'
        ? '#f59e0b'
        : '#6366f1';

    const riskTitle =
      assessment.riskLevel === 'high'
        ? 'HIGH RISK — Sensitive Data Detected'
        : assessment.riskLevel === 'medium'
        ? 'MEDIUM RISK — Sensitive Data Detected'
        : 'LOW RISK — Potential Disclosure';

    const styleEl = createEl('style');
    styleEl.textContent = buildModalStyles(riskColor);
    shadow.appendChild(styleEl);

    const backdrop = createEl('div', 'backdrop');
    backdrop.id = 'leaklens-backdrop';

    const dialog = createEl('div', 'dialog');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-labelledby', 'leaklens-title');

    // Header
    const header = createEl('div', 'header');
    const headerContent = createEl('div', 'header-content');
    const headerIcon = createEl('span', 'header-icon', '🛡');
    headerIcon.setAttribute('aria-hidden', 'true');

    const titleWrap = createEl('div');
    const titleEl = createEl('div', 'title', 'Sensitive Data Detected');
    titleEl.id = 'leaklens-title';
    const riskBadge = createEl('div', 'risk-badge', riskTitle);
    titleWrap.append(titleEl, riskBadge);
    headerContent.append(headerIcon, titleWrap);

    const closeBtn = createEl('button', 'close-btn', '×');
    closeBtn.id = 'leaklens-close';
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', 'Close');
    header.append(headerContent, closeBtn);

    // Body
    const body = createEl('div', 'body');

    const destBar = createEl('div', 'destination-bar');
    const destLabel = createEl('span', undefined, 'Submitting to:');
    const originText =
      assessment.destinationOrigin || (typeof window !== 'undefined' ? window.location.origin : '');
    const destOrigin = createEl('strong', undefined, originText);
    destBar.append(destLabel, destOrigin);

    const detTitle = createEl('div', 'detections-title', 'Detected Items');
    const detList = createEl('div', 'detections-list');

    for (const d of assessment.detections) {
      const meta = CATEGORY_META[d.category] ?? { label: 'Sensitive Data', icon: '⚠' };
      const row = createEl('div', 'detection-row');
      const labelWrap = createEl('div', 'detection-label');
      const iconSpan = createEl('span', 'detection-icon', meta.icon);
      iconSpan.setAttribute('aria-hidden', 'true');
      const textSpan = createEl('span', undefined, meta.label);
      labelWrap.append(iconSpan, textSpan);

      const preview = createEl('div', 'detection-preview', d.maskedPreview);
      row.append(labelWrap, preview);
      detList.appendChild(row);
    }

    const privacy = createEl(
      'div',
      'privacy-guarantee',
      '🔒 All detection is 100% local. Your data was not sent anywhere.',
    );

    body.append(destBar, detTitle, detList, privacy);

    // Footer
    const footer = createEl('div', 'footer');
    const cancelBtn = createEl('button', 'btn-cancel', '← Go back and review');
    cancelBtn.id = 'leaklens-btn-cancel';
    cancelBtn.type = 'button';

    const proceedBtn = createEl('button', 'btn-proceed', 'I understand, submit anyway');
    proceedBtn.id = 'leaklens-btn-proceed';
    proceedBtn.type = 'button';

    footer.append(cancelBtn, proceedBtn);
    dialog.append(header, body, footer);
    backdrop.appendChild(dialog);
    shadow.appendChild(backdrop);

    document.documentElement.appendChild(host);

    // Button & backdrop handlers
    cancelBtn.addEventListener('click', () => this.dismiss('cancel'));
    closeBtn.addEventListener('click', () => this.dismiss('cancel'));
    proceedBtn.addEventListener('click', () => this.dismiss('proceed'));
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) {
        this.dismiss('cancel');
      }
    });

    // Focus trap + Escape handling
    const focusables = [closeBtn, cancelBtn, proceedBtn];
    cancelBtn.focus();

    this.keydownListener = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        this.dismiss('cancel');
        return;
      }

      if (e.key === 'Tab') {
        const active = shadow.activeElement as HTMLElement | null;
        const currentIdx = active ? focusables.indexOf(active as HTMLButtonElement) : -1;
        e.preventDefault();
        if (e.shiftKey) {
          const prevIdx = currentIdx <= 0 ? focusables.length - 1 : currentIdx - 1;
          focusables[prevIdx]?.focus();
        } else {
          const nextIdx = currentIdx >= focusables.length - 1 ? 0 : currentIdx + 1;
          focusables[nextIdx]?.focus();
        }
      }
    };
    window.addEventListener('keydown', this.keydownListener, { capture: true });
  }

  private cleanup(): void {
    if (this.timeoutId !== null) {
      clearTimeout(this.timeoutId);
      this.timeoutId = null;
    }
    if (this.keydownListener) {
      window.removeEventListener('keydown', this.keydownListener, { capture: true });
      this.keydownListener = null;
    }
    if (this.hostElement) {
      this.hostElement.remove();
      this.hostElement = null;
    }
    this.shadowRootRef = null;
  }
}
