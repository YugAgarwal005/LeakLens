// LeakLens — FieldObserver
// Attaches delegated capture-phase event listeners to editable fields and
// drives the two-phase detection pipeline.
//
// Security & UX invariants:
// - Raw field values are cast to RawFieldValue only when calling DetectionEngine.
//   They are NEVER retained on FieldObserver instances or sent in messages.
// - Never calls preventDefault() or stopImmediatePropagation() unless a modal
//   actually needs to block a submission (non-sensitive & approved actions pass
//   100% natively to React/Vue/Angular/HTML forms).
// - Supports inputs, textareas, contenteditable hosts (ProseMirror, Quill, etc.),
//   dynamically mounted SPAs, and open Shadow DOM fields via composedPath().

import type {
  FieldContext,
  DomainPolicyType,
  RiskAssessment,
  DetectionResult,
  DataCategory,
} from '../core/types/index.js';
import { asRawFieldValue } from '../core/types/index.js';
import type { DetectionEngine } from '../core/detection/DetectionEngine.js';
import type { BadgeManager } from './BadgeManager.js';
import type { ModalController } from './ModalController.js';

type EditableElement = HTMLInputElement | HTMLTextAreaElement | HTMLElement;

const APPROVAL_TTL_MS = 5 * 60 * 1000;

const NON_TEXT_INPUT_TYPES = new Set([
  'hidden',
  'submit',
  'button',
  'reset',
  'image',
  'checkbox',
  'radio',
  'file',
  'range',
  'color',
  'date',
  'datetime-local',
  'month',
  'time',
  'week',
]);

const EDITABLE_FIELD_SELECTOR =
  'input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="reset"]):not([type="image"]):not([type="checkbox"]):not([type="radio"]):not([type="file"]), textarea, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"]';

const SUBMIT_HINT_KEYWORDS = [
  'search',
  'query',
  'prompt',
  'chatgpt',
  'copilot',
  'ask anything',
  'send a message',
  'type a message',
  'message ',
  'chat',
];

const MULTILINE_EDITOR_KEYWORDS = [
  'feedback',
  'comment',
  'description',
  'email body',
  'message body',
  'cover letter',
  'bio',
  'notes',
  'paragraph',
  'address',
];

function isContentEditableHost(el: HTMLElement): boolean {
  if (el.isContentEditable) return true;
  const attr = el.getAttribute('contenteditable');
  if (attr === null) return false;
  const normalized = attr.toLowerCase();
  return normalized === '' || normalized === 'true' || normalized === 'plaintext-only';
}

function isEditableInput(el: Element): el is EditableElement {
  if (el instanceof HTMLInputElement) {
    if (NON_TEXT_INPUT_TYPES.has((el.type || 'text').toLowerCase())) return false;
    return !el.readOnly && !el.disabled;
  }
  if (el instanceof HTMLTextAreaElement) {
    return !el.readOnly && !el.disabled;
  }
  if (el instanceof HTMLElement) {
    return isContentEditableHost(el);
  }
  return false;
}

function safeSendMessage(message: Record<string, unknown>): void {
  try {
    if (typeof browser !== 'undefined' && browser.runtime?.id) {
      void browser.runtime.sendMessage(message).catch(() => {});
    }
  } catch {
    // Ignore extension context invalidated / unavailable in isolated tests
  }
}

export class FieldObserver {
  private domainPolicy: DomainPolicyType;
  private detectionEngine: DetectionEngine;
  private badgeManager: BadgeManager;
  private modalController: ModalController;
  private observer: MutationObserver | null = null;
  private _running = false;
  private localApprovals = new Map<string, number>();
  private bypassingForm: HTMLFormElement | null = null;
  private bypassingKeydownEl: EditableElement | null = null;
  private pruneScheduled = false;

  /** Whether the observer is currently active. */
  get isRunning(): boolean {
    return this._running;
  }

  constructor(
    domainPolicy: DomainPolicyType,
    detectionEngine: DetectionEngine,
    badgeManager: BadgeManager,
    modalController: ModalController,
  ) {
    this.domainPolicy = domainPolicy;
    this.detectionEngine = detectionEngine;
    this.badgeManager = badgeManager;
    this.modalController = modalController;
  }

  /** Update policy at runtime without recreating listeners. */
  setDomainPolicy(domainPolicy: DomainPolicyType): void {
    this.domainPolicy = domainPolicy;
    if (domainPolicy === 'excluded') {
      this.badgeManager.removeAll();
    }
  }

  /** Start observing the page using delegated capture-phase listeners. */
  start(): void {
    if (this._running) return;

    document.addEventListener('input', this.handleInputEvent, { capture: true, passive: true });
    document.addEventListener('paste', this.handlePasteEvent, { capture: true, passive: true });
    document.addEventListener('keydown', this.handleKeyDownEvent, { capture: true });
    document.addEventListener('submit', this.handleSubmit, { capture: true });

    const root = document.body ?? document.documentElement;
    if (root && typeof MutationObserver !== 'undefined') {
      this.observer = new MutationObserver((mutations) => {
        for (const mutation of mutations) {
          if (mutation.removedNodes.length > 0) {
            this.schedulePruneBadges();
            break;
          }
        }
      });
      this.observer.observe(root, { childList: true, subtree: true });
    }

    this._running = true;
  }

  /** Stop observing and cleanly remove all listeners & badges. */
  stop(): void {
    if (!this._running) return;

    document.removeEventListener('input', this.handleInputEvent, { capture: true });
    document.removeEventListener('paste', this.handlePasteEvent, { capture: true });
    document.removeEventListener('keydown', this.handleKeyDownEvent, { capture: true });
    document.removeEventListener('submit', this.handleSubmit, { capture: true });

    this.observer?.disconnect();
    this.observer = null;
    this.badgeManager.removeAll();
    this._running = false;
  }

  // ---------------------------------------------------------------------------
  // Delegated event handlers
  // ---------------------------------------------------------------------------

  private handleInputEvent = (e: Event): void => {
    if (!this._running || this.modalController.isOpen) return;
    const el = this.getEditableTarget(e);
    if (!el) return;
    this.analyzeAndUpdateBadge(el);
  };

  private handlePasteEvent = (e: Event): void => {
    if (!this._running || this.modalController.isOpen) return;
    const el = this.getEditableTarget(e);
    if (!el) return;

    void Promise.resolve().then(() => {
      if (!this._running || !el.isConnected) return;
      this.analyzeAndUpdateBadge(el);
    });
  };

  private handleKeyDownEvent = (e: Event): void => {
    if (!this._running || this.modalController.isOpen) return;
    const ke = e as KeyboardEvent;
    const el = this.getEditableTarget(ke);
    if (!el) return;

    if (this.bypassingKeydownEl === el) return;
    if (!this.shouldHandleEnterAsSubmit(ke, el)) return;

    const form = el instanceof HTMLElement ? el.closest('form') : null;
    const actionId = this.computeActionId(form, el);
    if (this.isLocallyApproved(actionId)) return;

    // Inspect enclosing form if present so all fields in the form are evaluated together
    const { assessment } = form
      ? this.analyzeForm(form)
      : { assessment: this.analyzeSingleElement(el, true) };

    if (!assessment || !assessment.shouldShowModal) {
      // Safe or below threshold — let Enter pass completely untouched
      return;
    }

    // Risky disclosure detected — hold Enter and display the modal
    ke.preventDefault();
    ke.stopImmediatePropagation();

    this.notifyWarningDetected(assessment);

    void this.modalController.show(assessment).then((decision) => {
      if (decision === 'proceed') {
        this.recordApproval(actionId);
        void this.replayEnterSubmit(el, form, ke.ctrlKey, ke.metaKey);
      } else if (el.isConnected) {
        try {
          el.focus();
        } catch {
          // Ignore focus errors on unfocusable elements
        }
      }
    });
  };

  private handleSubmit = (e: SubmitEvent): void => {
    if (!this._running || this.modalController.isOpen) return;

    const form = e.target instanceof HTMLFormElement ? e.target : null;
    if (!form) return;

    const actionId = this.computeActionId(form, null);
    if (this.bypassingForm === form || this.isLocallyApproved(actionId)) {
      // Explicitly approved or internal replay — let native/SPA submit proceed untouched
      return;
    }

    // Synchronous analysis BEFORE deciding whether to cancel the event
    const { assessment, firstRiskyField } = this.analyzeForm(form);
    if (!assessment || !assessment.shouldShowModal) {
      // Safe or below threshold — DO NOT preventDefault/stopImmediatePropagation!
      return;
    }

    // Risky disclosure detected — prevent submission until user confirms
    e.preventDefault();
    e.stopImmediatePropagation();

    const submitter =
      e.submitter instanceof HTMLElement && form.contains(e.submitter) ? e.submitter : undefined;

    this.notifyWarningDetected(assessment);

    void this.modalController.show(assessment).then((decision) => {
      if (decision === 'proceed') {
        this.recordApproval(actionId);
        this.submitFormSafely(form, submitter);
      } else {
        const focusTarget = firstRiskyField ?? submitter;
        if (focusTarget && focusTarget.isConnected) {
          try {
            focusTarget.focus();
          } catch {
            // Ignore focus error
          }
        }
      }
    });
  };

  // ---------------------------------------------------------------------------
  // Private — target & enter classification
  // ---------------------------------------------------------------------------

  private getEditableTarget(e: Event): EditableElement | null {
    const path = typeof e.composedPath === 'function' ? e.composedPath() : [e.target];
    let matched: EditableElement | null = null;

    for (const node of path) {
      if (!(node instanceof Element)) continue;
      if (node.id === 'leaklens-modal-host' || node.id === 'leaklens-badge-container') {
        return null;
      }
      if (isEditableInput(node)) {
        matched = node;
        // For contenteditable nested elements (<p> inside <div contenteditable>),
        // keep walking up to capture the outermost editing host.
        if (node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement) {
          return node;
        }
      }
    }

    return matched;
  }

  private shouldHandleEnterAsSubmit(e: KeyboardEvent, el: EditableElement): boolean {
    if (e.key !== 'Enter' || e.isComposing || e.keyCode === 229 || e.altKey || e.shiftKey) {
      return false;
    }
    if (e.defaultPrevented) {
      return false;
    }

    // Single-line <input> elements always submit on unmodified Enter
    if (el instanceof HTMLInputElement) {
      return !e.ctrlKey && !e.metaKey;
    }

    // For multiline <textarea> / contenteditable:
    // 1. Ctrl+Enter or Cmd+Enter is a standard submit shortcut
    if (e.ctrlKey || e.metaKey) {
      return true;
    }

    // 2. Unmodified Enter is only a submission in search/chat/prompt composers —
    //    never block plain newlines in multiline emails, feedback, comments, or notes.
    return this.isSubmitOnEnterEditor(el);
  }

  private isSubmitOnEnterEditor(el: EditableElement): boolean {
    const enterKeyHint = (el.getAttribute('enterkeyhint') ?? '').toLowerCase();
    if (enterKeyHint === 'enter') return false;
    if (
      enterKeyHint === 'send' ||
      enterKeyHint === 'search' ||
      enterKeyHint === 'go' ||
      enterKeyHint === 'done'
    ) {
      return true;
    }

    const role = (el.getAttribute('role') ?? '').toLowerCase();
    if (role === 'searchbox') return true;
    if (el.getAttribute('aria-multiline') === 'false') return true;
    if (el.closest('[role="search"]') !== null) return true;

    if (el instanceof HTMLTextAreaElement && el.getAttribute('rows') === '1') {
      return true;
    }

    const meta = [
      el.id,
      el.getAttribute('name') ?? '',
      el.getAttribute('data-testid') ?? '',
      el.getAttribute('aria-label') ?? '',
      el.getAttribute('placeholder') ?? '',
    ]
      .join(' ')
      .toLowerCase();

    if (MULTILINE_EDITOR_KEYWORDS.some((kw) => meta.includes(kw))) {
      return false;
    }

    const fieldName = (el.getAttribute('name') ?? el.id ?? '').toLowerCase();
    if (fieldName === 'q' || fieldName === 'query') return true;

    return SUBMIT_HINT_KEYWORDS.some((kw) => meta.includes(kw));
  }

  // ---------------------------------------------------------------------------
  // Private — detection & aggregation
  // ---------------------------------------------------------------------------

  private analyzeAndUpdateBadge(el: EditableElement): void {
    const value = this.readValue(el);
    const context = this.buildContext(el);
    const assessment = this.detectionEngine.analyze(
      asRawFieldValue(value),
      context,
      this.domainPolicy,
      false, // isSubmitAction
    );
    this.badgeManager.update(el, assessment);
  }

  private analyzeSingleElement(el: EditableElement, isSubmitAction: boolean): RiskAssessment | null {
    const value = this.readValue(el);
    if (!value.trim()) return null;
    const context = this.buildContext(el);
    return this.detectionEngine.analyze(
      asRawFieldValue(value),
      context,
      this.domainPolicy,
      isSubmitAction,
    );
  }

  private analyzeForm(form: HTMLFormElement): {
    assessment: RiskAssessment | null;
    firstRiskyField: EditableElement | null;
  } {
    const candidateSet = new Set<EditableElement>();

    // Include HTML form controls (including external controls bound via form="id")
    for (const control of Array.from(form.elements)) {
      if (isEditableInput(control)) {
        candidateSet.add(control);
      }
    }
    // Include contenteditable elements nested inside the form
    form.querySelectorAll<Element>(EDITABLE_FIELD_SELECTOR).forEach((el) => {
      if (isEditableInput(el)) {
        candidateSet.add(el);
      }
    });

    const allDetections: DetectionResult[] = [];
    const seenDetections = new Set<string>();
    let bestAssessment: RiskAssessment | null = null;
    let topContext: FieldContext | null = null;
    let firstRiskyField: EditableElement | null = null;

    for (const el of candidateSet) {
      const value = this.readValue(el);
      if (!value.trim()) continue;
      const context = this.buildContext(el);
      const result = this.detectionEngine.analyze(
        asRawFieldValue(value),
        context,
        this.domainPolicy,
        true, // isSubmitAction
      );

      for (const det of result.detections) {
        const key = `${det.detectorId}:${det.maskedPreview}`;
        if (!seenDetections.has(key)) {
          seenDetections.add(key);
          allDetections.push(det);
        }
      }

      if (result.shouldShowModal && !firstRiskyField) {
        firstRiskyField = el;
      }

      if (!bestAssessment || result.score > bestAssessment.score) {
        bestAssessment = result;
        topContext = context;
      }
    }

    if (allDetections.length === 0 || !topContext) {
      return { assessment: bestAssessment, firstRiskyField: null };
    }

    const merged = this.detectionEngine.scoreDetections(
      allDetections,
      topContext,
      this.domainPolicy,
      true,
    );

    return { assessment: merged, firstRiskyField };
  }

  // ---------------------------------------------------------------------------
  // Private — post-approval replay & approvals
  // ---------------------------------------------------------------------------

  private async replayEnterSubmit(
    el: EditableElement,
    form: HTMLFormElement | null,
    ctrlKey: boolean,
    metaKey: boolean,
  ): Promise<void> {
    if (!el.isConnected) return;

    this.bypassingKeydownEl = el;
    let defaultPreventedByPage = false;

    try {
      try {
        el.focus();
      } catch {
        // Ignore focus error
      }

      const init: KeyboardEventInit = {
        key: 'Enter',
        code: 'Enter',
        keyCode: 13,
        which: 13,
        bubbles: true,
        cancelable: true,
        composed: true,
        ctrlKey,
        metaKey,
      };

      const keydownEv = new KeyboardEvent('keydown', init);
      defaultPreventedByPage = !el.dispatchEvent(keydownEv);

      if (!defaultPreventedByPage) {
        el.dispatchEvent(new KeyboardEvent('keypress', init));
        el.dispatchEvent(new KeyboardEvent('keyup', init));
      }
    } finally {
      this.bypassingKeydownEl = null;
    }

    if (defaultPreventedByPage) {
      // SPA's JS keydown handler captured and submitted the Enter event
      return;
    }

    // Give SPAs one brief tick to flush async state clears
    await new Promise<void>((resolve) => setTimeout(resolve, 40));

    if (!el.isConnected || !this.readValue(el).trim()) {
      // Page already cleared or unmounted the composer on Enter
      return;
    }

    if (form && form.isConnected) {
      this.submitFormSafely(form);
      return;
    }

    // Non-<form> SPA fallback: click the closest enabled Send/Search/Submit button
    const sendBtn = this.findNearbySubmitButton(el);
    if (sendBtn) {
      sendBtn.click();
    }
  }

  private submitFormSafely(form: HTMLFormElement, submitter?: HTMLElement): void {
    this.bypassingForm = form;
    try {
      if (typeof form.requestSubmit === 'function') {
        if (submitter && submitter.isConnected && form.contains(submitter)) {
          form.requestSubmit(submitter);
        } else {
          form.requestSubmit();
        }
      } else {
        HTMLFormElement.prototype.submit.call(form);
      }
    } catch {
      try {
        HTMLFormElement.prototype.submit.call(form);
      } catch {
        // Form detached or blocked
      }
    } finally {
      this.bypassingForm = null;
    }
  }

  private findNearbySubmitButton(el: EditableElement): HTMLButtonElement | null {
    let container: HTMLElement | null = el.parentElement;
    for (let depth = 0; depth < 4 && container; depth++) {
      const buttons = Array.from(
        container.querySelectorAll<HTMLButtonElement>(
          'button[type="submit"]:not([disabled]), button[data-testid*="send"]:not([disabled]), button[aria-label*="send" i]:not([disabled]), button[aria-label*="submit" i]:not([disabled]), button[aria-label*="search" i]:not([disabled])',
        ),
      );
      if (buttons.length === 1 && buttons[0]) {
        return buttons[0];
      }
      container = container.parentElement;
    }
    return null;
  }

  private computeActionId(form: HTMLFormElement | null, el: EditableElement | null): string {
    if (form) {
      const actionAttr = form.getAttribute('action') ?? '';
      let actionOrigin = window.location.origin;
      try {
        actionOrigin = new URL(actionAttr, window.location.href).origin;
      } catch {
        // fallback to page origin
      }
      const names = Array.from(form.elements)
        .map((c) => c.getAttribute('name') || c.id || c.tagName.toLowerCase())
        .sort()
        .join(',');
      return `${actionOrigin}|${names}`.slice(0, 128);
    }

    const elId = el?.id || el?.getAttribute('name') || el?.tagName.toLowerCase() || 'field';
    return `${window.location.origin}|${elId}`.slice(0, 128);
  }

  private isLocallyApproved(actionId: string): boolean {
    const expiresAt = this.localApprovals.get(actionId);
    if (expiresAt === undefined) return false;
    if (Date.now() > expiresAt) {
      this.localApprovals.delete(actionId);
      return false;
    }
    return true;
  }

  private recordApproval(actionId: string): void {
    this.localApprovals.set(actionId, Date.now() + APPROVAL_TTL_MS);
    safeSendMessage({
      type: 'LEAKLENS_RECORD_APPROVAL',
      tabId: -1,
      actionId,
    });
  }

  private notifyWarningDetected(assessment: RiskAssessment): void {
    const categories = new Set<DataCategory>();
    for (const d of assessment.detections) {
      categories.add(d.category);
    }
    for (const category of categories) {
      safeSendMessage({
        type: 'LEAKLENS_WARNING_DETECTED',
        tabId: -1,
        category,
        riskLevel: assessment.riskLevel,
      });
    }
  }

  private schedulePruneBadges(): void {
    if (this.pruneScheduled) return;
    this.pruneScheduled = true;
    void Promise.resolve().then(() => {
      this.pruneScheduled = false;
      if (this._running) {
        this.badgeManager.pruneDisconnected();
      }
    });
  }

  // ---------------------------------------------------------------------------
  // Private — value and context extraction
  // ---------------------------------------------------------------------------

  private readValue(el: EditableElement): string {
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      return el.value;
    }
    // contenteditable: innerText preserves block/paragraph boundaries (<p>...</p>)
    const text = el.innerText;
    if (text !== undefined && text !== '') return text;
    return this.extractTextWithBlockBreaks(el);
  }

  private extractTextWithBlockBreaks(root: Element): string {
    const BLOCK_TAGS = new Set(['P', 'DIV', 'LI', 'TR', 'BR', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'BLOCKQUOTE']);
    const parts: string[] = [];
    const walk = (node: Node) => {
      if (node.nodeType === Node.TEXT_NODE) {
        parts.push(node.textContent ?? '');
        return;
      }
      if (node.nodeType !== Node.ELEMENT_NODE) return;
      const el = node as Element;
      if (el !== root && BLOCK_TAGS.has(el.tagName)) {
        if (parts.length > 0 && !parts[parts.length - 1]?.endsWith('\n')) {
          parts.push('\n');
        }
      }
      for (const child of Array.from(el.childNodes)) {
        walk(child);
      }
      if (el !== root && BLOCK_TAGS.has(el.tagName)) {
        parts.push('\n');
      }
    };
    walk(root);
    return parts.join('');
  }

  private buildContext(el: EditableElement): FieldContext {
    const tagName = el.tagName.toLowerCase();
    const input = el instanceof HTMLInputElement ? el : null;

    // Find associated <label>
    let labelText = '';
    if (input?.id && typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
      const label = document.querySelector<HTMLLabelElement>(`label[for="${CSS.escape(input.id)}"]`);
      labelText = label?.textContent?.trim() ?? '';
    } else if (input?.id) {
      const label = document.querySelector<HTMLLabelElement>(`label[for="${input.id}"]`);
      labelText = label?.textContent?.trim() ?? '';
    }
    if (!labelText) {
      labelText = el.getAttribute('aria-label') ?? '';
    }
    if (!labelText) {
      const wrapping = el.closest('label');
      if (wrapping) {
        labelText = wrapping.textContent?.replace(this.readValue(el), '').trim() ?? '';
      }
    }

    // Sanitize: strip any long text that might contain sensitive content
    const sanitize = (s: string): string => s.slice(0, 200).toLowerCase();

    const formAction = el.closest('form')?.getAttribute('action') ?? '';
    let formActionOrigin = '';
    try {
      formActionOrigin = new URL(formAction, window.location.href).origin;
    } catch {
      formActionOrigin = window.location.origin;
    }

    return {
      fieldType: input?.type ?? tagName,
      fieldName: sanitize(input?.name ?? el.id ?? el.getAttribute('name') ?? ''),
      labelText: sanitize(labelText),
      formActionOrigin,
      placeholder: sanitize(input?.placeholder ?? el.getAttribute('placeholder') ?? ''),
      autocomplete: sanitize(input?.autocomplete ?? el.getAttribute('autocomplete') ?? ''),
      isPasswordField: input?.type === 'password',
      isInsideFrame: window !== window.top,
    };
  }
}
