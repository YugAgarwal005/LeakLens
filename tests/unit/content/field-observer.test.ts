// @vitest-environment jsdom
// LeakLens — Content Pipeline Integration Tests (FieldObserver + BadgeManager + ModalController)

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { DetectorRegistry } from '../../../src/core/detection/DetectorRegistry.js';
import { DetectionEngine } from '../../../src/core/detection/DetectionEngine.js';
import { AadhaarDetector } from '../../../src/core/detection/detectors/AadhaarDetector.js';
import { PANDetector } from '../../../src/core/detection/detectors/PANDetector.js';
import { CardDetector } from '../../../src/core/detection/detectors/CardDetector.js';
import { BadgeManager } from '../../../src/content/BadgeManager.js';
import { ModalController } from '../../../src/content/ModalController.js';
import { FieldObserver } from '../../../src/content/FieldObserver.js';

function createPipeline(badgeEnabled = true) {
  const registry = new DetectorRegistry();
  registry.register(new AadhaarDetector());
  registry.register(new PANDetector());
  registry.register(new CardDetector());

  const engine = new DetectionEngine(registry);
  const badge = new BadgeManager(badgeEnabled);
  const modal = new ModalController();
  const observer = new FieldObserver('default', engine, badge, modal);

  return { engine, badge, modal, observer };
}

describe('Content Pipeline (FieldObserver + BadgeManager + ModalController)', () => {
  let activeObserver: FieldObserver | null = null;
  let activeBadge: BadgeManager | null = null;
  let activeModal: ModalController | null = null;

  beforeEach(() => {
    document.body.innerHTML = '';
    // Mock window.location / browser APIs safely
    (globalThis as unknown as { browser: unknown }).browser = {
      runtime: {
        id: 'test-ext-id',
        sendMessage: vi.fn(async () => undefined),
      },
    };
  });

  afterEach(() => {
    activeObserver?.stop();
    activeBadge?.destroy();
    if (activeModal?.isOpen) {
      activeModal.dismiss('cancel');
    }
    activeObserver = null;
    activeBadge = null;
    activeModal = null;
    document.body.innerHTML = '';
  });

  it('does NOT preventDefault on Enter or Submit for non-sensitive input (React/JS onSubmit works)', () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    const form = document.createElement('form');
    const input = document.createElement('input');
    input.type = 'text';
    input.name = 'q';
    input.value = 'weather forecast delhi';
    form.appendChild(input);
    document.body.appendChild(form);

    let submitReceived = false;
    let submitDefaultPreventedOnArrival = false;
    form.addEventListener('submit', (e) => {
      submitReceived = true;
      submitDefaultPreventedOnArrival = e.defaultPrevented;
      e.preventDefault(); // SPA handles submission
    });

    const enterEv = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    input.dispatchEvent(enterEv);
    expect(enterEv.defaultPrevented).toBe(false);

    const submitEv = new Event('submit', { bubbles: true, cancelable: true });
    form.dispatchEvent(submitEv);
    expect(submitReceived).toBe(true);
    expect(submitDefaultPreventedOnArrival).toBe(false);
    expect(modal.isOpen).toBe(false);
  });

  it('shows badge on typing Aadhaar, intercepts Enter, cancels cleanly, and submits on Proceed', async () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    const form = document.createElement('form');
    const input = document.createElement('input');
    input.type = 'text';
    input.name = 'aadhaar';
    input.value = '2345 6789 0124';
    form.appendChild(input);
    document.body.appendChild(form);

    // 1. Typing shows badge without innerHTML/raw exposure
    input.dispatchEvent(new Event('input', { bubbles: true }));
    const badgeEl = document.querySelector('.leaklens-badge');
    expect(badgeEl).not.toBeNull();
    expect(badgeEl?.textContent).toContain('Aadhaar');

    // 2. Track JS form submit
    let jsSubmitCount = 0;
    form.addEventListener('submit', (e) => {
      jsSubmitCount++;
      e.preventDefault();
    });

    // 3. Pressing Enter opens modal & blocks event
    const enter1 = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    input.dispatchEvent(enter1);
    expect(enter1.defaultPrevented).toBe(true);
    expect(modal.isOpen).toBe(true);

    const modalHost = document.getElementById('leaklens-modal-host');
    expect(modalHost?.shadowRoot).not.toBeNull();
    // Raw Aadhaar digits must never appear unmasked inside the modal
    expect(modalHost?.shadowRoot?.textContent).not.toContain('234567890124');
    expect(modalHost?.shadowRoot?.textContent).toContain('2345XXXX0124');

    // 4. Cancel keeps form unsubmitted
    const cancelBtn = modalHost?.shadowRoot?.getElementById('leaklens-btn-cancel') as HTMLButtonElement;
    cancelBtn.click();
    await Promise.resolve();
    expect(modal.isOpen).toBe(false);
    expect(jsSubmitCount).toBe(0);

    // 5. Press Enter again -> click Proceed -> form submits via JS submit listener!
    const enter2 = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    input.dispatchEvent(enter2);
    expect(enter2.defaultPrevented).toBe(true);

    const proceedBtn = document
      .getElementById('leaklens-modal-host')
      ?.shadowRoot?.getElementById('leaklens-btn-proceed') as HTMLButtonElement;
    proceedBtn.click();

    await new Promise((r) => setTimeout(r, 80));
    expect(modal.isOpen).toBe(false);
    expect(jsSubmitCount).toBe(1);

    // 6. Subsequent Enter within 5-minute approval window passes untouched
    const enter3 = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    input.dispatchEvent(enter3);
    expect(enter3.defaultPrevented).toBe(false);
  });

  it('intercepts Enter on ChatGPT-style contenteditable without <form> and replays Enter on Proceed', async () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    const composer = document.createElement('div');
    composer.id = 'prompt-textarea';
    composer.setAttribute('contenteditable', 'true');
    composer.setAttribute('enterkeyhint', 'send');
    composer.innerHTML = '<p>234567890124</p><p>ABCPC1234A</p>';
    document.body.appendChild(composer);

    let spaMessagesSent = 0;
    composer.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        spaMessagesSent++;
      }
    });

    // Pressing Enter inside child <p> hits our delegated capture listener first
    const childP = composer.querySelector('p')!;
    const enterEv = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    childP.dispatchEvent(enterEv);

    expect(enterEv.defaultPrevented).toBe(true);
    expect(modal.isOpen).toBe(true);
    expect(spaMessagesSent).toBe(0);

    // Both Aadhaar and PAN from separate <p> nodes should appear in modal
    const modalText = document.getElementById('leaklens-modal-host')?.shadowRoot?.textContent ?? '';
    expect(modalText).toContain('2345XXXX0124');
    expect(modalText).toContain('ABCPCXXXXA');

    // Click Proceed -> replays Enter -> SPA keydown handler fires
    const proceedBtn = document
      .getElementById('leaklens-modal-host')
      ?.shadowRoot?.getElementById('leaklens-btn-proceed') as HTMLButtonElement;
    proceedBtn.click();

    await new Promise((r) => setTimeout(r, 80));
    expect(spaMessagesSent).toBe(1);
  });

  it('falls back to clicking nearby Send button when non-<form> SPA ignores synthetic keydown', async () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    const wrap = document.createElement('div');
    const composer = document.createElement('textarea');
    composer.setAttribute('enterkeyhint', 'send');
    composer.value = '234567890124';
    const sendBtn = document.createElement('button');
    sendBtn.type = 'button';
    sendBtn.setAttribute('aria-label', 'Send message');

    let clicked = 0;
    sendBtn.addEventListener('click', () => {
      clicked++;
    });

    wrap.append(composer, sendBtn);
    document.body.appendChild(wrap);

    const enterEv = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    composer.dispatchEvent(enterEv);
    expect(modal.isOpen).toBe(true);

    const proceedBtn = document
      .getElementById('leaklens-modal-host')
      ?.shadowRoot?.getElementById('leaklens-btn-proceed') as HTMLButtonElement;
    proceedBtn.click();

    await new Promise((r) => setTimeout(r, 80));
    expect(clicked).toBe(1);
  });

  it('allows plain Enter newlines in multiline <textarea>, while intercepting search <textarea rows="1"> and Ctrl+Enter', () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    // 1. Multiline notes textarea — plain Enter should NOT be intercepted
    const notes = document.createElement('textarea');
    notes.name = 'notes';
    notes.value = 'My Aadhaar is 234567890124';
    document.body.appendChild(notes);

    const plainEnter = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    notes.dispatchEvent(plainEnter);
    expect(plainEnter.defaultPrevented).toBe(false);
    expect(modal.isOpen).toBe(false);

    // Ctrl+Enter in multiline textarea SHOULD trigger warning
    const ctrlEnter = new KeyboardEvent('keydown', {
      key: 'Enter',
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    notes.dispatchEvent(ctrlEnter);
    expect(ctrlEnter.defaultPrevented).toBe(true);
    expect(modal.isOpen).toBe(true);
    modal.dismiss('cancel');

    // 2. Google-style single-row search textarea — plain Enter SHOULD intercept
    const searchBox = document.createElement('textarea');
    searchBox.name = 'q';
    searchBox.setAttribute('rows', '1');
    searchBox.value = '234567890124';
    document.body.appendChild(searchBox);

    const searchEnter = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    searchBox.dispatchEvent(searchEnter);
    expect(searchEnter.defaultPrevented).toBe(true);
    expect(modal.isOpen).toBe(true);
  });

  it('merges detections across multiple fields in a single <form>', () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    const form = document.createElement('form');
    const f1 = document.createElement('input');
    f1.name = 'aadhaar';
    f1.value = '234567890124';
    const f2 = document.createElement('input');
    f2.name = 'pan';
    f2.value = 'ABCPC1234A';
    form.append(f1, f2);
    document.body.appendChild(form);

    const submitEv = new Event('submit', { bubbles: true, cancelable: true });
    form.dispatchEvent(submitEv);
    expect(submitEv.defaultPrevented).toBe(true);
    expect(modal.isOpen).toBe(true);

    const text = document.getElementById('leaklens-modal-host')?.shadowRoot?.textContent ?? '';
    expect(text).toContain('2345XXXX0124');
    expect(text).toContain('ABCPCXXXXA');
  });

  it('detects inputs inside an open Shadow DOM root via composedPath()', () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    const shadowHost = document.createElement('div');
    document.body.appendChild(shadowHost);
    const sr = shadowHost.attachShadow({ mode: 'open' });
    const shadowInput = document.createElement('input');
    shadowInput.type = 'text';
    shadowInput.value = '234567890124';
    sr.appendChild(shadowInput);

    const enterEv = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
      composed: true,
    });
    shadowInput.dispatchEvent(enterEv);
    expect(enterEv.defaultPrevented).toBe(true);
    expect(modal.isOpen).toBe(true);
  });

  it('stops intercepting events and removes badges after observer.stop()', () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    const input = document.createElement('input');
    input.type = 'text';
    input.value = '234567890124';
    document.body.appendChild(input);

    input.dispatchEvent(new Event('input', { bubbles: true }));
    expect(document.querySelector('.leaklens-badge')).not.toBeNull();

    observer.stop();
    expect(document.querySelector('.leaklens-badge')).toBeNull();

    const enterEv = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    input.dispatchEvent(enterEv);
    expect(enterEv.defaultPrevented).toBe(false);
    expect(modal.isOpen).toBe(false);
  });

  it('suppresses badges when badgeEnabled is false while still protecting submit', () => {
    const { badge, modal, observer } = createPipeline(false);
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;
    observer.start();

    const input = document.createElement('input');
    input.type = 'text';
    input.value = '234567890124';
    document.body.appendChild(input);

    input.dispatchEvent(new Event('input', { bubbles: true }));
    expect(document.querySelector('.leaklens-badge')).toBeNull();

    const enterEv = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    input.dispatchEvent(enterEv);
    expect(enterEv.defaultPrevented).toBe(true);
    expect(modal.isOpen).toBe(true);
  });

  it('ModalController Escape key dismisses modal and clears old timers safely', async () => {
    const { badge, modal, observer } = createPipeline();
    activeObserver = observer;
    activeBadge = badge;
    activeModal = modal;

    const input = document.createElement('input');
    document.body.appendChild(input);
    input.focus();

    const p = modal.show({
      riskLevel: 'high',
      score: 70,
      detections: [
        {
          detectorId: 'aadhaar-v1',
          category: 'IDENTITY_GOV_IN',
          confidence: 'high',
          maskedPreview: '<img src=x onerror=alert(1)>',
          matchCount: 1,
          contextSignals: ['aadhaar'],
        },
      ],
      destinationOrigin: 'https://example.com',
      shouldShowBadge: true,
      shouldShowModal: true,
    });

    const host = document.getElementById('leaklens-modal-host')!;
    // Ensure malicious HTML preview was rendered safely as textContent, NOT parsed as <img>
    expect(host.shadowRoot?.querySelector('img')).toBeNull();
    expect(host.shadowRoot?.textContent).toContain('<img src=x onerror=alert(1)>');

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    const decision = await p;
    expect(decision).toBe('cancel');
    expect(modal.isOpen).toBe(false);
  });
});
