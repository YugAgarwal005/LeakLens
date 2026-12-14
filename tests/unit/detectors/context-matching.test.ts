// @vitest-environment jsdom
// LeakLens — Whole-Word & CamelCase/Separator Context Matching Tests (P1 #7)

import { describe, it, expect, vi } from 'vitest';
import { PANDetector } from '../../../src/core/detection/detectors/PANDetector.js';
import { CardDetector } from '../../../src/core/detection/detectors/CardDetector.js';
import { AadhaarDetector } from '../../../src/core/detection/detectors/AadhaarDetector.js';
import { APIKeyDetector } from '../../../src/core/detection/detectors/APIKeyDetector.js';
import { BankDetector } from '../../../src/core/detection/detectors/BankDetector.js';
import { EmailDetector } from '../../../src/core/detection/detectors/EmailDetector.js';
import { PhoneDetector } from '../../../src/core/detection/detectors/PhoneDetector.js';
import { UPIDetector } from '../../../src/core/detection/detectors/UPIDetector.js';
import { PasswordHeuristicDetector } from '../../../src/core/detection/detectors/PasswordHeuristicDetector.js';
import { CustomRuleDetector } from '../../../src/core/detection/detectors/CustomRuleDetector.js';
import { DetectorRegistry } from '../../../src/core/detection/DetectorRegistry.js';
import { DetectionEngine } from '../../../src/core/detection/DetectionEngine.js';
import { BadgeManager } from '../../../src/content/BadgeManager.js';
import { ModalController } from '../../../src/content/ModalController.js';
import { FieldObserver } from '../../../src/content/FieldObserver.js';
import { verhoeffGenerate } from '../../../src/core/detection/algorithms/verhoeff.js';
import type { FieldContext, RawFieldValue } from '../../../src/core/types/index.js';

const raw = (s: string): RawFieldValue => s as RawFieldValue;
const ctx = (o: Partial<FieldContext> = {}): FieldContext => ({
  fieldType: 'text',
  fieldName: '',
  labelText: '',
  formActionOrigin: 'https://example.com',
  placeholder: '',
  autocomplete: '',
  isPasswordField: false,
  isInsideFrame: false,
  ...o,
});

describe('Context keyword matching — whole-word & camelCase/separator splitting', () => {
  it('does not match "pan" inside "company" in PANDetector or CardDetector', () => {
    const pan = new PANDetector();
    const rPan = pan.detect(raw('ABCPF1234A'), ctx({ labelText: 'company name' }));
    expect(rPan).toHaveLength(1);
    expect(rPan[0]?.contextSignals).not.toContain('pan');
    expect(rPan[0]?.confidence).toBe('medium');

    const card = new CardDetector();
    const rCard = card.detect(raw('5555555555554444'), ctx({ labelText: 'company profile' }));
    expect(rCard).toHaveLength(1);
    expect(rCard[0]?.contextSignals).not.toContain('pan');
  });

  it('does not match "uid" inside "guid" in AadhaarDetector', () => {
    const validAadhaar = '23456789012' + verhoeffGenerate('23456789012').toString();
    const aadhaar = new AadhaarDetector();
    const r = aadhaar.detect(raw(validAadhaar), ctx({ fieldName: 'guid' }));
    expect(r).toHaveLength(1);
    expect(r[0]?.contextSignals).not.toContain('uid');
    expect(r[0]?.confidence).toBe('medium');
  });

  it('does not match "auth" inside "author" in APIKeyDetector', () => {
    const api = new APIKeyDetector();
    const ghp = 'ghp_' + 'A'.repeat(36);
    const r = api.detect(raw(ghp), ctx({ fieldName: 'author' }));
    expect(r).toHaveLength(1);
    expect(r[0]?.contextSignals).not.toContain('auth');
  });

  it('does not match "text" inside "context" in PasswordHeuristicDetector', () => {
    const phd = new PasswordHeuristicDetector();
    const r = phd.detect(raw('MySecr3t!Pass'), ctx({ fieldName: 'contextData' }));
    expect(r).toHaveLength(1);
  });

  it('splits camelCase, underscores, and hyphens before FieldObserver.buildContext lowercases values', () => {
    const registry = new DetectorRegistry();
    registry.register(new PANDetector());
    const engine = new DetectionEngine(registry);
    const badge = new BadgeManager(false);
    const modal = new ModalController();
    const showSpy = vi.spyOn(modal, 'show');
    const observer = new FieldObserver('default', engine, badge, modal);

    try {
      observer.start();

      const input = document.createElement('input');
      input.type = 'text';
      input.name = 'panNumber';
      input.value = 'ABCPF1234A';
      document.body.appendChild(input);

      const enterEv = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
      input.dispatchEvent(enterEv);
      expect(enterEv.defaultPrevented).toBe(true);
      expect(modal.isOpen).toBe(true);

      const assessment = showSpy.mock.calls[0]?.[0];
      expect(assessment?.detections[0]?.confidence).toBe('high');
      expect(assessment?.detections[0]?.contextSignals).toContain('pan');

      // Clean dismiss and verify direct detector also matches camelCase/underscore/hyphen
      modal.dismiss('cancel');
      const pan = new PANDetector();
      expect(pan.detect(raw('ABCPF1234A'), ctx({ fieldName: 'panNumber' }))[0]?.contextSignals).toContain('pan');
      expect(pan.detect(raw('ABCPF1234A'), ctx({ fieldName: 'user_pan_id' }))[0]?.contextSignals).toContain('pan');
      expect(pan.detect(raw('ABCPF1234A'), ctx({ fieldName: 'tax-pan-no' }))[0]?.contextSignals).toContain('pan');
    } finally {
      observer.stop();
      badge.destroy();
    }
  });

  it('recognizes run-together account names ("accountnumber", "acctno", "bankaccount") in BankDetector', () => {
    const bank = new BankDetector();
    for (const fieldName of ['accountnumber', 'acctno', 'bankaccount']) {
      const acctRes = bank.detect(raw('12345678901'), ctx({ fieldName }));
      expect(acctRes, `Expected account detection for fieldName="${fieldName}"`).toHaveLength(1);
      expect(acctRes[0]?.confidence).toBe('high');

      // Also upgrades paired IFSC to high confidence (counts as account context)
      const ifscRes = bank.detect(raw('SBIN0001234'), ctx({ fieldName }));
      expect(ifscRes, `Expected upgraded IFSC detection for fieldName="${fieldName}"`).toHaveLength(1);
      expect(ifscRes[0]?.confidence).toBe('high');
    }
  });

  it('recognizes run-together names across all other detectors without false-matching "company" as "pan"', () => {
    const aadhaar = new AadhaarDetector();
    const validAadhaar = '23456789012' + verhoeffGenerate('23456789012').toString();
    for (const fieldName of ['aadhaarnumber', 'aadharnumber', 'aadhaarno', 'uidnumber']) {
      const res = aadhaar.detect(raw(validAadhaar), ctx({ fieldName }));
      expect(res, `Expected high confidence Aadhaar for "${fieldName}"`).toHaveLength(1);
      expect(res[0]?.confidence).toBe('high');
    }
    expect(aadhaar.detect(raw(validAadhaar), ctx({ fieldName: 'guid' }))[0]?.confidence).toBe('medium');

    const pan = new PANDetector();
    for (const fieldName of ['pannumber', 'panno', 'pancardnumber', 'incometaxnumber']) {
      const res = pan.detect(raw('ABCPF1234A'), ctx({ fieldName }));
      expect(res, `Expected high confidence PAN for "${fieldName}"`).toHaveLength(1);
      expect(res[0]?.confidence).toBe('high');
    }
    for (const companyLabel of ['company', 'companyname', 'company profile', 'companion']) {
      const rComp = pan.detect(raw('ABCPF1234A'), ctx({ labelText: companyLabel }));
      expect(rComp[0]?.contextSignals).not.toContain('pan');
      expect(rComp[0]?.confidence).toBe('medium');
    }

    const phone = new PhoneDetector();
    for (const fieldName of ['mobilenumber', 'phonenumber', 'mobileno', 'phoneno', 'contactnumber']) {
      expect(
        phone.detect(raw('9876543210'), ctx({ fieldName })),
        `Expected PhoneDetector suppression on "${fieldName}"`,
      ).toHaveLength(0);
    }

    const email = new EmailDetector();
    for (const fieldName of ['emailaddress', 'emailid', 'contactemail', 'useremail']) {
      expect(
        email.detect(raw('user@example.com'), ctx({ fieldName })),
        `Expected EmailDetector suppression on "${fieldName}"`,
      ).toHaveLength(0);
    }

    const card = new CardDetector();
    expect(card.detect(raw('5555555555554444'), ctx({ fieldName: 'cardnumber' }))[0]?.contextSignals).toContain('card number');
    expect(card.detect(raw('5555555555554444'), ctx({ fieldName: 'creditcard' }))[0]?.contextSignals).toContain('card');
    expect(card.detect(raw('5555555555554444'), ctx({ fieldName: 'company' }))[0]?.contextSignals).not.toContain('pan');

    const upi = new UPIDetector();
    expect(upi.detect(raw('john@okaxis'), ctx({ fieldName: 'upiid' }))[0]?.contextSignals).toContain('upi');

    const api = new APIKeyDetector();
    expect(api.detect(raw('ghp_' + 'A'.repeat(36)), ctx({ fieldName: 'apikey' }))[0]?.contextSignals).toContain('api key');
    expect(api.detect(raw('ghp_' + 'A'.repeat(36)), ctx({ fieldName: 'authtoken' }))[0]?.contextSignals).toContain('auth');
    expect(api.detect(raw('ghp_' + 'A'.repeat(36)), ctx({ fieldName: 'author' }))[0]?.contextSignals).not.toContain('auth');
    expect(
      api.detect(raw('wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'), ctx({ fieldName: 'awssecretaccesskey' })),
    ).toHaveLength(1);

    const phd = new PasswordHeuristicDetector();
    expect(phd.detect(raw('MySecr3t!Pass'), ctx({ fieldName: 'commenttext' }))).toHaveLength(0);
    expect(phd.detect(raw('MySecr3t!Pass'), ctx({ fieldName: 'feedbacktext' }))).toHaveLength(0);

    const custom = new CustomRuleDetector({
      id: 'custom-emp',
      name: 'Emp',
      pattern: '\\bEMP\\d{4}\\b',
      flags: '',
      category: 'CUSTOM',
      region: 'GLOBAL',
      severity: 'medium',
      requireContext: ['pan', 'number'],
      luhnValidate: false,
      enabled: true,
    });
    expect(custom.detect(raw('EMP1234'), ctx({ fieldName: 'pannumber' }))[0]?.confidence).toBe('high');
    expect(custom.detect(raw('EMP1234'), ctx({ fieldName: 'company' }))[0]?.confidence).toBe('low');
  });
});
