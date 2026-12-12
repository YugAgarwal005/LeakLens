// LeakLens — Content Script
// Registers all 9 built-in detectors + user-defined CustomRuleDetectors,
// drives live hot-reloading on storage changes, and cleanly handles
// extension reloads / toggles without leaving stale listeners.

import { DetectorRegistry } from '../src/core/detection/DetectorRegistry';
import { DetectionEngine } from '../src/core/detection/DetectionEngine';
import { AadhaarDetector } from '../src/core/detection/detectors/AadhaarDetector';
import { CardDetector } from '../src/core/detection/detectors/CardDetector';
import { PANDetector } from '../src/core/detection/detectors/PANDetector';
import { UPIDetector } from '../src/core/detection/detectors/UPIDetector';
import { BankDetector } from '../src/core/detection/detectors/BankDetector';
import { APIKeyDetector } from '../src/core/detection/detectors/APIKeyDetector';
import { EmailDetector } from '../src/core/detection/detectors/EmailDetector';
import { PhoneDetector } from '../src/core/detection/detectors/PhoneDetector';
import { PasswordHeuristicDetector } from '../src/core/detection/detectors/PasswordHeuristicDetector';
import { tryCreateCustomDetector } from '../src/core/detection/detectors/CustomRuleDetector';
import { BadgeManager } from '../src/content/BadgeManager';
import { ModalController } from '../src/content/ModalController';
import { FieldObserver } from '../src/content/FieldObserver';
import type {
  DomainPolicyType,
  ExtensionSettings,
  CustomDetectorRule,
} from '../src/core/types/index';

interface LeakLensWindow extends Window {
  __leaklensRuntimeId?: string;
  __leaklensTeardown?: () => void;
}

function buildRegistry(
  detEnabled: Partial<Record<string, boolean>>,
  customRules: CustomDetectorRule[],
): DetectorRegistry {
  const registry = new DetectorRegistry();

  const reg = (
    detector: Parameters<typeof registry.register>[0],
    category: string,
  ) => {
    if (detEnabled[category] !== false) {
      registry.register(detector);
    }
  };

  // Built-in detectors
  reg(new AadhaarDetector(), 'IDENTITY_GOV_IN');
  reg(new PANDetector(), 'IDENTITY_GOV_IN');
  reg(new CardDetector(), 'PAYMENT_CARD');
  reg(new UPIDetector(), 'PAYMENT_UPI');
  reg(new BankDetector(), 'PAYMENT_BANK');
  reg(new APIKeyDetector(), 'AUTH_SECRET');
  reg(new PasswordHeuristicDetector(), 'AUTH_SECRET');
  reg(new EmailDetector(), 'PERSONAL_CONTACT');
  reg(new PhoneDetector(), 'PERSONAL_CONTACT');

  // User-defined custom rules
  if (detEnabled['CUSTOM'] !== false) {
    for (const rule of customRules) {
      if (!rule.enabled) continue;
      const detector = tryCreateCustomDetector(rule);
      if (detector) {
        registry.register(detector);
      }
    }
  }

  return registry;
}

export default defineContentScript({
  matches: ['http://*/*', 'https://*/*'],
  allFrames: true,
  runAt: 'document_idle',

  async main() {
    const win = window as LeakLensWindow;
    const runtimeId = browser.runtime?.id;
    if (!runtimeId) return;

    // Avoid duplicate listeners within the exact same extension runtime instance
    if (win.__leaklensRuntimeId === runtimeId) {
      return;
    }

    // Tear down any orphaned instance from an earlier extension reload
    try {
      win.__leaklensTeardown?.();
    } catch {
      // Ignore invalidated context errors
    }
    win.__leaklensRuntimeId = runtimeId;

    const pageOrigin = window.location.origin;

    const badge = new BadgeManager(true);
    const modal = new ModalController();
    let observer: FieldObserver | null = null;

    const loadConfig = async (): Promise<{
      policyType: DomainPolicyType;
      settings: Partial<ExtensionSettings>;
      customRules: CustomDetectorRule[];
    }> => {
      let policyType: DomainPolicyType = 'default';
      let settings: Partial<ExtensionSettings> = {};
      let customRules: CustomDetectorRule[] = [];

      try {
        const [policyResponse, settingsResponse, customResponse] = await Promise.all([
          browser.runtime.sendMessage({
            type: 'LEAKLENS_GET_DOMAIN_POLICY',
            origin: pageOrigin,
          }),
          browser.runtime.sendMessage({ type: 'LEAKLENS_GET_SETTINGS' }),
          browser.runtime.sendMessage({ type: 'LEAKLENS_GET_CUSTOM_DETECTORS' }),
        ]);

        if (policyResponse && typeof policyResponse === 'object' && 'policyType' in policyResponse) {
          policyType = (policyResponse as { policyType: DomainPolicyType }).policyType;
        }
        if (settingsResponse && typeof settingsResponse === 'object') {
          settings = settingsResponse as Partial<ExtensionSettings>;
        }
        if (
          customResponse &&
          typeof customResponse === 'object' &&
          'customDetectors' in customResponse &&
          Array.isArray((customResponse as { customDetectors: unknown }).customDetectors)
        ) {
          customRules = (customResponse as { customDetectors: CustomDetectorRule[] }).customDetectors;
        }
      } catch {
        // Service worker starting or unavailable — use safe defaults
      }

      return { policyType, settings, customRules };
    };

    const applyConfig = async () => {
      // Guard against orphaned content script after extension reload
      if (!browser.runtime?.id) {
        observer?.stop();
        badge.destroy();
        return;
      }

      const { policyType, settings, customRules } = await loadConfig();
      const shouldRun = settings.enabled !== false && policyType !== 'excluded';
      const badgeEnabled = settings.badgeEnabled !== false;

      badge.setEnabled(badgeEnabled);

      if (!shouldRun) {
        observer?.stop();
        observer = null;
        return;
      }

      const registry = buildRegistry(settings.detectorsEnabled ?? {}, customRules);
      const engine = new DetectionEngine(registry);

      observer?.stop();
      observer = new FieldObserver(policyType, engine, badge, modal);
      observer.start();
    };

    await applyConfig();

    const onStorageChange = (
      changes: Record<string, unknown>,
      area: string,
    ) => {
      if (area !== 'local' && area !== 'managed') return;
      if ('settings' in changes || 'domainPolicies' in changes || 'customDetectors' in changes) {
        void applyConfig();
      }
    };

    browser.storage.onChanged.addListener(onStorageChange);

    win.__leaklensTeardown = () => {
      observer?.stop();
      observer = null;
      badge.destroy();
      try {
        browser.storage.onChanged.removeListener(onStorageChange);
      } catch {
        // Ignore invalidated context
      }
    };
  },
});
