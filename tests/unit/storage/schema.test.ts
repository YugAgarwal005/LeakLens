// LeakLens — StorageManager Unit Tests
// Tests schema validation, migration framework, and default loading.

import { describe, it, expect, beforeEach, vi } from 'vitest';
import type { StorageSchema } from '../../../src/core/types/index.js';
import { DEFAULT_STORAGE, CustomDetectorRuleSchema } from '../../../src/core/storage/schema.js';
import { StorageManager } from '../../../src/core/storage/StorageManager.js';

// ---------------------------------------------------------------------------
// Schema validation tests (using Zod validators directly)
// ---------------------------------------------------------------------------

describe('CustomDetectorRuleSchema validation', () => {
  const validRule = {
    id: 'acme-employee-id-v1',
    name: 'ACME Employee ID',
    category: 'CUSTOM' as const,
    region: 'GLOBAL' as const,
    severity: 'medium' as const,
    pattern: 'ACME-[0-9]{6}',
    flags: '' as const,
    requireContext: ['employee'],
    luhnValidate: false,
    enabled: true,
  };

  it('accepts a valid custom detector rule', () => {
    const result = CustomDetectorRuleSchema.safeParse(validRule);
    expect(result.success).toBe(true);
  });

  it('rejects a rule with an empty pattern', () => {
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, pattern: '' });
    expect(result.success).toBe(false);
  });

  it('rejects a rule whose pattern matches the empty string', () => {
    // Pattern ".*" matches empty string — high DoS risk
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, pattern: '.*' });
    expect(result.success).toBe(false);
  });

  it('rejects a pattern longer than 500 characters', () => {
    const longPattern = 'A'.repeat(501);
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, pattern: longPattern });
    expect(result.success).toBe(false);
  });

  it('rejects a rule with an invalid regex pattern', () => {
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, pattern: '[invalid(' });
    expect(result.success).toBe(false);
  });

  it('rejects a rule with disallowed regex flags', () => {
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, flags: 'g' });
    expect(result.success).toBe(false);
  });

  it('accepts the "i" flag', () => {
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, flags: 'i' });
    expect(result.success).toBe(true);
  });

  it('rejects an ID with uppercase characters', () => {
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, id: 'Invalid-ID' });
    expect(result.success).toBe(false);
  });

  it('rejects an ID with special characters', () => {
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, id: 'invalid id!' });
    expect(result.success).toBe(false);
  });

  it('rejects more than 100 context strings', () => {
    const manyContexts = Array.from({ length: 101 }, (_, i) => `context-${i}`);
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, requireContext: manyContexts });
    expect(result.success).toBe(false);
  });

  it('rejects an invalid category', () => {
    const result = CustomDetectorRuleSchema.safeParse({ ...validRule, category: 'INVALID_CATEGORY' });
    expect(result.success).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Default storage structure
// ---------------------------------------------------------------------------

describe('DEFAULT_STORAGE', () => {
  it('has schemaVersion 1', () => {
    expect(DEFAULT_STORAGE.schemaVersion).toBe(1);
  });

  it('has extension enabled by default', () => {
    expect(DEFAULT_STORAGE.settings.enabled).toBe(true);
  });

  it('has badge enabled by default', () => {
    expect(DEFAULT_STORAGE.settings.badgeEnabled).toBe(true);
  });

  it('has all detectors enabled by default', () => {
    const { detectorsEnabled } = DEFAULT_STORAGE.settings;
    const categories = [
      'IDENTITY_GOV_IN',
      'PAYMENT_CARD',
      'PAYMENT_UPI',
      'PAYMENT_BANK',
      'PERSONAL_CONTACT',
      'AUTH_SECRET',
      'CUSTOM',
    ];
    for (const cat of categories) {
      expect(detectorsEnabled[cat as keyof typeof detectorsEnabled]).toBe(true);
    }
  });

  it('has empty domain lists by default', () => {
    const { domainPolicies } = DEFAULT_STORAGE;
    expect(domainPolicies.trusted).toHaveLength(0);
    expect(domainPolicies.excluded).toHaveLength(0);
    expect(domainPolicies.stricter).toHaveLength(0);
  });

  it('has no custom detectors by default', () => {
    expect(DEFAULT_STORAGE.customDetectors).toHaveLength(0);
  });
});

describe('StorageManager — selective recovery and backup', () => {
  const validRule = {
    id: 'emp-id-v1',
    name: 'Employee ID',
    category: 'CUSTOM' as const,
    region: 'GLOBAL' as const,
    severity: 'medium' as const,
    pattern: 'EMP-[0-9]{6}',
    flags: '' as const,
    requireContext: [],
    luhnValidate: false,
    enabled: true,
  };

  let localStore: Record<string, unknown>;
  let managedStore: Record<string, unknown>;
  let clearSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    localStore = {};
    managedStore = {};
    clearSpy = vi.fn(async () => {
      localStore = {};
    });

    (globalThis as unknown as { browser: unknown }).browser = {
      runtime: { id: 'test-ext-id' },
      storage: {
        local: {
          get: vi.fn(async () => ({ ...localStore })),
          set: vi.fn(async (patch: Record<string, unknown>) => {
            localStore = { ...localStore, ...patch };
          }),
          clear: clearSpy,
        },
        managed: {
          get: vi.fn(async () => ({ ...managedStore })),
        },
      },
    };
    StorageManager.getInstance().invalidateCache();
  });

  it('drops only invalid domain/rule entries on load while preserving valid data and saving a backup', async () => {
    localStore = {
      schemaVersion: 1,
      settings: {
        enabled: true,
        badgeEnabled: false,
        detectorsEnabled: {
          IDENTITY_GOV_IN: false,
          PAYMENT_CARD: true,
          PAYMENT_UPI: true,
          PAYMENT_BANK: true,
          PERSONAL_CONTACT: true,
          AUTH_SECRET: true,
          CUSTOM: true,
        },
      },
      domainPolicies: {
        trusted: ['bank.example.com', 'not a valid domain!!'],
        excluded: ['internal.example.org'],
        stricter: ['-bad-leading-hyphen.com', 'strict.example.com'],
      },
      customDetectors: [
        validRule,
        { ...validRule, id: 'bad-rule', pattern: '.*' }, // empty-match pattern fails validation
      ],
    };

    const loaded = await StorageManager.getInstance().load();

    expect(clearSpy).not.toHaveBeenCalled();
    expect(loaded.settings.badgeEnabled).toBe(false);
    expect(loaded.settings.detectorsEnabled.IDENTITY_GOV_IN).toBe(false);
    expect(loaded.domainPolicies.trusted).toEqual(['bank.example.com']);
    expect(loaded.domainPolicies.excluded).toEqual(['internal.example.org']);
    expect(loaded.domainPolicies.stricter).toEqual(['strict.example.com']);
    expect(loaded.customDetectors).toHaveLength(1);
    expect(loaded.customDetectors[0]?.id).toBe('emp-id-v1');

    const backup = localStore['leaklens_storage_backup'] as { raw?: Record<string, unknown> } | undefined;
    expect(backup).toBeDefined();
    expect((backup?.raw?.['customDetectors'] as unknown[])?.length).toBe(2);

    // Subsequent load should stay clean without wiping preserved data or backup
    StorageManager.getInstance().invalidateCache();
    const reloaded = await StorageManager.getInstance().load();
    expect(reloaded.domainPolicies.trusted).toEqual(['bank.example.com']);
    expect(reloaded.customDetectors).toHaveLength(1);
    expect(localStore['leaklens_storage_backup']).toBeDefined();
  });

  it('drops invalid entries from managed storage without wiping valid local data', async () => {
    localStore = {
      schemaVersion: 1,
      domainPolicies: { trusted: ['local.example.com'], excluded: [], stricter: [] },
      customDetectors: [],
    };
    managedStore = {
      domainPolicies: { excluded: ['bad domain!!', 'corp-blocked.example.com'] },
    };

    const loaded = await StorageManager.getInstance().load();
    expect(loaded.domainPolicies.excluded).toEqual(['corp-blocked.example.com']);
    expect(loaded.domainPolicies.trusted).toEqual(['local.example.com']);
  });
});
