// LeakLens — MessageRouter, SessionCounter, PolicyManager & StorageManager Unit Tests

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { SessionCounter } from '../../../src/background/SessionCounter.js';
import { MessageRouter } from '../../../src/background/MessageRouter.js';
import { PolicyManager } from '../../../src/core/policy/PolicyManager.js';
import { StorageManager } from '../../../src/core/storage/StorageManager.js';
import { DEFAULT_STORAGE } from '../../../src/core/storage/schema.js';

function createMockBrowserStorage() {
  let localStore: Record<string, unknown> = {};
  let managedStore: Record<string, unknown> = {};

  (globalThis as unknown as { browser: unknown }).browser = {
    runtime: { id: 'test-ext-id' },
    storage: {
      local: {
        get: vi.fn(async () => ({ ...localStore })),
        set: vi.fn(async (patch: Record<string, unknown>) => {
          localStore = { ...localStore, ...patch };
        }),
        clear: vi.fn(async () => {
          localStore = {};
        }),
      },
      managed: {
        get: vi.fn(async () => ({ ...managedStore })),
      },
    },
  };

  return {
    setLocal: (v: Record<string, unknown>) => {
      localStore = v;
    },
    setManaged: (v: Record<string, unknown>) => {
      managedStore = v;
    },
    getLocal: () => localStore,
  };
}

describe('StorageManager + PolicyManager + MessageRouter', () => {
  let storeMock: ReturnType<typeof createMockBrowserStorage>;

  beforeEach(() => {
    storeMock = createMockBrowserStorage();
    StorageManager.getInstance().invalidateCache();
  });

  it('loads DEFAULT_STORAGE when local storage is empty', async () => {
    const schema = await StorageManager.getInstance().load();
    expect(schema).toEqual(DEFAULT_STORAGE);
  });

  it('preserves partial local settings even when schemaVersion was omitted', async () => {
    storeMock.setLocal({ settings: { enabled: false, badgeEnabled: false } });
    const schema = await StorageManager.getInstance().load();
    expect(schema.settings.enabled).toBe(false);
    expect(schema.settings.badgeEnabled).toBe(false);
    expect(schema.settings.detectorsEnabled.IDENTITY_GOV_IN).toBe(true);
  });

  it('applies managed policy overrides on top of local settings', async () => {
    storeMock.setLocal({ schemaVersion: 1, domainPolicies: { trusted: ['a.com'], excluded: [], stricter: [] } });
    storeMock.setManaged({ domainPolicies: { trusted: ['corp.com'], excluded: ['evil.com'], stricter: [] } });
    const policyMgr = new PolicyManager(StorageManager.getInstance());
    expect(await policyMgr.resolve('https://evil.com/page')).toBe('excluded');
  });

  it('resolves policy precedence: excluded > trusted > stricter > default', async () => {
    storeMock.setLocal({
      schemaVersion: 1,
      domainPolicies: {
        excluded: ['both.com'],
        trusted: ['both.com', 'bank.com'],
        stricter: ['bank.com', 'leak.com'],
      },
    });
    const policyMgr = new PolicyManager(StorageManager.getInstance());
    expect(await policyMgr.resolve('https://both.com')).toBe('excluded');
    expect(await policyMgr.resolve('https://bank.com')).toBe('trusted');
    expect(await policyMgr.resolve('https://leak.com')).toBe('stricter');
    expect(await policyMgr.resolve('https://google.com')).toBe('default');
  });

  it('treats all origins as excluded when globally disabled', async () => {
    await StorageManager.getInstance().updateSettings({ enabled: false });
    const policyMgr = new PolicyManager(StorageManager.getInstance());
    expect(await policyMgr.resolve('https://google.com')).toBe('excluded');
  });

  it('MessageRouter validates sender, updates SessionCounter, and ignores deprecated approval messages', async () => {
    const counter = new SessionCounter();
    const policyMgr = new PolicyManager(StorageManager.getInstance());
    const router = new MessageRouter(counter, policyMgr);

    // Untrusted extension sender rejected
    const bad = await router.handle(
      { type: 'LEAKLENS_GET_SESSION_COUNTS' },
      { id: 'other-ext-id' },
    );
    expect(bad).toBeUndefined();

    // Oversized message rejected (defense-in-depth against raw value leaks)
    const huge = await router.handle(
      { type: 'LEAKLENS_GET_DOMAIN_POLICY', origin: 'https://a.com/' + 'x'.repeat(2100) },
      { id: 'test-ext-id', tab: { id: 1 } },
    );
    expect(huge).toBeUndefined();

    // Valid warning increment
    await router.handle(
      { type: 'LEAKLENS_WARNING_DETECTED', tabId: -1, category: 'IDENTITY_GOV_IN', riskLevel: 'high' },
      { id: 'test-ext-id', tab: { id: 1 } },
    );
    const countsRes = (await router.handle(
      { type: 'LEAKLENS_GET_SESSION_COUNTS' },
      { id: 'test-ext-id' },
    )) as { total: number; counts: Record<string, number> };
    expect(countsRes.total).toBe(1);
    expect(countsRes.counts['IDENTITY_GOV_IN']).toBe(1);

    // Deprecated background approval messages must be ignored after single-use in-memory transition
    const legacyRecord = await router.handle(
      { type: 'LEAKLENS_RECORD_APPROVAL', tabId: -1, actionId: 'https://example.com|q' },
      { id: 'test-ext-id', tab: { id: 42 } },
    );
    const legacyCheck = await router.handle(
      { type: 'LEAKLENS_CHECK_APPROVAL', tabId: -1, actionId: 'https://example.com|q' },
      { id: 'test-ext-id', tab: { id: 42 } },
    );
    expect(legacyRecord).toBeUndefined();
    expect(legacyCheck).toBeUndefined();
  });

  it('serves customDetectors overlaid with storage.managed via LEAKLENS_GET_CUSTOM_DETECTORS', async () => {
    const managedRule = {
      id: 'corp-emp-id',
      name: 'Corp Emp ID',
      category: 'CUSTOM',
      region: 'IN',
      severity: 'high',
      pattern: 'CORP-[0-9]{6}',
      flags: '',
      requireContext: [],
      luhnValidate: false,
      enabled: true,
    };
    storeMock.setLocal({ schemaVersion: 1, customDetectors: [] });
    storeMock.setManaged({ customDetectors: [managedRule] });

    const counter = new SessionCounter();
    const policyMgr = new PolicyManager(StorageManager.getInstance());
    const router = new MessageRouter(counter, policyMgr);

    const res = (await router.handle(
      { type: 'LEAKLENS_GET_CUSTOM_DETECTORS' },
      { id: 'test-ext-id', tab: { id: 1 } },
    )) as { customDetectors?: Array<{ id: string }> } | undefined;

    expect(res?.customDetectors).toHaveLength(1);
    expect(res?.customDetectors?.[0]?.id).toBe('corp-emp-id');
  });
});
