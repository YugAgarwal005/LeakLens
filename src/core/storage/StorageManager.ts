// LeakLens — StorageManager
// Abstraction over browser.storage.local and browser.storage.managed.
//
// Rules enforced by this module:
// - Raw field values (RawFieldValue) are NEVER accepted as arguments.
// - All data written is validated through StorageSchemaValidator before persistence.
// - browser.storage.managed (enterprise) values take precedence over local values.
// - Schema migrations are applied sequentially and safely.

import type { StorageSchema, ExtensionSettings, DomainPoliciesConfig, CustomDetectorRule } from '../types/index.js';
import {
  StorageSchemaValidator,
  DataCategorySchema,
  DomainSchema,
  CustomDetectorRuleSchema,
  DEFAULT_STORAGE,
} from './schema.js';

export const STORAGE_BACKUP_KEY = 'leaklens_storage_backup';

const MAX_DOMAINS_PER_LIST = 500;
const MAX_CUSTOM_RULES = 100;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

interface SanitizeResult {
  sanitized: Record<string, unknown>;
  hadInvalid: boolean;
}

function sanitizeSettingsLayer(raw: unknown): { sanitized: Record<string, unknown> | undefined; hadInvalid: boolean } {
  if (!isPlainObject(raw)) {
    return { sanitized: undefined, hadInvalid: true };
  }

  let hadInvalid = false;
  const clean: Record<string, unknown> = {};

  if ('enabled' in raw) {
    if (typeof raw['enabled'] === 'boolean') {
      clean['enabled'] = raw['enabled'];
    } else {
      hadInvalid = true;
    }
  }

  if ('badgeEnabled' in raw) {
    if (typeof raw['badgeEnabled'] === 'boolean') {
      clean['badgeEnabled'] = raw['badgeEnabled'];
    } else {
      hadInvalid = true;
    }
  }

  if ('detectorsEnabled' in raw) {
    if (!isPlainObject(raw['detectorsEnabled'])) {
      hadInvalid = true;
    } else {
      const cleanMap: Record<string, boolean> = {};
      for (const [cat, val] of Object.entries(raw['detectorsEnabled'])) {
        if (DataCategorySchema.safeParse(cat).success && typeof val === 'boolean') {
          cleanMap[cat] = val;
        } else {
          hadInvalid = true;
        }
      }
      if (Object.keys(cleanMap).length > 0) {
        clean['detectorsEnabled'] = cleanMap;
      }
    }
  }

  return { sanitized: Object.keys(clean).length > 0 ? clean : undefined, hadInvalid };
}

function sanitizeDomainList(raw: unknown): { list: string[] | undefined; hadInvalid: boolean } {
  if (!Array.isArray(raw)) {
    return { list: undefined, hadInvalid: true };
  }

  let hadInvalid = raw.length > MAX_DOMAINS_PER_LIST;
  const clean: string[] = [];
  for (const item of raw) {
    if (clean.length >= MAX_DOMAINS_PER_LIST) break;
    const parsed = DomainSchema.safeParse(item);
    if (parsed.success) {
      clean.push(parsed.data);
    } else {
      hadInvalid = true;
    }
  }
  return { list: clean, hadInvalid };
}

function sanitizeDomainPoliciesLayer(raw: unknown): { sanitized: Record<string, unknown> | undefined; hadInvalid: boolean } {
  if (!isPlainObject(raw)) {
    return { sanitized: undefined, hadInvalid: true };
  }

  let hadInvalid = false;
  const clean: Record<string, unknown> = {};
  for (const key of ['trusted', 'excluded', 'stricter'] as const) {
    if (!(key in raw)) continue;
    const res = sanitizeDomainList(raw[key]);
    if (res.hadInvalid) hadInvalid = true;
    if (res.list !== undefined) {
      clean[key] = res.list;
    }
  }

  return { sanitized: Object.keys(clean).length > 0 ? clean : undefined, hadInvalid };
}

function sanitizeCustomDetectors(raw: unknown): { rules: CustomDetectorRule[] | undefined; hadInvalid: boolean } {
  if (!Array.isArray(raw)) {
    return { rules: undefined, hadInvalid: true };
  }

  let hadInvalid = raw.length > MAX_CUSTOM_RULES;
  const clean: CustomDetectorRule[] = [];
  for (const item of raw) {
    if (clean.length >= MAX_CUSTOM_RULES) break;
    const parsed = CustomDetectorRuleSchema.safeParse(item);
    if (parsed.success) {
      clean.push(parsed.data);
    } else {
      hadInvalid = true;
    }
  }
  return { rules: clean, hadInvalid };
}

function sanitizePartialLayer(raw: Record<string, unknown>): SanitizeResult {
  let hadInvalid = false;
  const sanitized: Record<string, unknown> = {};

  if ('schemaVersion' in raw) {
    if (raw['schemaVersion'] === 1) {
      sanitized['schemaVersion'] = 1;
    } else {
      hadInvalid = true;
      sanitized['schemaVersion'] = 1;
    }
  }

  if ('settings' in raw) {
    const res = sanitizeSettingsLayer(raw['settings']);
    if (res.hadInvalid) hadInvalid = true;
    if (res.sanitized) sanitized['settings'] = res.sanitized;
  }

  if ('domainPolicies' in raw) {
    const res = sanitizeDomainPoliciesLayer(raw['domainPolicies']);
    if (res.hadInvalid) hadInvalid = true;
    if (res.sanitized) sanitized['domainPolicies'] = res.sanitized;
  }

  if ('customDetectors' in raw) {
    const res = sanitizeCustomDetectors(raw['customDetectors']);
    if (res.hadInvalid) hadInvalid = true;
    if (res.rules !== undefined) sanitized['customDetectors'] = res.rules;
  }

  return { sanitized, hadInvalid };
}

// ---------------------------------------------------------------------------
// Migration definitions
// ---------------------------------------------------------------------------

type MigrationFn = (_raw: Record<string, unknown>) => Record<string, unknown>;

/** Add new migrations here as {fromVersion, migrate} entries. */
const MIGRATIONS: { fromVersion: number; migrate: MigrationFn }[] = [
  // Future: { fromVersion: 1, migrate: (data) => ({ ...data, schemaVersion: 2, ... }) },
];

function applyMigrations(raw: Record<string, unknown>): Record<string, unknown> {
  let current = { ...raw };
  const currentVersion = typeof current['schemaVersion'] === 'number' ? current['schemaVersion'] : 0;

  for (const migration of MIGRATIONS) {
    if (migration.fromVersion === currentVersion) {
      current = migration.migrate(current);
    }
  }

  return current;
}

// ---------------------------------------------------------------------------
// StorageManager
// ---------------------------------------------------------------------------

export class StorageManager {
  private static instance: StorageManager | null = null;
  private cachedSchema: StorageSchema | null = null;

  static getInstance(): StorageManager {
    if (!StorageManager.instance) {
      StorageManager.instance = new StorageManager();
    }
    return StorageManager.instance;
  }

  /** Load the full storage schema, applying migrations if needed.
   *  Managed policy values overlay local values where present.
   */
  async load(): Promise<StorageSchema> {
    // Load local storage (excluding any recovery backup snapshot)
    const localRaw = ((await browser.storage.local.get(null)) as Record<string, unknown> | undefined) ?? {};
    const { [STORAGE_BACKUP_KEY]: _existingBackup, ...localWithoutBackup } = localRaw;

    // Load managed storage (enterprise policy) — fail gracefully if unavailable
    let managedRaw: Record<string, unknown> = {};
    try {
      if (browser.storage.managed) {
        managedRaw = ((await browser.storage.managed.get(null)) as Record<string, unknown> | undefined) ?? {};
      }
    } catch {
      // browser.storage.managed may not be available in all browsers/environments
      managedRaw = {};
    }

    // Apply migrations to local data; preserve partial keys even if schemaVersion was omitted
    const hasLocalData = Object.keys(localWithoutBackup).length > 0;
    const migratedLocal =
      localWithoutBackup['schemaVersion'] !== undefined
        ? applyMigrations(localWithoutBackup)
        : hasLocalData
        ? { ...localWithoutBackup, schemaVersion: 1 }
        : {};

    // Selectively validate local & managed layers so one corrupt entry never wipes valid data
    const localSanitized = hasLocalData
      ? sanitizePartialLayer(migratedLocal)
      : { sanitized: {}, hadInvalid: false };
    const managedSanitized =
      Object.keys(managedRaw).length > 0
        ? sanitizePartialLayer(managedRaw)
        : { sanitized: {}, hadInvalid: false };

    if (localSanitized.hadInvalid) {
      const repairedLocal = deepMerge(
        DEFAULT_STORAGE as unknown as Record<string, unknown>,
        localSanitized.sanitized,
      );
      const localParse = StorageSchemaValidator.safeParse(repairedLocal);
      const safeLocalToWrite = localParse.success ? (localParse.data as Record<string, unknown>) : (DEFAULT_STORAGE as unknown as Record<string, unknown>);

      console.warn('[LeakLens] Dropped invalid local storage entries while keeping valid data and backup.');
      await browser.storage.local.set({
        ...safeLocalToWrite,
        [STORAGE_BACKUP_KEY]: {
          backedUpAt: Date.now(),
          reason: 'validation_recovery',
          raw: localWithoutBackup,
        },
      });
    }

    if (managedSanitized.hadInvalid) {
      console.warn('[LeakLens] Dropped invalid managed policy entries while keeping valid settings.');
    }

    // Merge: managed values take precedence over local values
    const merged = deepMerge(
      DEFAULT_STORAGE as unknown as Record<string, unknown>,
      localSanitized.sanitized,
      managedSanitized.sanitized,
    );

    const parseResult = StorageSchemaValidator.safeParse(merged);
    if (!parseResult.success) {
      console.warn('[LeakLens] Merged storage validation failed, using defaults in memory:', parseResult.error.message);
      this.cachedSchema = DEFAULT_STORAGE;
      return DEFAULT_STORAGE;
    }

    this.cachedSchema = parseResult.data as StorageSchema;
    return this.cachedSchema;
  }

  /** Get the cached schema (loads if not yet loaded) */
  async get(): Promise<StorageSchema> {
    if (!this.cachedSchema) {
      return this.load();
    }
    return this.cachedSchema;
  }

  /** Update extension settings */
  async updateSettings(settings: Partial<ExtensionSettings>): Promise<void> {
    const current = await this.get();
    const updated: StorageSchema = {
      ...current,
      settings: { ...current.settings, ...settings },
    };
    await this.save(updated);
  }

  /** Update domain policies */
  async updateDomainPolicies(policies: Partial<DomainPoliciesConfig>): Promise<void> {
    const current = await this.get();
    const updated: StorageSchema = {
      ...current,
      domainPolicies: { ...current.domainPolicies, ...policies },
    };
    await this.save(updated);
  }

  /** Replace all custom detector rules (validated on import) */
  async setCustomDetectors(rules: readonly CustomDetectorRule[]): Promise<void> {
    const current = await this.get();
    const updated: StorageSchema = {
      ...current,
      customDetectors: rules,
    };
    await this.save(updated);
  }

  /** Reset storage to defaults */
  async reset(): Promise<void> {
    await browser.storage.local.clear();
    await browser.storage.local.set(DEFAULT_STORAGE as unknown as Record<string, unknown>);
    this.cachedSchema = DEFAULT_STORAGE;
  }

  /** Invalidate the in-memory cache (call after storage.onChanged fires) */
  invalidateCache(): void {
    this.cachedSchema = null;
  }

  // ---------------------------------------------------------------------------
  // Private helpers
  // ---------------------------------------------------------------------------

  private async save(schema: StorageSchema): Promise<void> {
    // Re-validate before saving
    const parseResult = StorageSchemaValidator.safeParse(schema);
    if (!parseResult.success) {
      throw new Error(`[LeakLens] Attempted to save invalid storage schema: ${parseResult.error.message}`);
    }
    await browser.storage.local.set(parseResult.data as unknown as Record<string, unknown>);
    this.cachedSchema = parseResult.data as StorageSchema;
  }
}

// ---------------------------------------------------------------------------
// Deep merge utility (only merges plain objects, not arrays)
// ---------------------------------------------------------------------------

function deepMerge(...objects: Record<string, unknown>[]): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const obj of objects) {
    for (const [key, value] of Object.entries(obj)) {
      const existing = result[key];
      if (
        typeof value === 'object' &&
        value !== null &&
        !Array.isArray(value) &&
        typeof existing === 'object' &&
        existing !== null &&
        !Array.isArray(existing)
      ) {
        result[key] = deepMerge(existing as Record<string, unknown>, value as Record<string, unknown>);
      } else {
        result[key] = value;
      }
    }
  }
  return result;
}
