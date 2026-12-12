// LeakLens — Manifest, Permissions, Options & Enterprise Schema Configuration Tests (P2 #15–18)

import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const ROOT = resolve(__dirname, '../../..');

describe('Extension configuration invariants', () => {
  it('configures open_in_tab=true in options entrypoint HTML (P2 #18)', () => {
    const html = readFileSync(resolve(ROOT, 'entrypoints/options/index.html'), 'utf8');
    expect(html).toMatch(/<meta\s+name="manifest\.open_in_tab"\s+content="true"\s*\/?>/i);
  });

  it('removes unused warning entrypoint and web_accessible_resources exposure (P2 #16)', () => {
    expect(existsSync(resolve(ROOT, 'entrypoints/warning'))).toBe(false);
    const wxtConfig = readFileSync(resolve(ROOT, 'wxt.config.ts'), 'utf8');
    expect(wxtConfig).not.toContain('warning.html');
    expect(wxtConfig).not.toContain('web_accessible_resources');
  });

  it('provides a valid Chrome managed_schema.json and declares it in wxt.config.ts (P2 #15)', () => {
    const schemaPath = resolve(ROOT, 'public/managed_schema.json');
    expect(existsSync(schemaPath)).toBe(true);

    const parsed = JSON.parse(readFileSync(schemaPath, 'utf8')) as {
      type?: string;
      additionalProperties?: unknown;
      properties?: Record<string, { type?: string; $ref?: string }>;
    };
    expect(parsed.type).toBe('object');
    expect(parsed.additionalProperties).toBeUndefined();
    expect(parsed.properties?.['settings']?.type).toBe('object');
    expect(parsed.properties?.['domainPolicies']?.type).toBe('object');
    expect(parsed.properties?.['customDetectors']?.type).toBe('array');

    const wxtConfig = readFileSync(resolve(ROOT, 'wxt.config.ts'), 'utf8');
    expect(wxtConfig).toContain('managed_schema');
  });

  it('declares only minimal required permissions without unused tabs/scripting/alarms/optional_host_permissions (P2 #17)', () => {
    const wxtConfig = readFileSync(resolve(ROOT, 'wxt.config.ts'), 'utf8');
    expect(wxtConfig).not.toContain('optional_host_permissions');
    expect(wxtConfig).not.toMatch(/permissions:\s*\[[^\]]*['"]tabs['"]/);
    expect(wxtConfig).not.toMatch(/permissions:\s*\[[^\]]*['"]scripting['"]/);
    expect(wxtConfig).not.toMatch(/permissions:\s*\[[^\]]*['"]alarms['"]/);
  });
});
