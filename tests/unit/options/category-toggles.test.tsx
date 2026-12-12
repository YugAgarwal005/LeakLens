// @vitest-environment jsdom
// LeakLens — Options Detectors Tab Per-Category Toggle Tests (P2 #13)

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import OptionsApp from '../../../entrypoints/options/OptionsApp.js';

describe('OptionsApp — detector category toggles', () => {
  let container: HTMLDivElement;
  let root: Root | null = null;

  beforeEach(() => {
    (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
    container = document.createElement('div');
    document.body.appendChild(container);

    const localStore: Record<string, unknown> = {};
    (globalThis as unknown as { browser: unknown }).browser = {
      runtime: {
        id: 'test-ext-id',
        getURL: (p: string) => p,
      },
      storage: {
        local: {
          get: vi.fn(async () => ({ ...localStore })),
          set: vi.fn(async (patch: Record<string, unknown>) => {
            Object.assign(localStore, patch);
          }),
          clear: vi.fn(async () => {}),
        },
        managed: {
          get: vi.fn(async () => ({})),
        },
        onChanged: {
          addListener: vi.fn(),
          removeListener: vi.fn(),
        },
      },
    };
  });

  afterEach(async () => {
    await act(async () => {
      root?.unmount();
    });
    container.remove();
  });

  it('shows exactly one toggle per built-in category and lists everything each category covers', async () => {
    await act(async () => {
      root = createRoot(container);
      root.render(<OptionsApp />);
    });

    const detectorsTab = container.querySelector('#tab-detectors') as HTMLButtonElement | null;
    expect(detectorsTab).not.toBeNull();

    await act(async () => {
      detectorsTab!.click();
    });

    const grid = container.querySelector('.detector-grid');
    expect(grid).not.toBeNull();

    const toggles = Array.from(grid!.querySelectorAll<HTMLInputElement>('input[type="checkbox"]'));
    // 6 built-in categories (IDENTITY_GOV_IN, PAYMENT_CARD, PAYMENT_UPI, PAYMENT_BANK, AUTH_SECRET, PERSONAL_CONTACT)
    expect(toggles).toHaveLength(6);

    const gridText = grid!.textContent ?? '';
    expect(gridText).toContain('Aadhaar');
    expect(gridText).toContain('PAN');
    expect(gridText).toContain('API');
    expect(gridText).toContain('Password');
    expect(gridText).toContain('Email');
    expect(gridText).toContain('Phone');
  });
});
