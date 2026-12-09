// LeakLens — SessionCounter
// Tracks per-category warning counts for the current browser session.
//
// Design:
// - All state is in-memory / volatile browser.storage.session ONLY (never written to disk).
// - Counts are by category only — no URLs, no field content, no timestamps per event.
// - Synchronizes with chrome.storage.session when available so counts survive
//   MV3 service worker sleep while still clearing completely on browser close.

import type { DataCategory } from '../core/types/index.js';

const SESSION_KEY = 'leaklens_session_counts';

interface SessionSnapshot {
  counts: Partial<Record<DataCategory, number>>;
  total: number;
}

export class SessionCounter {
  private counts = new Map<DataCategory, number>();
  private total = 0;

  /**
   * Hydrate counts from volatile browser.storage.session after an MV3 SW restart.
   */
  async hydrate(): Promise<void> {
    try {
      if (typeof browser === 'undefined' || !browser.storage?.session) return;
      const data = (await browser.storage.session.get(SESSION_KEY)) as Record<string, unknown>;
      const snap = data?.[SESSION_KEY] as SessionSnapshot | undefined;
      if (!snap || typeof snap !== 'object') return;

      this.counts.clear();
      this.total = typeof snap.total === 'number' ? snap.total : 0;
      if (snap.counts && typeof snap.counts === 'object') {
        for (const [k, v] of Object.entries(snap.counts)) {
          if (typeof v === 'number' && v > 0) {
            this.counts.set(k as DataCategory, v);
          }
        }
      }
    } catch {
      // storage.session unavailable
    }
  }

  /**
   * Increment the warning count for a given category.
   * Only call this with a DataCategory — never pass field values.
   */
  increment(category: DataCategory): void {
    const current = this.counts.get(category) ?? 0;
    this.counts.set(category, current + 1);
    this.total++;
    this.persist();
  }

  /** Get the count for a specific category */
  getCount(category: DataCategory): number {
    return this.counts.get(category) ?? 0;
  }

  /** Get all category counts as a plain object */
  getCounts(): Partial<Record<DataCategory, number>> {
    return Object.fromEntries(this.counts.entries()) as Partial<Record<DataCategory, number>>;
  }

  /** Get the total warning count across all categories */
  getTotal(): number {
    return this.total;
  }

  /** Reset all counts */
  reset(): void {
    this.counts.clear();
    this.total = 0;
    this.persist();
  }

  private persist(): void {
    try {
      if (typeof browser === 'undefined' || !browser.storage?.session) return;
      void browser.storage.session
        .set({ [SESSION_KEY]: { counts: this.getCounts(), total: this.total } })
        .catch(() => {});
    } catch {
      // storage.session unavailable
    }
  }
}
