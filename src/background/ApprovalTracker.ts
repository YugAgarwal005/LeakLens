// LeakLens — ApprovalTracker
// Manages per-tab, per-action "Take Risk" approvals.
//
// Security properties:
// - Approvals are scoped to a specific {tabId, actionId} pair.
// - Approvals expire after APPROVAL_TTL_MS milliseconds.
// - Approvals are invalidated when a tab navigates.
// - No raw field values or page content are stored here.
// - Persisted only in volatile memory / browser.storage.session (cleared on browser close).

import type { ApprovalRecord } from '../core/types/index.js';

/** Approval time-to-live: 5 minutes */
const APPROVAL_TTL_MS = 5 * 60 * 1000;
const SESSION_KEY = 'leaklens_session_approvals';

export class ApprovalTracker {
  /** In-memory store mirrored to volatile browser.storage.session (never local disk). */
  private approvals = new Map<string, ApprovalRecord>();

  /** Restore active approvals after an MV3 service worker restart. */
  async hydrate(): Promise<void> {
    try {
      if (typeof browser === 'undefined' || !browser.storage?.session) return;
      const data = (await browser.storage.session.get(SESSION_KEY)) as Record<string, unknown>;
      const entries = data?.[SESSION_KEY] as [string, ApprovalRecord][] | undefined;
      if (!Array.isArray(entries)) return;

      const now = Date.now();
      this.approvals.clear();
      for (const [k, record] of entries) {
        if (record && typeof record.expiresAt === 'number' && now <= record.expiresAt) {
          this.approvals.set(k, record);
        }
      }
    } catch {
      // storage.session unavailable
    }
  }

  /**
   * Record a new approval for a {tabId, actionId} pair.
   *
   * @param tabId - The browser tab ID.
   * @param actionId - A hash derived from {formActionOrigin, sortedFieldNames}.
   *                   Must NOT contain raw field values.
   */
  record(tabId: number, actionId: string): void {
    const now = Date.now();
    const record: ApprovalRecord = {
      tabId,
      actionId,
      grantedAt: now,
      expiresAt: now + APPROVAL_TTL_MS,
    };
    this.approvals.set(this.key(tabId, actionId), record);
    this.persist();
  }

  /**
   * Check if a valid, non-expired approval exists for the given pair.
   *
   * @returns true only if an approval exists AND has not expired.
   */
  isApproved(tabId: number, actionId: string): boolean {
    const record = this.approvals.get(this.key(tabId, actionId));
    if (!record) return false;

    if (Date.now() > record.expiresAt) {
      this.approvals.delete(this.key(tabId, actionId));
      this.persist();
      return false;
    }

    return true;
  }

  /**
   * Invalidate all approvals for a given tab.
   * Called when a tab navigates (chrome.tabs.onUpdated with loading status).
   */
  invalidateTab(tabId: number): void {
    let changed = false;
    for (const [key, record] of this.approvals.entries()) {
      if (record.tabId === tabId) {
        this.approvals.delete(key);
        changed = true;
      }
    }
    if (changed) this.persist();
  }

  /** Remove all expired approvals. Call periodically to prevent memory growth. */
  pruneExpired(): void {
    const now = Date.now();
    let changed = false;
    for (const [key, record] of this.approvals.entries()) {
      if (now > record.expiresAt) {
        this.approvals.delete(key);
        changed = true;
      }
    }
    if (changed) this.persist();
  }

  private key(tabId: number, actionId: string): string {
    return `${tabId}:${actionId}`;
  }

  private persist(): void {
    try {
      if (typeof browser === 'undefined' || !browser.storage?.session) return;
      void browser.storage.session
        .set({ [SESSION_KEY]: Array.from(this.approvals.entries()) })
        .catch(() => {});
    } catch {
      // storage.session unavailable
    }
  }
}
