// LeakLens — Background Service Worker
// MV3 service worker initialised using WXT's defineBackground helper.
//
// All event listeners MUST be registered synchronously at the top level.
// Ephemeral cross-restart state uses browser.storage.session via hydrate().

import { StorageManager } from '../src/core/storage/StorageManager';
import { PolicyManager } from '../src/core/policy/PolicyManager';
import { ApprovalTracker } from '../src/background/ApprovalTracker';
import { SessionCounter } from '../src/background/SessionCounter';
import { MessageRouter } from '../src/background/MessageRouter';

export default defineBackground(() => {
  // ---------------------------------------------------------------------------
  // Initialise singletons (re-created on each service worker startup)
  // None of these hold raw field values.
  // ---------------------------------------------------------------------------
  const storageManager = StorageManager.getInstance();
  const policyManager = new PolicyManager(storageManager);
  const approvalTracker = new ApprovalTracker();
  const sessionCounter = new SessionCounter();
  const messageRouter = new MessageRouter(approvalTracker, sessionCounter, policyManager);

  const readyPromise = Promise.all([
    approvalTracker.hydrate(),
    sessionCounter.hydrate(),
    storageManager.get().catch(() => undefined),
  ]);

  // ---------------------------------------------------------------------------
  // Extension lifecycle
  // ---------------------------------------------------------------------------
  browser.runtime.onInstalled.addListener((details) => {
    void storageManager.get().catch(() => {});

    if (details.reason === 'install') {
      // Fresh install — open the onboarding page
      browser.tabs.create({ url: browser.runtime.getURL('/onboarding.html') }).catch(() => {
        // Non-critical if tab creation fails
      });
    }

    // Auto-inject content scripts into existing http/https tabs so users don't have to reload them
    browser.tabs
      .query({ url: ['http://*/*', 'https://*/*'] })
      .then((tabs) => {
        for (const tab of tabs) {
          if (tab.id) {
            browser.scripting
              .executeScript({
                target: { tabId: tab.id, allFrames: true },
                files: ['/content-scripts/content.js'],
              })
              .catch(() => {});
          }
        }
      })
      .catch(() => {});
  });

  // ---------------------------------------------------------------------------
  // Message routing — validates and routes all inter-component messages
  // ---------------------------------------------------------------------------
  browser.runtime.onMessage.addListener((message, sender, sendResponse) => {
    void readyPromise
      .then(() => messageRouter.handle(message, sender))
      .then((response) => {
        sendResponse(response);
      })
      .catch(() => {
        // Errors in message handling must not surface raw content
        sendResponse(undefined);
      });

    // Return true to signal async response
    return true;
  });

  // ---------------------------------------------------------------------------
  // Storage change notifications — invalidate the StorageManager cache
  // ---------------------------------------------------------------------------
  browser.storage.onChanged.addListener((_changes, area) => {
    if (area === 'local' || area === 'managed') {
      storageManager.invalidateCache();
    }
  });

  // ---------------------------------------------------------------------------
  // Tab navigation — invalidate per-tab "Take Risk" approvals
  // ---------------------------------------------------------------------------
  browser.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (changeInfo.status === 'loading') {
      void readyPromise.then(() => approvalTracker.invalidateTab(tabId));
    }
  });

  browser.tabs.onRemoved.addListener((tabId) => {
    void readyPromise.then(() => approvalTracker.invalidateTab(tabId));
  });

  // ---------------------------------------------------------------------------
  // Periodic cleanup — remove expired approvals every 10 minutes
  // ---------------------------------------------------------------------------
  void browser.alarms.get('leaklens-prune-approvals').then((existing) => {
    if (!existing) {
      browser.alarms.create('leaklens-prune-approvals', { periodInMinutes: 10 });
    }
  });

  browser.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === 'leaklens-prune-approvals') {
      void readyPromise.then(() => approvalTracker.pruneExpired());
    }
  });
});
