// LeakLens — Background Service Worker
// MV3 service worker initialised using WXT's defineBackground helper.
//
// All event listeners MUST be registered synchronously at the top level.
// Ephemeral cross-restart state uses browser.storage.session via hydrate().

import { StorageManager } from '../src/core/storage/StorageManager';
import { PolicyManager } from '../src/core/policy/PolicyManager';
import { SessionCounter } from '../src/background/SessionCounter';
import { MessageRouter } from '../src/background/MessageRouter';

export default defineBackground(() => {
  // ---------------------------------------------------------------------------
  // Initialise singletons (re-created on each service worker startup)
  // None of these hold raw field values.
  // ---------------------------------------------------------------------------
  const storageManager = StorageManager.getInstance();
  const policyManager = new PolicyManager(storageManager);
  const sessionCounter = new SessionCounter();
  const messageRouter = new MessageRouter(sessionCounter, policyManager);

  const readyPromise = Promise.all([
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
});
