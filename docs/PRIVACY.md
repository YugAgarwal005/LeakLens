# Privacy Policy & Architecture Guarantee

**Last Updated:** December 2026

LeakLens was built from the ground up on the principle of **radical client-side privacy**. Traditional security tools often send your keystrokes or submitted text to remote cloud servers for analysis. LeakLens rejects this model entirely.

---

## 1. Zero Network Exfiltration

- **No Remote Analysis**: 100% of detection, checksum validation, and risk scoring occurs entirely inside your local browser instance.
- **No Telemetry or Tracking**: LeakLens does not include Google Analytics, Sentry, Mixpanel, Segment, or any remote logging SDK.
- **Extension Page CSP**: The manifest sets `connect-src 'none'` under `content_security_policy.extension_pages`, preventing extension pages (`popup`, `options`, `onboarding`) from initiating external HTTP/WebSocket requests. Content scripts run in web pages (not under `extension_pages` CSP) and contain zero network requests or remote SDKs.

---

## 2. Ephemeral In-Memory Processing

- **No Value Retention**: Field values entered in web inputs are typed as branded `RawFieldValue` and exist exclusively in volatile memory for the milliseconds required to evaluate the detection pipeline. Single-use replay confirmation stores only a non-reversible rolling hash fingerprint in memory (`FieldObserver`), cleared immediately after replay or page unload.
- **Masked Previews Only**: When a warning dialog appears, values are masked (e.g. `2345XXXX0124` or `sk_lXXXXXXXXXXXX32`). The raw value is never stored or transmitted.
- **Volatile Counters**: Leak interception counts shown in the toolbar popup are stored in volatile memory (`chrome.storage.session`). When you close your browser, all counts reset to zero.

---

## 3. Storage Transparency

LeakLens utilizes `chrome.storage.local` (and optional read-only `chrome.storage.managed` via `managed_schema.json`) solely for configuration:
- Enabled/disabled state of detection categories
- Domain policies (`trusted`, `stricter`, `excluded`)
- User-defined or admin-managed declarative regex rules
- General preferences (master toggle, inline badge toggle) and a local-only recovery backup (`leaklens_storage_backup`) if corrupted config entries are cleaned on load

No passwords, personal data, browsing history, or intercepted content is ever saved to persistent storage.

---

## 4. Permissions Scope

| Permission / Access | Justification |
|---|---|
| `storage` | Reads/writes extension configuration (`storage.local`), enterprise policy overlays (`storage.managed`), and ephemeral session counters (`storage.session`). |
| `activeTab` | Reads the active tab's origin solely when the user clicks the toolbar popup icon, avoiding broad `tabs` browsing-history access. |
| Static `content_scripts` (`http://*/*`, `https://*/*`) | Runs local field & submission detection on web pages without remote calls or manual host permission prompts. |

---

## 5. Open Source & Auditability

The entire codebase is open source under the MIT License. Anyone can inspect, build, and verify that no network requests or unauthorized data persistence occur.

