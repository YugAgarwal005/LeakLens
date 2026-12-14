# LeakLens Architecture & Design Specification

LeakLens is a local-first, privacy-preserving browser extension designed to prevent unintentional sensitive data exposure before submission across modern web interfaces.

---

## 1. High-Level Architecture Overview

```mermaid
flowchart TD
    subgraph Browser Context ["Webpage DOM (Isolated World)"]
        DOM[Inputs / Textareas / Contenteditable / Send Buttons]
        FO[FieldObserver (In-Memory Replay Fingerprint)]
        BM[BadgeManager]
        MC[ModalController (Closed Shadow DOM)]
        DE[DetectionEngine]
        DR[DetectorRegistry]
    end

    subgraph Service Worker ["Extension Background (Manifest V3)"]
        MR[MessageRouter]
        SC[SessionCounter (storage.session)]
        PM[PolicyManager]
        SM[StorageManager (local + managed)]
    end

    DOM -->|Typing / Paste / Enter / Click / Submit| FO
    FO -->|Analyze Raw Field Value| DE
    DE -->|Evaluate Registered Detectors| DR
    DE -->|Risk Assessment| FO
    FO -->|Real-Time Floating Pill| BM
    FO -->|Block Disclosure| MC
    MC -->|Decision: proceed / cancel| FO
    FO -->|Record Alert Metric & Fetch Config| MR
    MR --> SC
    MR --> PM
    MR --> SM
    PM --> SM
```

---

## 2. Core Security & Privacy Guarantees

1. **Zero External Network Exfiltration**:
   - The extension contains **no analytics, no telemetry, no tracking pixels, and no remote API dependencies**.
   - Analysis runs 100% synchronously and locally in memory on the client machine.
   - Extension Pages CSP (`extension_pages` in manifest): `connect-src 'none'; object-src 'none'; script-src 'self'`. Note that `extension_pages` CSP governs extension pages (`popup`, `options`, `onboarding`) and not page-injected content scripts; content script isolation relies on having zero network calls in the extension bundle.

2. **Isolated Storage Model**:
   - Raw field values are typed as branded `RawFieldValue` and exist exclusively during the lifecycle of the `analyze()` call. Single-use replay verification uses a non-reversible rolling hash fingerprint kept in memory only.
   - Storage (`chrome.storage.local`) only retains user configuration, per-domain policy rules, custom regex definitions, and a recovery backup (`leaklens_storage_backup`) if corrupt entries are sanitized on load. `chrome.storage.managed` (with `managed_schema.json`) overlays enterprise policies cleanly across both background and content scripts.
   - Metrics and session counters are stored purely in volatile session storage (`SessionCounter`), clearing automatically when the browser closes.

3. **CSP-Immune Closed Shadow DOM Modal**:
   - The blocking interception modal renders in an isolated `mode: 'closed'` `ShadowRoot` attached to the document root rather than an `<iframe>` (`host.shadowRoot === null` from webpage scripts).
   - This avoids `frame-src 'self'` Content-Security-Policy blocks while preventing host-page scripts from trivially querying and clicking **"I understand, submit anyway"**.
   - All styles are scoped, preventing host CSS contamination and leakage.

---

## 3. Detection Engine & Validation Algorithms

LeakLens prioritizes deterministic, algorithmic verification and whole-word normalized context matching over naive regular expressions to reduce false positives:

| Detector | Category | Algorithmic Validation |
|---|---|---|
| **AadhaarDetector** | `IDENTITY_GOV_IN` | 12-digit standalone format (with boundary lookarounds), starts with 2–9, validates check digit via dihedral group D5 **Verhoeff algorithm**. |
| **CardDetector** | `PAYMENT_CARD` | Network prefix + length checks (Visa len 13/16/19, Mastercard 51–55 / 2221–2720 len 16, Amex 34/37 len 15, plus Discover/RuPay/Maestro/JCB/Diners/UnionPay), **Luhn checksum (Mod 10)**, test card exclusion list. |
| **PANDetector** | `IDENTITY_GOV_IN` | `[A-Z]{3}[ABCFGHJLPT][A-Z](?!0000)\d{4}[A-Z]` structure (valid 4th-char taxpayer status and non-`0000` digits). |
| **UPIDetector** | `PAYMENT_UPI` | Validates handles against 66 registered NPCI Virtual Payment Address (VPA) provider suffixes (`high` confidence) plus `phone@handle` heuristic (`medium`). |
| **BankDetector** | `PAYMENT_BANK` | 11-character RBI IFSC code + 9–18 digit bank account rules; standalone IFSC shows inline badge only unless paired with an account number or account context. |
| **APIKeyDetector** | `AUTH_SECRET` | 15 known provider formats (GitHub classic & fine-grained PATs, AWS `AKIA`/`ASIA` + context-gated AWS Secrets, Stripe, OpenAI, Google, Twilio, Slack, SendGrid, JWT, PEM keys, npm, Bearer) + Shannon entropy calculation ($\ge 3.5$ bits/char) in secret contexts. |
| **PasswordHeuristicDetector** | `AUTH_SECRET` | Complexity + distinct-character heuristic on non-password fields (suppressed on expected password/comment fields). |
| **EmailDetector / PhoneDetector** | `PERSONAL_CONTACT` | Unexpected-context contact detection (low severity; suppressed on `email`/`tel` fields and matching labels). |
| **CustomRuleDetector** | `CUSTOM` | User-defined declarative regex rules with 500-character limit (aligned across schema, UI, and detector), empty-match rejection, `i`/`m` flag allowlist, 10-match cap, and optional Luhn check (length caps alone do not prevent backtracking ReDoS on nested quantifiers). |

---

## 4. Multi-Phase Warning Flow

LeakLens enforces a non-intrusive two-tier disclosure workflow:

1. **Typing Phase (`isSubmitAction = false`)**:
   - Analyzes data on input / paste events.
   - Displays a lightweight, floating pill badge (`🛡 ⚠ Aadhaar`) positioned via viewport coordinates (`getBoundingClientRect()`).
   - Does not disrupt typing flow or block user inputs.

2. **Submission Phase (`isSubmitAction = true`)**:
   - Intercepts `Enter` key presses (for SPAs like ChatGPT / Claude / Search bars), Send/Submit button `click`s, and `<form submit>` events in the **capture phase**.
   - Halts propagation (`preventDefault()`, `stopImmediatePropagation()`).
   - Displays the closed Shadow DOM modal dialog showing masked previews (e.g., `2345XXXX0124`).
   - Prompts for explicit action: **"← Go back and review"** (safe default) or **"I understand, submit anyway"** (replays that exact approved submission once using an in-memory content fingerprint; subsequent or edited submissions re-verify cleanly).

---

## 5. Technology Stack

- **Framework**: [WXT](https://wxt.dev) (Vite-based Next-gen WebExtension framework)
- **Language**: TypeScript (Strict Mode)
- **UI Architecture**: React 18 (Options, Popup, Onboarding) + Vanilla Shadow DOM (Content Script Modal)
- **Validation**: Zod (Schema validation for stored settings and managed enterprise policies)
- **Test Framework**: Vitest (273 unit & DOM tests across 17 files covering checksums, detectors, risk scoring, field observation, UI toggles, and storage recovery)
- **Targets**: Chrome (Manifest V3), Edge (Manifest V3), Firefox (Manifest V2 Gecko)

