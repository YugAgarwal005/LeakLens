# LeakLens 🔍🛡️

> **Privacy-first, real-time sensitive data protection for modern browsers.**  
> Detects Aadhaar, PAN cards, payment cards, UPI IDs, API keys, and credentials before you accidentally expose them on websites.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.5-blue?logo=typescript)](tsconfig.json)
[![WXT Framework](https://img.shields.io/badge/Framework-WXT%200.21-orange?logo=vite)](https://wxt.dev)
[![Tests](https://img.shields.io/badge/Tests-268%20Passing-brightgreen?logo=vitest)](tests/)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-purple)](wxt.config.ts)

---

## Overview

**LeakLens** is a client-side Data Loss Prevention (DLP) browser extension designed for individual consumers and security-conscious teams. It intercepts accidental disclosures when users type, paste, or prepare to submit confidential information into web forms, AI chat interfaces (like ChatGPT and Claude), search engines, and single-page applications.

### 🔒 100% Client-Side Privacy
- **Zero Network Exfiltration**: No telemetry, no external AI calls, no analytics, no remote requests in any extension script or content script.
- **Extension Page CSP**: Enforces `connect-src 'none'; object-src 'none'; script-src 'self'` on extension pages (`popup`, `options`, `onboarding`). Content scripts run in web pages (outside extension-page CSP) and contain zero network APIs.
- **Ephemeral Processing**: Field values are analyzed in-memory and never stored or logged; replay approvals use single-use, in-memory-only content fingerprints discarded immediately after replay or navigation.

---

## Key Features

- **Layered Algorithmic & Context Verification**:
  - 🪪 **Aadhaar Numbers**: Validates 12-digit standalone format (ignoring longer card-length sequences) and Dihedral Group D5 **Verhoeff Checksum**.
  - 💳 **Credit & Debit Cards**: Checks **Luhn Algorithm (Mod 10)** alongside network BIN prefixes and lengths (Visa `4` len 13/16/19, Mastercard `51–55`/`2221–2720` len 16, Amex `34/37` len 15, plus Discover, RuPay, Maestro, JCB, Diners, UnionPay).
  - 🗂 **PAN Cards**: Validates `[A-Z]{3}[ABCFGHJLPT][A-Z](?!0000)\d{4}[A-Z]` structure (valid 4th-char taxpayer types, non-`0000` digits) with whole-word camelCase/separator context matching.
  - 📱 **UPI IDs**: Verifies virtual payment addresses against 66 registered NPCI PSP provider handles (`@okaxis`, `@oksbi`, `@ptaxis`, etc.) plus mobile `@handle` patterns.
  - 🏦 **Bank IFSC & Accounts**: Validates 11-character RBI IFSC codes and 9–18 digit bank accounts; IFSC alone shows a subtle badge unless paired with an account number or account context.
  - 🔑 **API Keys & Secrets**: Detects 15 known provider formats (GitHub classic & fine-grained PATs, AWS `AKIA`/`ASIA` + context-gated AWS Secrets, Stripe, OpenAI, Google, Twilio, Slack, SendGrid, JWT, PEM keys, npm, Bearer) + Shannon entropy calculation ($\ge 3.5$ bits/char) in secret contexts.
  - ⚙️ **Custom Rule Engine**: Build declarative regex rules with a 500-character length cap (shared across schema, UI, and detector), empty-match rejection, `i`/`m` flag allowlist, match count cap (`10`), and optional Luhn check *(note: a pattern length cap alone does not prevent backtracking ReDoS on nested quantifiers)*.
- **Two-Phase Warning Flow**:
  1. *Typing Phase*: Non-blocking floating pill (`🛡 ⚠ Aadhaar`) anchored to viewport coordinates.
  2. *Submission Phase*: Full modal block on `Enter` key presses, Send/Submit button `click`s, or `<form submit>` events, with single-use exact-content replay approval.
- **CSP-Immune Closed Shadow DOM Modal**:
  - Rendered inside an isolated `mode: 'closed'` `ShadowRoot`, preventing host-page CSS leakage, page script DOM tampering (`host.shadowRoot === null`), and `frame-src 'self'` CSP blocks.
- **SPA & Dynamic Form Support**:
  - Intercepts both native form submissions and JavaScript `keydown` submissions across React, Vue, Next.js, and Angular applications.
- **Granular Domain Policies**:
  - Configure `trusted`, `stricter`, or `excluded` policies per domain.

---

## Quick Start & Demo

### 1. Installation & Local Build

```bash
# Clone repository
git clone https://github.com/YugAgarwal005/LeakLens.git
cd LeakLens

# Install dependencies
npm install

# Build extension for Chrome / Edge (Manifest V3)
npm run build

# Build extension for Firefox (Manifest V2)
npm run build:firefox
```

### 2. Load into Your Browser

#### Google Chrome / Microsoft Edge:
1. Navigate to `chrome://extensions` (or `edge://extensions`).
2. Toggle **Developer mode** (top-right corner).
3. Click **Load unpacked**.
4. Select the `.output/chrome-mv3` folder inside the project directory.

#### Mozilla Firefox:
1. Navigate to `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…**.
3. Select `.output/firefox-mv2/manifest.json`.

---

## Testing Detectors with Real Test Vectors

To test LeakLens, run the included interactive playground:
```bash
npm run demo
```
Navigate to **`http://localhost:8080/demo.html`** in your browser, or test directly on Google Search, ChatGPT, or any web form using these syntactically valid test vectors:

| Sensitive Category | Test Value to Copy-Paste | Why It Triggers |
|---|---|---|
| **Aadhaar Number** | `2345 6789 0124` | Passes strict UIDAI 12-digit format and Verhoeff check digit (`4`). |
| **Credit Card** | `5555 5555 5555 4444` | Valid Mastercard prefix, passes Luhn Mod-10 checksum. |
| **PAN Card** | `ABCPC1234A` | 5 letters + 4 digits + 1 letter; `P` (4th char = Individual) taxpayer classification. |
| **UPI ID** | `rahul.kumar@okaxis` | NPCI Axis/GPay Virtual Payment Address handle. |
| **IFSC Code** | `SBIN0001234` | Valid SBI IFSC routing syntax. |
| **GitHub Token** | `ghp_1234567890abcdefghijklmnopqrstuvwxyzAB` | 40-character official Personal Access Token pattern. |
| **Stripe Secret** | `sk_test_1234567890abcdefghijklmnopqrstuv` | Test Stripe Secret Key pattern. |

---

## Project Structure

```
LeakLens/
├── assets/                     # Extension branding and vector icons
├── docs/                       # Architecture, Privacy, and Security specs
│   ├── ARCHITECTURE.md         # Full architectural design & data flow
│   ├── PRIVACY.md              # Zero-exfiltration privacy guarantee
│   └── SECURITY.md             # Vulnerability disclosure policy
├── entrypoints/                # WXT extension entrypoints
│   ├── background.ts           # Service worker & message routing
│   ├── content.ts              # Content script DOM injector
│   ├── onboarding/             # First-install welcome & setup page (React)
│   ├── options/                # Comprehensive settings & policy UI (React)
│   └── popup/                  # Quick action toolbar popup (React)
├── public/                     # Static assets bundled into extension root
│   ├── icons/                  # 16px, 32px, 48px, 128px PNG icons
│   └── managed_schema.json     # Chrome enterprise storage.managed policy schema
├── src/
│   ├── background/             # In-memory session counters & message bus
│   ├── content/                # DOM observer, closed Shadow DOM modal, floating badges
│   └── core/                   # Pure business logic (framework-agnostic)
│       ├── detection/          # Detector registry, whole-word matcher, and 10 detectors
│       │   ├── algorithms/     # Luhn & Verhoeff mathematical implementations
│       │   └── detectors/      # Aadhaar, PAN, Card, UPI, Bank, APIKey, Contact, Password & Custom
│       ├── policy/             # Per-domain policy resolution
│       ├── risk/               # Risk assessment and multi-factor scoring
│       ├── storage/            # Type-safe Zod schema, selective recovery, and chrome.storage wrapper
│       └── types/              # Branded types & interface definitions
├── tests/                      # Vitest unit & DOM test suite (268 tests across 17 files)
│   └── unit/                   # Tests for algorithms, detectors, risk, and storage
├── demo.html                   # Local test page with pre-built form scenarios
├── package.json
├── tsconfig.json
└── wxt.config.ts               # Extension manifest and build configuration
```

---

## Verification & Quality Assurance

LeakLens maintains 100% test pass rates across all algorithmic validators and detector suites:

```bash
# Run complete test suite (268 tests across 17 files)
npm test

# Run tests in watch mode
npm run test:watch

# Run test coverage audit
npm run test:coverage

# TypeScript strict type checking
npm run typecheck

# ESLint security & code quality checks
npm run lint

# Code formatting
npm run format
```

---

## Architecture Summary

```
Webpage DOM                     Content Script (Isolated)          Service Worker
┌──────────────┐   Typing    ┌──────────────────┐    Metrics Only   ┌─────────────────┐
│ Input / Form │ ──────────> │ DetectionEngine  │ ────────────────> │ SessionCounter  │
│              │             │  ├─ Verhoeff/Luhn│                   │  (Session Mem)  │
│              │ <────────── │  └─ Context Scorer                   └─────────────────┘
│              │   Floating  └──────────────────┘
│              │     Badge            │ Enter / Click / Submit
│              │                      ▼ Interception
│              │             ┌───────────────────────────┐
│ Interception │ <────────── │ ModalController           │
│ Modal        │ Closed DOM  │  └─ In-Memory Single-Use  │
└──────────────┘             │     Fingerprint Replay    │
                             └───────────────────────────┘
```

For comprehensive deep dives into data flow, state machines, and threat models, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Contributing

Contributions are welcome! Please check out [`docs/SECURITY.md`](docs/SECURITY.md) before submitting sensitive detector rules or vulnerability reports.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/new-detector`)
3. Ensure all tests pass (`npm test`)
4. Commit your changes (`git commit -m 'Add new national ID detector'`)
5. Push to the branch (`git push origin feature/new-detector`)
6. Open a Pull Request

---

## License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for details.
