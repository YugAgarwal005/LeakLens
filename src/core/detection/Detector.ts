// LeakLens — Detector Interface
// All detectors implement this interface. The DetectorRegistry discovers and
// runs them. No detector may retain or log raw field values.

import type {
  DataCategory,
  Region,
  SeverityHint,
  DetectionResult,
  FieldContext,
  RawFieldValue,
} from '../types/index.js';

// ---------------------------------------------------------------------------
// Core detector interface
// ---------------------------------------------------------------------------

export interface Detector {
  /** Unique, stable identifier for this detector (e.g. "aadhaar-v1") */
  readonly id: string;
  /** Semver string */
  readonly version: string;
  /** Broad data category this detector targets */
  readonly category: DataCategory;
  /** Geographic regions where this detector is relevant */
  readonly regions: readonly Region[];
  /** Suggested severity when this detector fires at HIGH confidence */
  readonly severityHint: SeverityHint;

  /**
   * Analyse a raw field value and return any detections.
   *
   * IMPORTANT: This function receives the raw field value as RawFieldValue.
   * - It MUST NOT store the value beyond this call.
   * - It MUST NOT log the value.
   * - It MUST NOT include the value in DetectionResult — only masked previews.
   *
   * @param value  The raw field value (branded — cannot be stored/sent accidentally)
   * @param context Sanitized field metadata (no raw value inside)
   * @returns Array of detection results (possibly empty)
   */
  detect(_value: RawFieldValue, _context: FieldContext): DetectionResult[];
}

// ---------------------------------------------------------------------------
// Masking utility — used by all detectors to produce safe previews
// ---------------------------------------------------------------------------

/**
 * Produce a masked preview of a matched string.
 * Shows at most 4 leading + 4 trailing characters, with Xs in between.
 * For values shorter than 8 characters, shows only the category name.
 *
 * @param matched  The matched portion of the raw value (NOT the full value)
 * @param minLen   Minimum length to show any preview (default 8)
 * @returns A safe preview string — never more than 8 real characters exposed
 */
export function maskValue(matched: string, minLen = 8): string {
  if (matched.length < minLen) {
    return '•••••••••';
  }
  const lead = matched.slice(0, 4);
  const tail = matched.slice(-4);
  const middle = 'X'.repeat(Math.max(2, matched.length - 8));
  return `${lead}${middle}${tail}`;
}

// ---------------------------------------------------------------------------
// Shared whole-word context matcher — used by all detectors
// ---------------------------------------------------------------------------

/** Run-together lowercase field-name compounds normalized to space-separated words */
const RUN_TOGETHER_COMPOUNDS: Readonly<Record<string, string>> = {
  // Bank & account
  accountnumber: 'account number',
  accountnumbers: 'account numbers',
  accountno: 'account no',
  acctno: 'acct no',
  acctnumber: 'acct number',
  acno: 'a/c no',
  acnumber: 'a/c number',
  bankaccount: 'bank account',
  bankaccountno: 'bank account no',
  bankaccountnumber: 'bank account number',
  bankacct: 'bank acct',
  bankacctno: 'bank acct no',
  savingsaccount: 'savings account',
  currentaccount: 'current account',
  beneficiaryaccount: 'beneficiary account',
  ifsccode: 'ifsc code',
  ifscno: 'ifsc no',
  bankifsc: 'bank ifsc',
  bankcode: 'bank code',
  branchcode: 'branch code',

  // Aadhaar / Government ID
  aadhaarnumber: 'aadhaar number',
  aadhaarno: 'aadhaar no',
  aadhaarid: 'aadhaar id',
  aadhaarcard: 'aadhaar card',
  aadharnumber: 'aadhar number',
  aadharno: 'aadhar no',
  aadharid: 'aadhar id',
  aadharcard: 'aadhar card',
  uidnumber: 'uid number',
  uidno: 'uid no',
  uidaiid: 'uidai id',
  uidainumber: 'uidai number',
  uniqueid: 'unique id',
  uniqueidentification: 'unique identification',
  enrollmentnumber: 'enrollment number',
  enrollmentno: 'enrollment no',
  enrolmentnumber: 'enrolment number',
  enrolmentno: 'enrolment no',
  identitynumber: 'identity number',
  idnumber: 'id number',
  idno: 'id no',
  governmentid: 'government id',
  govtid: 'govt id',
  kycid: 'kyc id',

  // PAN & tax
  pannumber: 'pan number',
  panno: 'pan no',
  panid: 'pan id',
  pancard: 'pan card',
  pancardnumber: 'pan card number',
  pancardno: 'pan card no',
  permanentaccount: 'permanent account',
  permanentaccountnumber: 'permanent account number',
  incometax: 'income tax',
  incometaxnumber: 'income tax number',
  taxid: 'tax id',
  taxnumber: 'tax number',
  taxno: 'tax no',
  idproof: 'id proof',

  // Payment cards
  cardnumber: 'card number',
  cardno: 'card no',
  creditcard: 'credit card',
  creditcardnumber: 'credit card number',
  creditcardno: 'credit card no',
  debitcard: 'debit card',
  debitcardnumber: 'debit card number',
  debitcardno: 'debit card no',
  paymentcard: 'payment card',
  cardholder: 'card holder',
  cardholdername: 'card holder name',
  expirydate: 'expiry date',
  expirationdate: 'expiration date',

  // UPI
  upiid: 'upi id',
  upivpa: 'upi vpa',
  upinumber: 'upi number',
  upihandle: 'upi handle',
  vpaid: 'vpa id',
  virtualpayment: 'virtual payment',
  virtualpaymentaddress: 'virtual payment address',
  bhimupi: 'bhim upi',
  gpayid: 'gpay id',
  paytmid: 'paytm id',
  phonepeid: 'phonepe id',
  sendmoney: 'send money',

  // Contact (email & phone)
  emailaddress: 'email address',
  emailid: 'email id',
  mailid: 'mail id',
  useremail: 'user email',
  workemail: 'work email',
  personalemail: 'personal email',
  contactemail: 'contact email',
  confirmemail: 'confirm email',
  primaryemail: 'primary email',
  secondaryemail: 'secondary email',
  mobilenumber: 'mobile number',
  mobileno: 'mobile no',
  phonenumber: 'phone number',
  phoneno: 'phone no',
  telephonenumber: 'telephone number',
  whatsappnumber: 'whatsapp number',
  contactnumber: 'contact number',
  contactno: 'contact no',
  cellnumber: 'cell number',
  cellphone: 'cell phone',

  // Auth & API keys
  apikey: 'api key',
  secretkey: 'secret key',
  accesskey: 'access key',
  privatekey: 'private key',
  clientsecret: 'client secret',
  secretaccesskey: 'secret access key',
  awssecretaccesskey: 'aws secret access key',
  awssecretkey: 'aws secret key',
  awssecret: 'aws secret',
  authtoken: 'auth token',
  authkey: 'auth key',
  accesstoken: 'access token',
  refreshtoken: 'refresh token',
  bearertoken: 'bearer token',
  apitoken: 'api token',
  signingkey: 'signing key',
  signingsecret: 'signing secret',
  webhooksecret: 'webhook secret',
  encryptionkey: 'encryption key',

  // General form / multiline fields
  commenttext: 'comment text',
  messagetext: 'message text',
  feedbacktext: 'feedback text',
  descriptiontext: 'description text',
  notetext: 'note text',
};

const PREFIXED_COMPOUND_REGEX =
  /^(user|my|primary|secondary|work|personal|office|home|customer|client|employee|applicant|beneficiary|billing|shipping|company|bank|holder|owner|payee|sender|recipient)(accountnumber|accountno|acctno|acctnumber|bankaccount|bankacct|ifsccode|aadhaarnumber|aadharnumber|aadhaarno|aadharno|pannumber|pancard|panno|mobilenumber|mobileno|phonenumber|phoneno|contactnumber|contactno|emailaddress|emailid|cardnumber|cardno|creditcard|debitcard|upiid|apikey|secretkey|accesskey|privatekey|clientsecret|secretaccesskey|authtoken)$/;

function splitRunTogetherWords(normalizedLowerText: string): string {
  return normalizedLowerText.replace(/[a-z]+/g, (token) => {
    const direct = RUN_TOGETHER_COMPOUNDS[token];
    if (direct) return direct;

    const prefixed = PREFIXED_COMPOUND_REGEX.exec(token);
    if (prefixed && prefixed[1] && prefixed[2]) {
      const suffixExpanded = RUN_TOGETHER_COMPOUNDS[prefixed[2]] ?? prefixed[2];
      return `${prefixed[1]} ${suffixExpanded}`;
    }

    return token;
  });
}

/**
 * Splits camelCase, underscores, hyphens, and known run-together compound
 * tokens into space-separated words and lowercases the result. Callers that
 * lowercase raw metadata (such as FieldObserver.buildContext) must run this
 * BEFORE lowercasing so camelCase boundaries (e.g. "panNumber" -> "pan number")
 * are preserved.
 */
export function normalizeContextText(text: string): string {
  const split = text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();

  return splitRunTogetherWords(split);
}

function isAlphaNumChar(ch: string | undefined): boolean {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return (c >= 48 && c <= 57) || (c >= 97 && c <= 122) || (c >= 65 && c <= 90);
}

/**
 * Checks whether a normalized keyword appears as a whole word (bounded by
 * non-alphanumeric characters or string boundaries) inside normalizedText.
 */
export function containsWholeWord(normalizedText: string, normalizedKeyword: string): boolean {
  if (!normalizedKeyword) return false;
  let idx = 0;
  while ((idx = normalizedText.indexOf(normalizedKeyword, idx)) !== -1) {
    const before = idx > 0 ? normalizedText[idx - 1] : undefined;
    const afterIdx = idx + normalizedKeyword.length;
    const after = afterIdx < normalizedText.length ? normalizedText[afterIdx] : undefined;
    if (!isAlphaNumChar(before) && !isAlphaNumChar(after)) {
      return true;
    }
    idx += 1;
  }
  return false;
}

/**
 * Returns every keyword from `keywords` that appears as a whole word inside
 * the normalized `FieldContext` (or raw text string).
 */
export function matchContextKeywords(
  source: FieldContext | string,
  keywords: readonly string[],
  includeAutocomplete = true,
): string[] {
  const rawSource =
    typeof source === 'string'
      ? source
      : [
          source.labelText,
          source.placeholder,
          source.fieldName,
          ...(includeAutocomplete ? [source.autocomplete] : []),
        ].join(' ');

  const normalized = normalizeContextText(rawSource);
  if (!normalized) return [];

  const matched: string[] = [];
  for (const kw of keywords) {
    const normKw = normalizeContextText(kw);
    if (normKw && containsWholeWord(normalized, normKw)) {
      matched.push(kw);
    }
  }
  return matched;
}
