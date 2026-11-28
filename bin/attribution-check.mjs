#!/usr/bin/env node
/**
 * attribution-check CLI (Node.js, zero external dependencies)
 * Maintained by AttributionRepair (https://attributionrepair.com)
 * Public MCP endpoint: https://attributionrepair.com/mcp
 */
import crypto from "node:crypto";
import fs from "node:fs";

export const GCD_CODES = {
  l: { label: "Not Set (Missing Default)", severity: "error", detail: "No Consent Mode v2 default fired before tag load; suppresses EEA/UK modeling and remarketing." },
  p: { label: "Denied (Default Only)", severity: "warn", detail: "Default set to denied; visitor has not granted consent yet (cookieless ping mode)." },
  q: { label: "Denied (Default + Update)", severity: "warn", detail: "Default denied and visitor explicitly rejected consent in CMP banner." },
  r: { label: "Denied -> Granted on Update", severity: "ok", detail: "Healthy EEA/UK flow: started denied by default, then updated to granted after consent." },
  t: { label: "Granted (Default Only)", severity: "ok", detail: "Default set to granted (typical for non-EEA/US traffic without opt-in banner)." },
  v: { label: "Granted (Default + Update)", severity: "ok", detail: "Default granted and confirmed granted on update." },
  u: { label: "Granted -> Denied on Update", severity: "warn", detail: "Started granted by default, then revoked to denied on opt-out." },
  m: { label: "Denied on Update (No Default)", severity: "error", detail: "CMP fired denied update without an initial default declaration (race condition)." },
  n: { label: "Granted on Update (No Default)", severity: "error", detail: "CMP fired granted update without an initial default declaration; tags may fire prematurely." }
};

export const ERROR_DB = {
  CUSTOMER_NOT_ALLOWLISTED_FOR_THIS_FEATURE: {
    platform: "Google Ads API -> Data Manager API",
    behavior: "Hard API Block (Post-June 15, 2026 Cutoff)",
    cause: "Developer token had no qualifying offline-conversion uploads before June 15, 2026, so Google blocks legacy UploadClickConversions / OfflineUserDataJobService.",
    fix: "Migrate to POST https://datamanager.googleapis.com/v1/events:ingest with OAuth scope https://www.googleapis.com/auth/datamanager, encoding: HEX, transactionId, and adIdentifiers.",
    url: "https://attributionrepair.com/errors/google-ads-customer-not-allowlisted-for-this-feature/"
  },
  EXPIRED_EVENT: {
    platform: "Google Ads OCT / Data Manager API",
    behavior: "HTTP 200 partialFailureError (Silent Drop)",
    cause: "Click occurred more than 90 days before conversion_date_time or exceeded the action lookback window.",
    fix: "Upload a CRM-verified Opportunity/SQL milestone inside Days 14-45 with weighted value for bidding; reconcile >90-day Closed-Won in BigQuery.",
    url: "https://attributionrepair.com/errors/google-ads-expired-event/"
  },
  CLICK_NOT_FOUND: {
    platform: "Google Ads OCT / Data Manager API",
    behavior: "HTTP 200 partialFailureError",
    cause: "GCLID belongs to a different Google Ads customer_id (MCC vs. child mismatch) or was corrupted.",
    fix: "Match customer_id to the click-owning account (or MCC with cross-account conversion tracking) and verify OAuth owner.",
    url: "https://attributionrepair.com/errors/google-ads-click-not-found/"
  },
  UNPARSEABLE_GCLID: {
    platform: "Google Ads OCT / Data Manager API",
    behavior: "Hard Row Rejection",
    cause: "GCLID was truncated by CRM character limits, lowercased (GCLIDs are case-sensitive), or contains whitespace/fragments.",
    fix: "Use >=255-char case-sensitive CRM text fields, never call .toLowerCase() on click IDs, and strip URL fragments before storing.",
    url: "https://attributionrepair.com/errors/google-ads-unparseable-gclid/"
  },
  TOO_RECENT_CLICK: {
    platform: "Google Ads OCT / Data Manager API",
    behavior: "Temporary Rejection (Retryable)",
    cause: "Conversion uploaded less than 6 hours after original ad click before Google finished indexing click logs.",
    fix: "Queue offline conversion uploads with a 6-24 hour buffer or nightly batch instead of synchronous form-submit uploads.",
    url: "https://attributionrepair.com/errors/google-ads-too-recent-click/"
  },
  CONVERSION_PRECEDES_EVENT: {
    platform: "Google Ads OCT / Data Manager API",
    behavior: "Hard Row Rejection",
    cause: "conversion_date_time precedes Google's click timestamp, usually due to missing timezone offsets or UTC/local mismatch.",
    fix: "Serialize timestamps in strict ISO-8601 with explicit offset (e.g., 2026-11-27T16:05:11-05:00).",
    url: "https://attributionrepair.com/errors/google-ads-conversion-precedes-event/"
  },
  CUSTOMER_NOT_ACCEPTED_CUSTOMER_DATA_TERMS: {
    platform: "Google Ads Enhanced Conversions",
    behavior: "Silent Match Failure / Rejection",
    cause: "Enhanced Conversions Customer Data Terms have not been accepted in Google Ads Admin -> Settings (or owning MCC).",
    fix: "Accept Customer Data Terms as an Admin on the conversion-owning account and replay failed rows.",
    url: "https://attributionrepair.com/errors/google-ads-customer-data-terms/"
  },
  CONFLICTING_CLICK_IDENTIFIERS: {
    platform: "Google Ads OCT / Data Manager API",
    behavior: "Silent Attribution Drop",
    cause: "Single conversion payload contains both gclid and gbraid/wbraid captured across separate sessions.",
    fix: "Enforce strict single-click-ID mutual exclusion (priority: gclid -> wbraid -> gbraid).",
    url: "https://attributionrepair.com/guides/google-ads-hubspot-conversion-mismatch/"
  },
  META_DUPLICATE_EVENTS: {
    platform: "Meta Conversions API",
    behavior: "2x Inflated Revenue / Diagnostics Warning",
    cause: "Browser Pixel fires a random UUID eventID while server CAPI fires a different order_id or deal_id.",
    fix: "Generate one deterministic event_id (e.g., shop_<orderId>) shared identically by fbq() and server CAPI within 48h.",
    url: "https://attributionrepair.com/errors/meta-capi-duplicate-events-low-emq/"
  },
  META_LOW_EMQ: {
    platform: "Meta Conversions API",
    behavior: "EMQ < 6.0 / Weak Delivery",
    cause: "Missing _fbc/_fbp cookies, unnormalized email hashes, or non-E.164 phone numbers.",
    fix: "Persist _fbc/_fbp server-side, lowercase/trim emails and E.164 phones before SHA-256, and send client_ip_address + client_user_agent.",
    url: "https://attributionrepair.com/errors/meta-capi-duplicate-events-low-emq/"
  },
  INVALID_EVENT_TIME: {
    platform: "Meta Conversions API",
    behavior: "HTTP 400 Rejection",
    cause: "event_time sent in milliseconds instead of Unix seconds, in the future, or older than 7 days.",
    fix: "Send Math.floor(Date.now() / 1000) within 7 days of event occurrence.",
    url: "https://attributionrepair.com/guides/meta-capi-deduplication-event-match-quality/"
  }
};

export function decodeConsent(raw) {
  const text = String(raw || "").trim();
  const gcsMatch = text.match(/(?:gcs=|\b)(G1[01-]{2})\b/i);
  const gcdMatch = text.match(/(?:gcd=|\b)(1[0-9][a-z][0-9][a-z][0-9][a-z][0-9][a-z][0-9]?)/i);
  if (!gcsMatch && !gcdMatch) {
    return { ok: false, error: "No valid gcs (e.g., G111) or gcd (e.g., 13l3l3l3l1) parameter found." };
  }
  const gcs = gcsMatch ? gcsMatch[1].toUpperCase() : null;
  const gcd = gcdMatch ? gcdMatch[1].toLowerCase() : null;
  const signalNames = ["ad_storage", "analytics_storage", "ad_user_data", "ad_personalization"];
  const signals = [];
  let missingDefault = false;
  if (gcd) {
    const letters = [gcd[2], gcd[4], gcd[6], gcd[8]];
    letters.forEach((ch, idx) => {
      const info = GCD_CODES[ch] || { label: `Unknown '${ch}'`, severity: "warn", detail: "Non-standard consent state code." };
      if (ch === "l" || ch === "m" || ch === "n") missingDefault = true;
      signals.push({ signal: signalNames[idx], code: ch, ...info });
    });
  }
  return {
    ok: true,
    gcs,
    gcd,
    missingDefault,
    signals,
    docs: "https://attributionrepair.com/tools/consent-mode-decoder/"
  };
}

export function lookupError(query) {
  const q = String(query || "").trim().toLowerCase();
  const matches = Object.entries(ERROR_DB)
    .filter(([code, info]) => !q || code.toLowerCase().includes(q) || info.platform.toLowerCase().includes(q) || info.cause.toLowerCase().includes(q))
    .map(([code, info]) => ({ code, ...info }));
  return { query, count: matches.length, matches, docs: "https://attributionrepair.com/tools/error-decoder/" };
}

function sha256(val) {
  return crypto.createHash("sha256").update(val).digest("hex");
}

export function validatePayload(payload) {
  const checks = [];
  const p = payload || {};
  const clickIds = ["gclid", "gbraid", "wbraid"].filter((k) => Boolean(p[k] && String(p[k]).trim()));
  if (clickIds.length > 1) {
    checks.push({ rule: "single_click_id_guard", status: "error", message: `Conflicting click IDs present (${clickIds.join(", ")}); send strictly one identifier.` });
  } else if (clickIds.length === 1) {
    checks.push({ rule: "single_click_id_guard", status: "pass", message: `Single click ID present (${clickIds[0]}).` });
  } else {
    checks.push({ rule: "single_click_id_guard", status: "warn", message: "No click ID present; relies solely on Enhanced Conversions user_identifiers." });
  }

  const hasTz = (s) => /(?:Z|[+-]\d{2}:\d{2})$/i.test(String(s || "").trim());
  if (p.click_time && p.conversion_time) {
    if (!hasTz(p.click_time) || !hasTz(p.conversion_time)) {
      checks.push({ rule: "iso8601_timezone", status: "error", message: "Timestamps must include explicit timezone offset (e.g., -05:00 or Z) to avoid CONVERSION_PRECEDES_EVENT." });
    }
    const cMs = Date.parse(p.click_time);
    const vMs = Date.parse(p.conversion_time);
    if (!Number.isNaN(cMs) && !Number.isNaN(vMs)) {
      const diffHours = (vMs - cMs) / 36e5;
      const diffDays = diffHours / 24;
      if (diffHours < 0) {
        checks.push({ rule: "timestamp_order", status: "error", message: "conversion_time precedes click_time (CONVERSION_PRECEDES_EVENT)." });
      } else if (diffHours < 6) {
        checks.push({ rule: "too_recent_click", status: "warn", message: `Conversion is ${diffHours.toFixed(1)}h after click (<6h triggers TOO_RECENT_CLICK).` });
      } else if (diffDays > 90) {
        checks.push({ rule: "gclid_90_day_cliff", status: "error", message: `${diffDays.toFixed(1)} days elapsed (>90-day EXPIRED_EVENT cliff).` });
      } else {
        checks.push({ rule: "conversion_window", status: "pass", message: `${diffDays.toFixed(1)} days elapsed (within 6h-90d window).` });
      }
    }
  }

  const rawVal = p.conversion_value;
  const numVal = typeof rawVal === "number" ? rawVal : Number(String(rawVal || "").replace(/[$,\s]/g, ""));
  if (typeof rawVal === "string" && /[$,]/.test(rawVal)) {
    checks.push({ rule: "numeric_value", status: "error", message: `conversion_value "${rawVal}" must be a bare number (${numVal}), not a formatted currency string.` });
  } else if (!Number.isFinite(numVal) || numVal <= 0) {
    checks.push({ rule: "numeric_value", status: "warn", message: "conversion_value is missing or <= 0; dynamic revenue value recommended for tROAS." });
  } else {
    checks.push({ rule: "numeric_value", status: "pass", message: `Valid numeric conversion_value (${numVal}).` });
  }

  if (!p.order_id && !p.transaction_id && !p.event_id) {
    checks.push({ rule: "dedup_id", status: "error", message: "Missing order_id / transaction_id / event_id; duplicates will inflate conversions." });
  } else {
    checks.push({ rule: "dedup_id", status: "pass", message: `Deduplication ID present (${p.order_id || p.transaction_id || p.event_id}).` });
  }

  const normalized = {};
  if (p.email) {
    const cleanEmail = String(p.email).trim().toLowerCase();
    if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      normalized.hashed_email_sha256 = sha256(cleanEmail);
      checks.push({ rule: "email_hash", status: "pass", message: "Email normalized (trim + lowercase) and SHA-256 hashed." });
    } else {
      checks.push({ rule: "email_hash", status: "error", message: `Invalid email format: "${p.email}".` });
    }
  }

  if (p.phone) {
    const digits = String(p.phone).replace(/[^\d+]/g, "");
    const e164 = digits.startsWith("+") ? digits : digits.length === 10 ? `+1${digits}` : `+${digits}`;
    if (!String(p.phone).trim().startsWith("+")) {
      checks.push({ rule: "phone_e164", status: "warn", message: `Phone "${p.phone}" lacked E.164 country prefix; normalized to ${e164} before SHA-256.` });
    } else {
      checks.push({ rule: "phone_e164", status: "pass", message: "Phone already in E.164 format and SHA-256 hashed." });
    }
    normalized.hashed_phone_sha256 = sha256(e164);
  }

  const errorCount = checks.filter((c) => c.status === "error").length;
  const warningCount = checks.filter((c) => c.status === "warn").length;
  return {
    ok: errorCount === 0,
    errorCount,
    warningCount,
    checks,
    normalizedIdentifiers: normalized,
    docs: "https://attributionrepair.com/tools/payload-validator/"
  };
}

export async function scanUrl(targetUrl) {
  const url = /^https?:\/\//i.test(targetUrl) ? targetUrl : `https://${targetUrl}`;
  const resp = await fetch(url, {
    redirect: "follow",
    headers: { "User-Agent": "attribution-check/1.0 (+https://attributionrepair.com/tools/funnel-inspector/)" }
  });
  const html = (await resp.text()).slice(0, 350000);
  const cmpMatch = html.match(/onetrust|optanon|cookiebot|usercentrics|osano|ketch|transcend|didomi/i);
  const hasConsentDefault = /gtag\(\s*['"]consent['"]\s*,\s*['"]default['"]/i.test(html) || /ad_user_data/i.test(html);
  const bookerMatch = html.match(/calendly\.com|chilipiper\.com|typeform\.com|hubspot\.com\/meetings/i);
  const hasClickIdCapture = /gclid|gbraid|wbraid|fbclid|_fbc/i.test(html);
  const hasGtm = /googletagmanager\.com\/gtm\.js/i.test(html);
  const firstPartySgtm = /https?:\/\/(?:metrics|sgtm|gtm|track|collect|data)\.[a-z0-9.-]+\/gtm\.js/i.test(html);

  const findings = [
    { check: "CMP in initial HTML", detected: Boolean(cmpMatch), detail: cmpMatch ? `Detected ${cmpMatch[0]}` : "No major CMP script seen in initial HTML" },
    { check: "Inline Consent Mode v2 default", detected: hasConsentDefault, detail: hasConsentDefault ? "Inline consent default detected" : cmpMatch ? "RISK: CMP present without inline v2 default (race condition risk)" : "No inline v2 default seen in raw HTML" },
    { check: "Booking / Form iframe embeds", detected: Boolean(bookerMatch), detail: bookerMatch ? `Detected ${bookerMatch[0]} (verify click-ID passthrough)` : "No Calendly/Chili Piper/Typeform embed seen in initial HTML" },
    { check: "Click-ID persistence code", detected: hasClickIdCapture, detail: hasClickIdCapture ? "Click-ID references seen in raw HTML" : "No explicit gclid/fbclid capture seen in raw HTML" },
    { check: "First-party sGTM loader", detected: firstPartySgtm, detail: firstPartySgtm ? "First-party sGTM subdomain detected" : hasGtm ? "Standard googletagmanager.com loader detected" : "No GTM loader seen in initial HTML" }
  ];

  return {
    url: resp.url,
    httpStatus: resp.status,
    findings,
    note: "Static initial-HTML inspection only; JS-hydrated loaders require DevTools or a read-only audit.",
    fullInspector: `https://attributionrepair.com/tools/funnel-inspector/?url=${encodeURIComponent(resp.url)}&autorun=1`
  };
}

function usage() {
  console.log(`attribution-check v1.0.0 — AttributionRepair Diagnostic CLI (https://attributionrepair.com)

Usage:
  attribution-check gcd <string-or-url>        Decode Google Consent Mode v2 gcs/gcd flags
  attribution-check error [code-or-query]      Look up Google Ads Data Manager API & Meta CAPI errors
  attribution-check validate <file.json>       Validate OCT/CAPI payload & compute SHA-256 hashes
  attribution-check scan <url>                 Read-only initial-HTML attribution leak check

Flags:
  --json                                       Output machine-readable JSON
  --help                                       Show this help`);
}

async function main() {
  const args = process.argv.slice(2);
  const asJson = args.includes("--json");
  const pos = args.filter((a) => a !== "--json");
  const cmd = pos[0];

  if (!cmd || cmd === "--help" || cmd === "-h") {
    usage();
    return;
  }

  let result;
  if (cmd === "gcd") {
    result = decodeConsent(pos.slice(1).join(" "));
  } else if (cmd === "error") {
    result = lookupError(pos.slice(1).join(" "));
  } else if (cmd === "validate") {
    const file = pos[1];
    if (!file) {
      console.error("Error: provide path to a JSON payload file.");
      process.exit(2);
    }
    const raw = JSON.parse(fs.readFileSync(file, "utf8"));
    result = validatePayload(raw);
  } else if (cmd === "scan") {
    const target = pos[1];
    if (!target) {
      console.error("Error: provide a URL to scan.");
      process.exit(2);
    }
    result = await scanUrl(target);
  } else {
    console.error(`Unknown command: ${cmd}`);
    usage();
    process.exit(2);
  }

  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(JSON.stringify(result, null, 2));
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(err.message || err);
    process.exit(1);
  });
}
