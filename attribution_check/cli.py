"""Zero-dependency Python CLI for AttributionRepair diagnostics (https://attributionrepair.com)."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

GCD_CODES = {
    "l": ("Not Set (Missing Default)", "error", "No Consent Mode v2 default fired before tag load; suppresses EEA/UK modeling."),
    "p": ("Denied (Default Only)", "warn", "Default set to denied; visitor has not granted consent yet."),
    "q": ("Denied (Default + Update)", "warn", "Default denied and visitor rejected consent in CMP banner."),
    "r": ("Denied -> Granted on Update", "ok", "Healthy EEA/UK flow: started denied by default, updated to granted."),
    "t": ("Granted (Default Only)", "ok", "Default set to granted (typical for non-EEA/US traffic)."),
    "v": ("Granted (Default + Update)", "ok", "Default granted and confirmed granted on update."),
    "u": ("Granted -> Denied on Update", "warn", "Started granted by default, revoked to denied on opt-out."),
    "m": ("Denied on Update (No Default)", "error", "CMP fired denied update without an initial default call (race condition)."),
    "n": ("Granted on Update (No Default)", "error", "CMP fired granted update without an initial default call."),
}

ERROR_DB = {
    "CUSTOMER_NOT_ALLOWLISTED_FOR_THIS_FEATURE": {
        "platform": "Google Ads API -> Data Manager API",
        "behavior": "Hard API Block (Post-June 15, 2026 Cutoff)",
        "cause": "Developer token had no qualifying offline-conversion uploads before June 15, 2026.",
        "fix": "Migrate to POST https://datamanager.googleapis.com/v1/events:ingest with scope https://www.googleapis.com/auth/datamanager.",
        "url": "https://attributionrepair.com/errors/google-ads-customer-not-allowlisted-for-this-feature/",
    },
    "EXPIRED_EVENT": {
        "platform": "Google Ads OCT / Data Manager API",
        "behavior": "HTTP 200 partialFailureError (Silent Drop)",
        "cause": "Click occurred more than 90 days before conversion_date_time.",
        "fix": "Upload weighted Opportunity/SQL milestones inside Days 14-45; reconcile >90-day Closed-Won in BigQuery.",
        "url": "https://attributionrepair.com/errors/google-ads-expired-event/",
    },
    "CLICK_NOT_FOUND": {
        "platform": "Google Ads OCT / Data Manager API",
        "behavior": "HTTP 200 partialFailureError",
        "cause": "GCLID belongs to a different Google Ads customer_id (MCC vs. child mismatch) or was corrupted.",
        "fix": "Match customer_id to the owning ad account or MCC with cross-account conversion tracking.",
        "url": "https://attributionrepair.com/errors/google-ads-click-not-found/",
    },
    "UNPARSEABLE_GCLID": {
        "platform": "Google Ads OCT / Data Manager API",
        "behavior": "Hard Row Rejection",
        "cause": "GCLID truncated, lowercased, or polluted with whitespace/fragments.",
        "fix": "Store in >=255-char case-sensitive fields and never lowercase click IDs.",
        "url": "https://attributionrepair.com/errors/google-ads-unparseable-gclid/",
    },
    "TOO_RECENT_CLICK": {
        "platform": "Google Ads OCT / Data Manager API",
        "behavior": "Temporary Rejection (Retryable)",
        "cause": "Conversion uploaded less than 6 hours after the original ad click.",
        "fix": "Delay CRM offline uploads by 6-24 hours or batch nightly.",
        "url": "https://attributionrepair.com/errors/google-ads-too-recent-click/",
    },
    "CONVERSION_PRECEDES_EVENT": {
        "platform": "Google Ads OCT / Data Manager API",
        "behavior": "Hard Row Rejection",
        "cause": "conversion_date_time precedes Google's click timestamp (usually missing timezone offset).",
        "fix": "Serialize strict ISO-8601 timestamps with explicit offset (e.g., 2026-11-27T16:05:11-05:00).",
        "url": "https://attributionrepair.com/errors/google-ads-conversion-precedes-event/",
    },
    "META_DUPLICATE_EVENTS": {
        "platform": "Meta Conversions API",
        "behavior": "2x Inflated Revenue",
        "cause": "Browser Pixel and server CAPI send mismatched event_id values.",
        "fix": "Share one deterministic event_id (e.g., shop_<orderId>) across fbq() and CAPI within 48h.",
        "url": "https://attributionrepair.com/errors/meta-capi-duplicate-events-low-emq/",
    },
    "META_LOW_EMQ": {
        "platform": "Meta Conversions API",
        "behavior": "EMQ < 6.0",
        "cause": "Missing _fbc/_fbp cookies or unnormalized email/phone hashes.",
        "fix": "Persist _fbc/_fbp server-side and normalize lowercase email + E.164 phone before SHA-256.",
        "url": "https://attributionrepair.com/errors/meta-capi-duplicate-events-low-emq/",
    },
}


def decode_consent(raw: str) -> dict:
    text = (raw or "").strip()
    gcs_m = re.search(r"(?:gcs=|\b)(G1[01-]{2})\b", text, re.I)
    gcd_m = re.search(r"(?:gcd=|\b)(1[0-9][a-z][0-9][a-z][0-9][a-z][0-9][a-z][0-9]?)", text, re.I)
    if not gcs_m and not gcd_m:
        return {"ok": False, "error": "No valid gcs or gcd parameter found."}
    gcs = gcs_m.group(1).upper() if gcs_m else None
    gcd = gcd_m.group(1).lower() if gcd_m else None
    names = ["ad_storage", "analytics_storage", "ad_user_data", "ad_personalization"]
    signals = []
    missing_default = False
    if gcd:
        for idx, ch in enumerate([gcd[2], gcd[4], gcd[6], gcd[8]]):
            label, sev, detail = GCD_CODES.get(ch, (f"Unknown '{ch}'", "warn", "Non-standard consent state."))
            if ch in ("l", "m", "n"):
                missing_default = True
            signals.append({"signal": names[idx], "code": ch, "label": label, "severity": sev, "detail": detail})
    return {
        "ok": True,
        "gcs": gcs,
        "gcd": gcd,
        "missingDefault": missing_default,
        "signals": signals,
        "docs": "https://attributionrepair.com/tools/consent-mode-decoder/",
    }


def lookup_error(query: str) -> dict:
    q = (query or "").strip().lower()
    matches = [
        {"code": k, **v}
        for k, v in ERROR_DB.items()
        if not q or q in k.lower() or q in v["platform"].lower() or q in v["cause"].lower()
    ]
    return {"query": query, "count": len(matches), "matches": matches, "docs": "https://attributionrepair.com/tools/error-decoder/"}


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def validate_payload(p: dict) -> dict:
    checks = []
    click_ids = [k for k in ("gclid", "gbraid", "wbraid") if str(p.get(k) or "").strip()]
    if len(click_ids) > 1:
        checks.append({"rule": "single_click_id_guard", "status": "error", "message": f"Conflicting click IDs: {', '.join(click_ids)}."})
    elif len(click_ids) == 1:
        checks.append({"rule": "single_click_id_guard", "status": "pass", "message": f"Single click ID present ({click_ids[0]})."})
    else:
        checks.append({"rule": "single_click_id_guard", "status": "warn", "message": "No click ID present; relies on Enhanced Conversions."})

    if p.get("click_time") and p.get("conversion_time"):
        tz_re = re.compile(r"(?:Z|[+-]\d{2}:\d{2})$", re.I)
        ct_s, vt_s = str(p["click_time"]).strip(), str(p["conversion_time"]).strip()
        if not tz_re.search(ct_s) or not tz_re.search(vt_s):
            checks.append({"rule": "iso8601_timezone", "status": "error", "message": "Timestamps must include explicit timezone offset."})
        try:
            c_dt = datetime.fromisoformat(ct_s.replace("Z", "+00:00"))
            v_dt = datetime.fromisoformat(vt_s.replace("Z", "+00:00"))
            diff_h = (v_dt - c_dt).total_seconds() / 3600.0
            diff_d = diff_h / 24.0
            if diff_h < 0:
                checks.append({"rule": "timestamp_order", "status": "error", "message": "conversion_time precedes click_time."})
            elif diff_h < 6:
                checks.append({"rule": "too_recent_click", "status": "warn", "message": f"{diff_h:.1f}h elapsed (<6h triggers TOO_RECENT_CLICK)."})
            elif diff_d > 90:
                checks.append({"rule": "gclid_90_day_cliff", "status": "error", "message": f"{diff_d:.1f} days elapsed (>90-day EXPIRED_EVENT cliff)."})
            else:
                checks.append({"rule": "conversion_window", "status": "pass", "message": f"{diff_d:.1f} days elapsed (within 6h-90d window)."})
        except ValueError:
            checks.append({"rule": "iso8601_parse", "status": "error", "message": "Could not parse click_time or conversion_time as ISO-8601."})

    if not any(p.get(k) for k in ("order_id", "transaction_id", "event_id")):
        checks.append({"rule": "dedup_id", "status": "error", "message": "Missing order_id / transaction_id / event_id."})
    else:
        checks.append({"rule": "dedup_id", "status": "pass", "message": "Deduplication ID present."})

    normalized = {}
    if p.get("email"):
        em = str(p["email"]).strip().lower()
        if re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", em):
            normalized["hashed_email_sha256"] = _sha256(em)
            checks.append({"rule": "email_hash", "status": "pass", "message": "Email normalized and SHA-256 hashed."})
        else:
            checks.append({"rule": "email_hash", "status": "error", "message": f"Invalid email: {p['email']}"})

    if p.get("phone"):
        digits = re.sub(r"[^\d+]", "", str(p["phone"]))
        e164 = digits if digits.startswith("+") else (f"+1{digits}" if len(digits) == 10 else f"+{digits}")
        normalized["hashed_phone_sha256"] = _sha256(e164)
        st = "pass" if str(p["phone"]).strip().startswith("+") else "warn"
        checks.append({"rule": "phone_e164", "status": st, "message": f"Phone hashed as {e164}."})

    errs = sum(1 for c in checks if c["status"] == "error")
    warns = sum(1 for c in checks if c["status"] == "warn")
    return {"ok": errs == 0, "errorCount": errs, "warningCount": warns, "checks": checks, "normalizedIdentifiers": normalized, "docs": "https://attributionrepair.com/tools/payload-validator/"}


def scan_url(target_url: str) -> dict:
    url = target_url if re.match(r"^https?://", target_url, re.I) else f"https://{target_url}"
    req = urllib.request.Request(url, headers={"User-Agent": "attribution-check/1.0 (+https://attributionrepair.com/tools/funnel-inspector/)"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        final_url = resp.geturl()
        status = resp.status
        html = resp.read(350000).decode("utf-8", errors="ignore")
    cmp_m = re.search(r"onetrust|optanon|cookiebot|usercentrics|osano|ketch|transcend|didomi", html, re.I)
    consent_def = bool(re.search(r"gtag\(\s*['\"]consent['\"]\s*,\s*['\"]default['\"]|ad_user_data", html, re.I))
    booker_m = re.search(r"calendly\.com|chilipiper\.com|typeform\.com|hubspot\.com/meetings", html, re.I)
    click_id = bool(re.search(r"gclid|gbraid|wbraid|fbclid|_fbc", html, re.I))
    sgtm = bool(re.search(r"https?://(?:metrics|sgtm|gtm|track|collect|data)\.[a-z0-9.-]+/gtm\.js", html, re.I))
    return {
        "url": final_url,
        "httpStatus": status,
        "cmp": cmp_m.group(0) if cmp_m else None,
        "inlineConsentDefault": consent_def,
        "bookingEmbed": booker_m.group(0) if booker_m else None,
        "clickIdCode": click_id,
        "firstPartySgtm": sgtm,
        "fullInspector": f"https://attributionrepair.com/tools/funnel-inspector/?url={urllib.request.quote(final_url, safe='')}&autorun=1",
    }


def main(argv: list[str] | None = None) -> int:
    args = [a for a in (argv if argv is not None else sys.argv[1:]) if a != "--json"]
    if not args or args[0] in ("-h", "--help"):
        print("Usage: attribution-check <gcd|error|validate|scan> <arg>")
        return 0
    cmd = args[0]
    if cmd == "gcd":
        res = decode_consent(" ".join(args[1:]))
    elif cmd == "error":
        res = lookup_error(" ".join(args[1:]))
    elif cmd == "validate":
        res = validate_payload(json.loads(Path(args[1]).read_text(encoding="utf-8")))
    elif cmd == "scan":
        res = scan_url(args[1])
    else:
        print(f"Unknown command: {cmd}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
