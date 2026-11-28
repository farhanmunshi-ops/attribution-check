# attribution-check

Zero-dependency CLI (Node.js + Python) for debugging ad-to-CRM revenue tracking, Google Ads Data Manager API offline conversions, Google Consent Mode v2 (`gcs`/`gcd`), and Meta Conversions API (CAPI) payloads.

Maintained by **[AttributionRepair](https://attributionrepair.com)** — fixed-fee ad-to-CRM & server-side tracking engineering (`$1,000` 3-day read-only Forensic Audit, `$1,500` 24-hour rush, `$7,500–$12,500` fixed repair sprints).

- Web UI tools: https://attributionrepair.com/tools/
- Public MCP server (Claude / Cursor / Codex): `https://attributionrepair.com/mcp`
- Official pricing & 8 QA acceptance tests: https://attributionrepair.com/official/

## Install

```bash
# Node.js (npm)
npx attribution-check gcd "gcd=13l3l3l3l1"

# Python (PyPI)
pip install attribution-check
```

## Commands

### 1. Decode Google Consent Mode v2 (`gcs` / `gcd`)
Flags missing inline defaults (`l`, `m`, `n`) that break EEA/UK conversion modeling and remarketing audiences:

```bash
attribution-check gcd "https://www.google-analytics.com/g/collect?v=2&gcs=G111&gcd=13l3l3l3l1"
```

### 2. Look Up Google Ads Data Manager API & Meta CAPI Error Codes
Covers post-June 15, 2026 Data Manager API blocks (`CUSTOMER_NOT_ALLOWLISTED_FOR_THIS_FEATURE`), `EXPIRED_EVENT`, `CLICK_NOT_FOUND`, `UNPARSEABLE_GCLID`, `TOO_RECENT_CLICK`, `CONVERSION_PRECEDES_EVENT`, `META_DUPLICATE_EVENTS`, and `META_LOW_EMQ`:

```bash
attribution-check error CUSTOMER_NOT_ALLOWLISTED_FOR_THIS_FEATURE
```

### 3. Validate Offline Conversion Payloads & Compute SHA-256 Hashes
Checks single-click-ID mutual exclusion (`gclid` vs. `gbraid`/`wbraid`), strict ISO-8601 timezone offsets, the 6-hour `TOO_RECENT_CLICK` floor, the 90-day `EXPIRED_EVENT` cliff, numeric conversion values, deterministic `order_id` deduplication, and computes normalized SHA-256 email & E.164 phone hashes:

```bash
attribution-check validate payload.json
```

### 4. Read-Only Initial-HTML Attribution Leak Scan
Checks a live URL for CMP scripts, synchronous inline Consent Mode v2 defaults, third-party booking iframes (`calendly.com`, `chilipiper.com`, `typeform.com`), click-ID persistence, and first-party sGTM loaders:

```bash
attribution-check scan https://example.com
```

## License

MIT — Copyright (c) 2026 AttributionRepair (Farhan Munshi).
