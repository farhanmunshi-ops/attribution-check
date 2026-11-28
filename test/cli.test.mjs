import test from "node:test";
import assert from "node:assert/strict";
import { decodeConsent, lookupError, validatePayload } from "../bin/attribution-check.mjs";

test("decodeConsent flags missing v2 defaults on gcd=13l3l3l3l1", () => {
  const res = decodeConsent("https://www.google-analytics.com/g/collect?gcs=G111&gcd=13l3l3l3l1");
  assert.equal(res.ok, true);
  assert.equal(res.missingDefault, true);
  assert.equal(res.signals.length, 4);
  assert.equal(res.signals[0].code, "l");
});

test("lookupError resolves June 2026 Data Manager API cutoff", () => {
  const res = lookupError("CUSTOMER_NOT_ALLOWLISTED_FOR_THIS_FEATURE");
  assert.equal(res.count, 1);
  assert.match(res.matches[0].fix, /datamanager\.googleapis\.com\/v1\/events:ingest/);
});

test("validatePayload detects gclid/gbraid collision and >90d EXPIRED_EVENT", () => {
  const res = validatePayload({
    gclid: "Cj0KCQiA123",
    gbraid: "0AAAA-IOS",
    click_time: "2026-07-10T14:22:00-05:00",
    conversion_time: "2026-11-20T16:05:11-05:00",
    conversion_value: "$48,000",
    email: "  Alex@Company.com ",
    phone: "(415) 555-0192"
  });
  assert.equal(res.ok, false);
  assert.ok(res.errorCount >= 4);
  assert.equal(res.normalizedIdentifiers.hashed_email_sha256.length, 64);
  assert.equal(res.normalizedIdentifiers.hashed_phone_sha256.length, 64);
});
