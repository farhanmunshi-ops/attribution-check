import unittest
from attribution_check.cli import decode_consent, lookup_error, validate_payload


class TestAttributionCheck(unittest.TestCase):
    def test_decode_consent_missing_default(self):
        res = decode_consent("gcs=G111&gcd=13l3l3l3l1")
        self.assertTrue(res["ok"])
        self.assertTrue(res["missingDefault"])
        self.assertEqual(len(res["signals"]), 4)

    def test_lookup_error(self):
        res = lookup_error("CUSTOMER_NOT_ALLOWLISTED_FOR_THIS_FEATURE")
        self.assertEqual(res["count"], 1)
        self.assertIn("datamanager.googleapis.com", res["matches"][0]["fix"])

    def test_validate_payload(self):
        res = validate_payload({
            "gclid": "Cj0KCQiA123",
            "click_time": "2026-10-12T14:22:00-05:00",
            "conversion_time": "2026-11-24T16:05:11-05:00",
            "order_id": "deal_1001",
            "email": "Alex@Company.com",
            "phone": "+14155550192",
        })
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["normalizedIdentifiers"]["hashed_email_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
