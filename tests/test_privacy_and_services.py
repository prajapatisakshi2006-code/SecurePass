import hashlib
import unittest
from unittest.mock import patch

from app.ai.advisor import explain_assessment, sanitize_metadata
from app.services.breach_checker import check_breach
from app.services.analysis_service import assess_password
from app.services.breach_checker import BreachLookupError
from app.services.report import render_report


class FakeResponse:
    def __init__(self, body): self.body = body
    def __enter__(self): return self
    def __exit__(self, *args): return None
    def read(self, limit): return self.body.encode("ascii")


class PrivacyServiceTests(unittest.TestCase):
    def test_hibp_sends_only_hash_prefix_and_counts_local_suffix(self):
        password = "example-password"
        digest = hashlib.sha1(password.encode()).hexdigest().upper()
        captured = {}
        def fake(request, timeout):
            captured["url"] = request.full_url
            captured["headers"] = dict(request.header_items())
            return FakeResponse(f"{digest[5:]}:7\n")
        with patch("app.services.breach_checker.urlopen", fake): result = check_breach(password)
        self.assertTrue(captured["url"].endswith(digest[:5]))
        self.assertNotIn(digest[5:], captured["url"])
        self.assertEqual(result["occurrences"], 7)

    def test_hibp_nonmatching_response_is_not_found(self):
        with patch("app.services.breach_checker.urlopen", lambda request, timeout: FakeResponse("0" * 35 + ":1\n")):
            self.assertEqual(check_breach("another-password")["status"], "not_found")

    def test_hibp_malformed_response_is_unknown_not_not_found(self):
        with patch("app.services.breach_checker.urlopen", lambda request, timeout: FakeResponse("service unavailable")):
            with self.assertRaises(BreachLookupError):
                check_breach("another-password")

    def test_hibp_padding_row_with_zero_count_is_not_exposed(self):
        password = "padding-row-example"
        digest = hashlib.sha1(password.encode()).hexdigest().upper()
        with patch("app.services.breach_checker.urlopen", lambda request, timeout: FakeResponse(f"{digest[5:]}:0\n")):
            result = check_breach(password)
        self.assertEqual(result["status"], "not_found")

    def test_ai_metadata_and_report_exclude_password(self):
        secret = "UniqueUserPassword-DoNotLeak-832!"
        assessment = {"strength_score": 3, "length": len(secret), "dictionary_match": False,
                      "patterns": [], "entropy": {"category": "high", "theoretical_entropy_bits": 80},
                      "breach": {"status": "not_checked"}, "recommendations": ["Use a unique password"]}
        self.assertNotIn(secret, repr(sanitize_metadata(assessment)))
        self.assertNotIn(secret, repr(explain_assessment(assessment)))
        self.assertNotIn(secret, render_report(assessment))

    def test_metadata_allowlist_drops_untrusted_fields(self):
        secret = "should-not-forward"
        meta = sanitize_metadata({"password": secret, "strength_score": 2, "length": 5,
                                  "entropy": {"category": "low"}, "breach": {"status": "exposed"},
                                  "patterns": [], "dictionary_match": False})
        self.assertNotIn(secret, repr(meta))
        self.assertEqual(meta["breach_status"], "exposed")

    def test_breach_network_failure_becomes_unknown(self):
        with patch("app.services.analysis_service.check_breach", side_effect=BreachLookupError("offline")):
            result = assess_password("example-password", include_breach_check=True)
        self.assertEqual(result["breach"]["status"], "unknown")


if __name__ == "__main__": unittest.main()
