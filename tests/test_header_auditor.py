"""
test_header_auditor.py
----------------------
Tests for auditor/header_auditor.py.

Strategy: mock safe_get() (from ssrf_guard) so tests never make real HTTP
requests. Build fake Response objects with a custom `.headers` dict.

Test cases to write when implementing header_auditor:
    fetch_headers():
      - All headers present → returns lowercased header dict
      - safe_get() raises SSRFBlockedError → propagates the exception

    audit_headers():
      - All 6 security headers present → score=6, grade="A", missing=[]
      - 5 headers present              → score=5, grade="B"
      - 3 headers present              → score=3, grade="C"
      - 0 headers present              → score=0, grade="F"
      - Result dict always has keys: url, present, missing, score, grade

Example mock pattern (uncomment and adapt when ready):

    from unittest.mock import patch, MagicMock
    from auditor.header_auditor import audit_headers

    def test_all_headers_present():
        fake_response = MagicMock()
        fake_response.headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        with patch("auditor.header_auditor.safe_get", return_value=fake_response):
            result = audit_headers("https://example.com")
            assert result["grade"] == "A"
            assert result["score"] == 6
            assert result["missing"] == []
"""
import pytest
# from unittest.mock import patch, MagicMock
# from auditor.header_auditor import audit_headers, fetch_headers


class TestFetchHeaders:
    """Tests for fetch_headers()."""

    def test_returns_lowercased_headers(self):
        pytest.skip("Implement header_auditor.fetch_headers first")

    def test_propagates_ssrf_error(self):
        pytest.skip("Implement header_auditor.fetch_headers first")


class TestAuditHeaders:
    """Tests for audit_headers()."""

    def test_all_headers_present_grade_a(self):
        pytest.skip("Implement header_auditor.audit_headers first")

    def test_five_headers_grade_b(self):
        pytest.skip("Implement header_auditor.audit_headers first")

    def test_three_headers_grade_c(self):
        pytest.skip("Implement header_auditor.audit_headers first")

    def test_no_headers_grade_f(self):
        pytest.skip("Implement header_auditor.audit_headers first")

    def test_result_has_required_keys(self):
        pytest.skip("Implement header_auditor.audit_headers first")
