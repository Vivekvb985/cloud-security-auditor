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
from unittest.mock import patch

import pytest
from requests import Response, Timeout

from auditor.header_auditor import audit_headers, fetch_headers
from auditor.ssrf_guard import SSRFBlockedError


class TestFetchHeaders:
    """Tests for fetch_headers()."""

    def test_returns_lowercased_headers(self):
        url = "https://example.com/"
        response = Response()
        response.status_code = 200
        response.headers.update({"X-Frame-Options": "DENY", "Content-Type": "text/HTML"})

        with patch("auditor.header_auditor.safe_get", return_value=response) as safe_get:
            assert fetch_headers(url) == {
                "x-frame-options": "DENY",
                "content-type": "text/HTML",
            }

        safe_get.assert_called_once_with(url)

    def test_propagates_ssrf_error(self):
        url = "http://127.0.0.1/"
        error = SSRFBlockedError(url, "127.0.0.1", "Loopback address")

        with patch("auditor.header_auditor.safe_get", side_effect=error):
            with pytest.raises(SSRFBlockedError) as raised:
                fetch_headers(url)

        assert raised.value is error

    def test_propagates_timeout(self):
        error = Timeout("Request timed out")

        with patch("auditor.header_auditor.safe_get", side_effect=error):
            with pytest.raises(Timeout) as raised:
                fetch_headers("https://example.com/")

        assert raised.value is error

    def test_returns_redirect_headers(self):
        url = "https://example.com/"
        response = Response()
        response.status_code = 302
        response.headers["Location"] = "/next"

        with patch("auditor.header_auditor.safe_get", return_value=response) as safe_get:
            assert fetch_headers(url) == {"location": "/next"}

        safe_get.assert_called_once_with(url)


class TestAuditHeaders:
    """Tests for audit_headers()."""

    @pytest.fixture
    def valid_headers(self):
        return {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
        }

    @pytest.fixture
    def run_audit(self):
        def run(headers, url="https://example.com/path?audit=1"):
            with patch("auditor.header_auditor.fetch_headers", return_value=headers) as fetch:
                result = audit_headers(url)
            fetch.assert_called_once_with(url)
            return result

        return run

    def test_all_headers_present_grade_a(self, valid_headers, run_audit):
        result = run_audit(valid_headers)
        assert (result["score"], result["grade"]) == (6, "A")
        assert result["present"] == list(valid_headers)
        assert result["missing"] == []

    def test_five_headers_grade_b(self, valid_headers, run_audit):
        del valid_headers["permissions-policy"]
        result = run_audit(valid_headers)
        assert (result["score"], result["grade"]) == (5, "B")
        assert result["missing"] == ["permissions-policy"]

    def test_three_headers_grade_c(self, valid_headers, run_audit):
        names = ["strict-transport-security", "x-content-type-options", "x-frame-options"]
        result = run_audit({name: valid_headers[name] for name in names})
        assert (result["score"], result["grade"]) == (3, "C")
        assert result["present"] == names

    def test_no_headers_grade_f(self, valid_headers, run_audit):
        result = run_audit({})
        assert (result["score"], result["grade"]) == (0, "F")
        assert result["present"] == []
        assert result["missing"] == list(valid_headers)

    def test_result_has_required_keys(self, run_audit):
        url = "https://example.com/Other?Case=Keep"
        result = run_audit({}, url)
        assert {"url", "present", "missing", "score", "grade", "findings"} <= result.keys()
        assert result["url"] == url

    @pytest.mark.parametrize(
        ("name", "value", "scheme", "explanation"),
        [
            ("content-security-policy", "script-src *", "https", "restriction on scripts"),
            ("strict-transport-security", "max-age=0", "https", "disables HSTS"),
            ("strict-transport-security", "max-age=bad", "https", "integer"),
            ("strict-transport-security", "max-age=31536000", "http", "HTTPS"),
            ("x-content-type-options", "anything", "https", "nosniff"),
            ("x-content-type-options", "  ", "https", "empty"),
            ("x-frame-options", "ALLOW-FROM https://other.test", "https", "obsolete"),
            ("referrer-policy", "unsafe-url", "https", "full referrer URL"),
            ("permissions-policy", "camera=*", "https", "all origins"),
            ("permissions-policy", "camera=(", "https", "feature allowlists"),
        ],
    )
    def test_present_header_can_fail_baseline(self, valid_headers, run_audit, name,
                                             value, scheme, explanation):
        valid_headers[name] = value
        result = run_audit(valid_headers, f"{scheme}://example.com/")
        assert name in result["present"]
        assert name not in result["missing"]
        assert (result["score"], result["grade"]) == (5, "B")
        assert any(
            finding.startswith(f"{name}: ") and explanation in finding
            for finding in result["findings"]
        )

    @pytest.mark.parametrize(
        ("cors_headers", "observation"),
        [
            ({}, "advertised no allowed origin"),
            ({"access-control-allow-origin": "*"}, "any origin for non-credentialed reads"),
            (
                {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"},
                "cannot allow a credentialed read",
            ),
            (
                {
                    "access-control-allow-origin": "https://app.example.com",
                    "access-control-allow-credentials": "true",
                },
                "'https://app.example.com' with credentials allowed",
            ),
        ],
    )
    def test_cors_is_reported_without_changing_grade(
        self, valid_headers, run_audit, cors_headers, observation
    ):
        result = run_audit(valid_headers | cors_headers)
        assert (result["score"], result["grade"]) == (6, "A")
        assert any(
            finding.startswith("CORS: ") and observation in finding
            for finding in result["findings"]
        )
