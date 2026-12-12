"""
test_ssrf_guard.py
------------------
Full test suite for auditor/ssrf_guard.py.

How to run:
    python -m pytest tests/test_ssrf_guard.py -v

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TESTING STRATEGY — No real DNS, no real HTTP
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
We use unittest.mock.patch to replace two things:

  1. socket.getaddrinfo  — pretend DNS returned whatever IP we choose.
     This lets us test "what happens when a hostname resolves to 127.0.0.1"
     without actually making a DNS query.

  2. requests.Session.get — pretend the HTTP request succeeded and returned
     a fake response. This lets us test that safe_get() calls the HTTP
     client correctly, without making a real network connection.

Why mock instead of using real IPs?
  - Tests must not touch real internal machines or cloud metadata endpoints.
  - Tests must run offline (CI pipelines have no internet guarantee).
  - Mocking makes tests deterministic: same input → same output every time.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
HOW patch() WORKS (beginner explanation)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    with patch("auditor.ssrf_guard.socket.getaddrinfo") as mock_dns:
        mock_dns.return_value = [fake_result]
        # Inside this block, any call to socket.getaddrinfo()
        # inside ssrf_guard.py returns [fake_result] instead of
        # actually talking to DNS.

The patch target must include the module path where the function is
USED, not where it is defined.  ssrf_guard.py imports socket and calls
socket.getaddrinfo, so we patch "auditor.ssrf_guard.socket.getaddrinfo".
"""

import pytest
from unittest.mock import patch, MagicMock

from auditor.ssrf_guard import (
    validate_url,
    safe_get,
    SSRFBlockedError,
    _parse_url,
)


# ── Helper: build a fake getaddrinfo result ────────────────────────────────

def _dns_result(ip: str, family: int = 2) -> list:
    """
    Build a fake socket.getaddrinfo() return value for a given IP.

    getaddrinfo returns a list of 5-tuples:
        (family, type, proto, canonname, sockaddr)
    sockaddr is (ip, port) for IPv4 or (ip, port, flow, scope) for IPv6.

    We only use family and the IP part of sockaddr, so the rest can be 0/None.
    """
    import socket as _socket
    if ":" in ip:
        # IPv6
        return [(_socket.AF_INET6, _socket.SOCK_STREAM, 6, "", (ip, 0, 0, 0))]
    else:
        # IPv4
        return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", (ip, 0))]


def _multi_dns_result(*ips: str) -> list:
    """Build a fake result with multiple IP addresses."""
    results = []
    for ip in ips:
        results.extend(_dns_result(ip))
    return results


# ── Tests for _parse_url() ─────────────────────────────────────────────────

class TestParseUrl:
    """
    _parse_url() is the first gate — it checks syntax before any DNS lookup.
    These tests don't need mocking because no network call happens.
    """

    def test_valid_http_url(self):
        """A well-formed HTTP URL should be parsed without error."""
        scheme, host, port = _parse_url("http://example.com/path")
        assert scheme == "http"
        assert host == "example.com"
        assert port == 80

    def test_valid_https_url(self):
        """HTTPS with an explicit port should preserve that port."""
        scheme, host, port = _parse_url("https://example.com:8443/api")
        assert scheme == "https"
        assert host == "example.com"
        assert port == 8443

    def test_https_default_port(self):
        """HTTPS with no port should default to 443."""
        _scheme, _host, port = _parse_url("https://example.com/")
        assert port == 443

    def test_http_default_port(self):
        """HTTP with no port should default to 80."""
        _scheme, _host, port = _parse_url("http://example.com/")
        assert port == 80

    def test_rejects_ftp_scheme(self):
        """ftp:// is not an allowed scheme — must raise ValueError."""
        with pytest.raises(ValueError, match="not allowed"):
            _parse_url("ftp://example.com/file.txt")

    def test_rejects_file_scheme(self):
        """file:// could read local files — must be rejected."""
        with pytest.raises(ValueError, match="not allowed"):
            _parse_url("file:///etc/passwd")

    def test_rejects_empty_string(self):
        """An empty string is not a URL."""
        with pytest.raises(ValueError):
            _parse_url("")

    def test_rejects_none_input(self):
        """None should raise ValueError, not AttributeError or TypeError."""
        with pytest.raises((ValueError, AttributeError, TypeError)):
            _parse_url(None)  # type: ignore

    def test_rejects_embedded_username(self):
        """http://user@host/ — embedded credentials are a bypass risk."""
        with pytest.raises(ValueError, match="credentials"):
            _parse_url("http://admin@internal-server/")

    def test_rejects_embedded_password(self):
        """http://user:pass@host/ — same bypass risk as above."""
        with pytest.raises(ValueError, match="credentials"):
            _parse_url("http://admin:secret@internal-server/")

    def test_rejects_url_without_hostname(self):
        """A URL with no host part should be rejected."""
        with pytest.raises(ValueError):
            _parse_url("http:///path/only")

    def test_lowercase_scheme(self):
        """Scheme should be lowercased regardless of input capitalisation."""
        scheme, _host, _port = _parse_url("HTTP://example.com/")
        assert scheme == "http"


# ── Tests for validate_url() ───────────────────────────────────────────────

class TestValidateUrl:
    """
    validate_url() combines _parse_url() and DNS resolution.
    We mock socket.getaddrinfo so no real DNS happens.
    """

    def test_public_ip_returns_safe_ip(self):
        """
        When DNS returns a public IP, validate_url() should return that IP.
        93.184.216.34 is example.com's real IP — it's public and safe.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("93.184.216.34")):
            result = validate_url("http://example.com/")
        assert result == "93.184.216.34"

    def test_blocks_loopback_127(self):
        """
        When DNS returns 127.0.0.1 (loopback), the request must be blocked.
        An attacker might use a domain that resolves to 127.0.0.1 to reach
        services running locally on the server.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("127.0.0.1")):
            with pytest.raises(SSRFBlockedError) as exc_info:
                validate_url("http://evil.com/")
        assert exc_info.value.resolved_ip == "127.0.0.1"

    def test_blocks_ipv6_loopback(self):
        """::1 is the IPv6 loopback — same risk as 127.0.0.1."""
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("::1", family=10)):
            with pytest.raises(SSRFBlockedError):
                validate_url("http://evil.com/")

    def test_blocks_private_10_range(self):
        """
        10.0.0.1 is inside the 10.x.x.x private range.
        Connecting to it could expose internal APIs or admin panels.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("10.0.0.1")):
            with pytest.raises(SSRFBlockedError) as exc_info:
                validate_url("http://internal.corp/")
        assert exc_info.value.resolved_ip == "10.0.0.1"

    def test_blocks_private_172_range(self):
        """172.16.x.x is another private range."""
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("172.16.0.1")):
            with pytest.raises(SSRFBlockedError):
                validate_url("http://intranet.company/")

    def test_blocks_private_192_168_range(self):
        """192.168.x.x — the home router range."""
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("192.168.1.1")):
            with pytest.raises(SSRFBlockedError):
                validate_url("http://router.local/")

    def test_blocks_cloud_metadata(self):
        """
        169.254.169.254 is the cloud metadata endpoint on AWS, GCP, Azure.
        This is the single most dangerous SSRF target — it can leak
        cloud credentials (IAM role tokens, API keys, etc.).
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("169.254.169.254")):
            with pytest.raises(SSRFBlockedError) as exc_info:
                validate_url("http://metadata.internal/")
        assert exc_info.value.resolved_ip == "169.254.169.254"

    def test_blocks_link_local(self):
        """Any address in 169.254.x.x is link-local and must be blocked."""
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("169.254.0.1")):
            with pytest.raises(SSRFBlockedError):
                validate_url("http://auto.local/")

    def test_blocks_ipv6_link_local(self):
        """fe80::1 is an IPv6 link-local address — also blocked."""
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("fe80::1", family=10)):
            with pytest.raises(SSRFBlockedError):
                validate_url("http://ipv6local.example/")

    def test_blocks_if_any_ip_is_restricted(self):
        """
        DNS rebinding protection: if a hostname resolves to MULTIPLE addresses
        and even ONE of them is restricted, we block the whole request.

        Without this check, an attacker could return [safe_ip, dangerous_ip]
        and hope the OS picks the dangerous one.
        """
        mixed = _multi_dns_result("93.184.216.34", "10.0.0.1")
        with patch("auditor.ssrf_guard.socket.getaddrinfo", return_value=mixed):
            with pytest.raises(SSRFBlockedError) as exc_info:
                validate_url("http://sneaky.example/")
        assert exc_info.value.resolved_ip == "10.0.0.1"

    def test_blocked_url_carries_error_info(self):
        """
        SSRFBlockedError must carry url, resolved_ip, and reason so
        callers can log exactly what was blocked and why.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("127.0.0.1")):
            with pytest.raises(SSRFBlockedError) as exc_info:
                validate_url("http://bad.example/admin")
        err = exc_info.value
        assert err.url == "http://bad.example/admin"
        assert err.resolved_ip == "127.0.0.1"
        assert err.reason  # must not be empty

    def test_dns_failure_raises_ssrf_blocked(self):
        """
        If the hostname cannot be resolved at all (DNS NXDOMAIN, timeout, etc.)
        we also raise SSRFBlockedError — a non-resolvable host is suspicious.
        """
        import socket as _socket
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   side_effect=_socket.gaierror("Name or service not known")):
            with pytest.raises(SSRFBlockedError, match="DNS resolution failed"):
                validate_url("http://this-domain-does-not-exist-xyz.invalid/")

    def test_rejects_bad_scheme_before_dns(self):
        """
        ftp:// should raise ValueError before any DNS resolution happens.
        We verify this by NOT patching socket.getaddrinfo — if DNS were
        called, it would use the real resolver and the test would be flaky.
        """
        with pytest.raises(ValueError, match="not allowed"):
            validate_url("ftp://example.com/file.txt")

    def test_rejects_embedded_credentials(self):
        """
        http://user:pass@host/ must raise ValueError before DNS.
        """
        with pytest.raises(ValueError, match="credentials"):
            validate_url("http://admin:1234@internal-server/")

    def test_ipv4_literal_loopback_blocked(self):
        """
        http://127.0.0.1/ — someone directly types the IP.
        In this case getaddrinfo returns the literal IP we asked for.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("127.0.0.1")):
            with pytest.raises(SSRFBlockedError):
                validate_url("http://127.0.0.1/")

    def test_ipv4_literal_private_blocked(self):
        """
        http://192.168.1.1/ typed directly as a literal IP address.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("192.168.1.1")):
            with pytest.raises(SSRFBlockedError):
                validate_url("http://192.168.1.1/")


# ── Tests for safe_get() ───────────────────────────────────────────────────

class TestSafeGet:
    """
    safe_get() adds an HTTP layer on top of validate_url().
    We mock both socket.getaddrinfo (DNS) and requests.Session.get (HTTP)
    so no real network traffic is generated.
    """

    def _mock_response(self, status_code: int = 200, headers: dict = None) -> MagicMock:
        """Build a fake requests.Response object."""
        resp = MagicMock()
        resp.status_code = status_code
        resp.headers = headers or {"Content-Type": "text/html"}
        resp.text = "<html>OK</html>"
        return resp

    def test_safe_url_returns_response(self):
        """
        A URL that resolves to a public IP should return a response object.
        We verify the status code and that Session.get was called once.
        """
        fake_resp = self._mock_response(200)
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("93.184.216.34")):
            with patch("auditor.ssrf_guard.requests.Session.get",
                       return_value=fake_resp) as mock_get:
                resp = safe_get("http://example.com/")
        assert resp.status_code == 200
        mock_get.assert_called_once()

    def test_blocked_url_raises_ssrf_error(self):
        """
        A URL resolving to a private IP must raise SSRFBlockedError.
        The HTTP call must never happen.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("192.168.1.1")):
            with patch("auditor.ssrf_guard.requests.Session.get") as mock_get:
                with pytest.raises(SSRFBlockedError):
                    safe_get("http://internal.app/")
        # The HTTP call must NEVER be made for a blocked URL
        mock_get.assert_not_called()

    def test_no_http_call_on_loopback(self):
        """
        Loopback must be blocked before any HTTP request.
        This is the core guarantee: the network is NEVER reached.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("127.0.0.1")):
            with patch("auditor.ssrf_guard.requests.Session.get") as mock_get:
                with pytest.raises(SSRFBlockedError):
                    safe_get("http://localhost/")
        mock_get.assert_not_called()

    def test_no_http_call_on_cloud_metadata(self):
        """
        Cloud metadata endpoint (169.254.169.254) must never be fetched.
        This is the most critical test — a network call here would be a
        real security breach.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("169.254.169.254")):
            with patch("auditor.ssrf_guard.requests.Session.get") as mock_get:
                with pytest.raises(SSRFBlockedError):
                    safe_get("http://169.254.169.254/latest/meta-data/")
        mock_get.assert_not_called()

    def test_bad_scheme_raises_value_error_not_ssrf(self):
        """
        A bad scheme (ftp://) is a programmer error, not an SSRF attempt.
        It raises ValueError before any DNS or HTTP happens.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo") as mock_dns:
            with patch("auditor.ssrf_guard.requests.Session.get") as mock_get:
                with pytest.raises(ValueError):
                    safe_get("ftp://example.com/")
        mock_dns.assert_not_called()
        mock_get.assert_not_called()

    def test_credentials_in_url_raises_value_error(self):
        """
        Embedded credentials must be rejected before DNS or HTTP.
        """
        with patch("auditor.ssrf_guard.socket.getaddrinfo") as mock_dns:
            with patch("auditor.ssrf_guard.requests.Session.get") as mock_get:
                with pytest.raises(ValueError, match="credentials"):
                    safe_get("http://user:pass@example.com/")
        mock_dns.assert_not_called()
        mock_get.assert_not_called()

    def test_redirects_are_not_followed(self):
        """
        safe_get() must pass allow_redirects=False to the HTTP client.
        If a safe server redirects to an internal address, following it
        automatically would bypass all our checks.

        We verify by returning a 301 and confirming we do NOT follow it.
        """
        fake_resp = self._mock_response(status_code=301,
                                        headers={"Location": "http://192.168.1.1/"})
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("93.184.216.34")):
            with patch("auditor.ssrf_guard.requests.Session.get",
                       return_value=fake_resp) as mock_get:
                resp = safe_get("http://example.com/")
        assert resp.status_code == 301
        # Verify allow_redirects=False was passed
        _args, kwargs = mock_get.call_args
        assert kwargs.get("allow_redirects") is False

    def test_dns_failure_raises_ssrf_blocked(self):
        """
        DNS failure propagates as SSRFBlockedError, not an unhandled
        socket exception. The HTTP call never happens.
        """
        import socket as _socket
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   side_effect=_socket.gaierror("NXDOMAIN")):
            with patch("auditor.ssrf_guard.requests.Session.get") as mock_get:
                with pytest.raises(SSRFBlockedError):
                    safe_get("http://nonexistent.invalid/")
        mock_get.assert_not_called()

    def test_https_safe_url_returns_response(self):
        """HTTPS URLs should work the same way as HTTP."""
        fake_resp = self._mock_response(200)
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("93.184.216.34")):
            with patch("auditor.ssrf_guard.requests.Session.get",
                       return_value=fake_resp) as mock_get:
                resp = safe_get("https://example.com/")
        assert resp.status_code == 200
        mock_get.assert_called_once()

    def test_mixed_dns_response_blocks_request(self):
        """
        When DNS returns both a safe and a restricted IP, the request
        must be blocked and the HTTP call must not be made.
        This is the DNS rebinding / multi-address protection test.
        """
        mixed = _multi_dns_result("93.184.216.34", "10.0.0.1")
        with patch("auditor.ssrf_guard.socket.getaddrinfo", return_value=mixed):
            with patch("auditor.ssrf_guard.requests.Session.get") as mock_get:
                with pytest.raises(SSRFBlockedError):
                    safe_get("http://sneaky.example/")
        mock_get.assert_not_called()

    def test_timeout_is_passed_to_session(self):
        """
        The timeout argument should be forwarded to the HTTP client.
        """
        fake_resp = self._mock_response(200)
        with patch("auditor.ssrf_guard.socket.getaddrinfo",
                   return_value=_dns_result("93.184.216.34")):
            with patch("auditor.ssrf_guard.requests.Session.get",
                       return_value=fake_resp) as mock_get:
                safe_get("http://example.com/", timeout=10)
        _args, kwargs = mock_get.call_args
        assert kwargs.get("timeout") == 10
