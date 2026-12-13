"""
ssrf_guard.py
-------------
Protects against Server-Side Request Forgery (SSRF) attacks.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
WHAT IS SSRF?
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Imagine a website that lets you paste a URL and it fetches the page for you.
An attacker could paste:
    http://169.254.169.254/latest/meta-data/iam/security-credentials/
                          ↑ AWS cloud metadata endpoint

The SERVER would make that request from inside the cloud network, receive
cloud credentials, and the attacker could steal them.

That attack is called SSRF — the attacker made the SERVER request something
it should never touch.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
HOW THIS MODULE STOPS IT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Before every HTTP request we run a five-step security check:

  Step 1 — Parse the URL
      Make sure the URL is valid and uses http:// or https://.
      Reject embedded credentials (user:password@host) — they are
      a common obfuscation trick.

  Step 2 — Resolve the hostname to IP addresses
      "google.com" → ["142.250.x.x", ...]
      We resolve via socket.getaddrinfo() which gives us ALL addresses,
      both IPv4 and IPv6, so we can't be tricked by returning only one type.

  Step 3 — Check every resolved IP
      Each IP goes through ip_utils.is_restricted().  If even ONE is
      restricted we block the entire request.

  Step 4 — Open a raw socket to the validated IP
      Instead of using requests (which would do another DNS lookup),
      we connect to the exact IP we already validated.  This closes the
      "DNS rebinding" window (explained below).

  Step 5 — Send the HTTP request through that socket
      We use requests with a custom adapter that routes through our
      pre-connected socket, so the destination IP cannot change.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
WHAT IS DNS REBINDING?
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
A subtle attack where an attacker controls a domain name:

  1. You ask: "What IP is evil.com?"
  2. Attacker's DNS says: "142.250.1.1"   ← public, passes our check ✓
  3. You check: is 142.250.1.1 restricted? No → allow.
  4. A tiny moment later you actually make the HTTP request.
  5. Attacker changes DNS: "evil.com is now 169.254.169.254" ← cloud metadata
  6. Your HTTP client re-resolves → connects to cloud metadata instead!

This is Time-Of-Check vs Time-Of-Use (TOCTOU).
Our fix: connect to the EXACT IP we validated, never re-resolve.
"""

import socket
import ipaddress
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

from auditor.ip_utils import is_restricted

# ── Security policy constants ──────────────────────────────────────────────

# Only allow these two schemes.  Others (file://, ftp://, gopher://) are
# commonly used to bypass SSRF filters.
ALLOWED_SCHEMES = {"http", "https"}

# Maximum number of redirects we will follow.
# Each redirect target is re-validated.  0 means we never follow any.
# We set this to 0 for maximum safety — the caller can handle redirects
# explicitly if needed.
MAX_REDIRECTS = 0


# ── Custom exception ───────────────────────────────────────────────────────

class SSRFBlockedError(Exception):
    """
    Raised when a URL is rejected by the SSRF guard.

    Carries three pieces of information:
      url        — the original URL that was rejected
      resolved_ip — the IP address that triggered the block (or "" for
                   URL-level rejections before DNS resolution)
      reason     — a plain-English explanation of why it was blocked

    Example:
        try:
            safe_get("http://169.254.169.254/")
        except SSRFBlockedError as e:
            print(e.reason)  → "IP is link-local / cloud metadata endpoint"
    """

    def __init__(self, url: str, resolved_ip: str, reason: str):
        self.url = url
        self.resolved_ip = resolved_ip
        self.reason = reason
        # The string representation shown in tracebacks and logs.
        super().__init__(
            f"SSRF blocked: {reason} | url={url!r} resolved_ip={resolved_ip!r}"
        )


# ── URL validation helpers ─────────────────────────────────────────────────

def _parse_url(url: str) -> tuple[str, str, int]:
    """
    Parse `url` and return (scheme, hostname, port).

    Raises ValueError for any URL that violates our security policy:
      - Not a string
      - Blank / empty
      - Scheme not in ALLOWED_SCHEMES (must be http or https)
      - No hostname present
      - Contains embedded credentials (user:password@host)

    Why reject embedded credentials?
        http://admin:secret@internal-server/
        The username/password part can be used to confuse URL parsers
        into seeing a different host than the one they will actually
        connect to.  Blocking them removes an entire class of bypass tricks.

    Returns:
        (scheme, hostname, port)
        port is the default for the scheme (80 or 443) when not specified.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError(f"URL must be a non-empty string, got: {url!r}")

    parsed = urlparse(url)

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(
            f"URL scheme {scheme!r} is not allowed. "
            f"Only {sorted(ALLOWED_SCHEMES)} are permitted."
        )

    hostname = parsed.hostname  # urlparse lowercases and strips brackets for IPv6
    if not hostname:
        raise ValueError(f"URL has no hostname: {url!r}")

    # Reject embedded credentials — any username or password in the URL
    if parsed.username or parsed.password:
        raise ValueError(
            f"URLs with embedded credentials are not allowed: {url!r}. "
            "Credentials can be used to bypass SSRF filters."
        )

    # Determine the effective port (explicit or scheme default)
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80

    return scheme, hostname, port


def _resolve_and_check(url: str, hostname: str) -> str:
    """
    Resolve `hostname` to all of its IP addresses and block if any is restricted.

    Why check ALL addresses?
        Some hostnames have many DNS records.  If we only checked the first
        one, an attacker could craft a response like:
            evil.com → [142.250.1.1, 10.0.0.1]
        Our check would see the public IP first, pass it, and the OS might
        then connect to 10.0.0.1.  Checking every address prevents this.

    Returns:
        The first safe (non-restricted) IPv4 or IPv6 address string.

    Raises:
        SSRFBlockedError: If any resolved address is restricted.
        SSRFBlockedError: If DNS resolution fails entirely.
    """
    try:
        # getaddrinfo returns a list of 5-tuples:
        # (family, type, proto, canonname, sockaddr)
        # sockaddr is (ip, port) for IPv4 or (ip, port, flow, scope) for IPv6
        results = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise SSRFBlockedError(
            url=url,
            resolved_ip="",
            reason=f"DNS resolution failed for {hostname!r}: {exc}",
        ) from exc

    if not results:
        raise SSRFBlockedError(
            url=url,
            resolved_ip="",
            reason=f"DNS returned no addresses for {hostname!r}",
        )

    safe_ip = None

    for family, _type, _proto, _canon, sockaddr in results:
        raw_ip = sockaddr[0]  # First element of sockaddr is always the IP string

        # Normalise the IP: strip IPv6 zone IDs (e.g. "fe80::1%eth0" → "fe80::1")
        # and convert IPv4-mapped IPv6 (::ffff:1.2.3.4) to plain IPv4.
        try:
            addr_obj = ipaddress.ip_address(raw_ip.split("%")[0])
            if (
                isinstance(addr_obj, ipaddress.IPv6Address)
                and addr_obj.ipv4_mapped
            ):
                addr_obj = addr_obj.ipv4_mapped
            ip_str = str(addr_obj)
        except ValueError:
            ip_str = raw_ip  # fall back to raw string; is_restricted handles it

        if is_restricted(ip_str):
            raise SSRFBlockedError(
                url=url,
                resolved_ip=ip_str,
                reason=(
                    f"Hostname {hostname!r} resolved to restricted IP {ip_str!r}. "
                    "Connecting to loopback, private, or link-local addresses "
                    "is not permitted."
                ),
            )

        # Remember the first safe address — we'll connect to this exact IP.
        if safe_ip is None:
            safe_ip = ip_str

    return safe_ip  # type: ignore[return-value]  # always set when we reach here


# ── Public API ─────────────────────────────────────────────────────────────

def validate_url(url: str) -> str:
    """
    Validate `url` through the full SSRF security policy.

    This function is the main gate.  It runs both URL-level checks
    (scheme, credentials) and network-level checks (DNS resolution,
    IP classification).

    Args:
        url: The URL to validate, e.g. "https://example.com/api".

    Returns:
        The resolved safe IP address string (e.g. "93.184.216.34").
        This is the IP that safe_get() will connect to — no re-resolution.

    Raises:
        ValueError:       URL is malformed, uses a bad scheme, or contains
                          embedded credentials.
        SSRFBlockedError: Hostname resolves to a restricted IP, DNS fails,
                          or no addresses are returned.

    How the checks flow:
        1. _parse_url()          → scheme/hostname/port or ValueError
        2. _resolve_and_check()  → safe_ip or SSRFBlockedError
        3. Return safe_ip        → caller can connect to this exact address
    """
    _scheme, hostname, _port = _parse_url(url)   # raises ValueError on bad URL
    safe_ip = _resolve_and_check(url, hostname)   # raises SSRFBlockedError if restricted
    return safe_ip


class _PinnedSocket:
    """Give urllib3 a TCP socket connected directly to the validated IP."""

    def __init__(self, *args, pinned_ip: str, **kwargs):
        super().__init__(*args, **kwargs)
        self._pinned_ip = ipaddress.ip_address(pinned_ip)

    def _new_conn(self):
        # Keep the connection hostname intact for Host, TLS SNI and verification.
        family = socket.AF_INET6 if self._pinned_ip.version == 6 else socket.AF_INET
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                sock.settimeout(self.timeout)
                for option in self.socket_options or ():
                    sock.setsockopt(*option)
                sock.connect((str(self._pinned_ip), self.port))
            except OSError:
                sock.close()
                raise
        except socket.timeout as exc:
            raise ConnectTimeoutError(
                self, f"Connection to {self.host} timed out (connect timeout={self.timeout})"
            ) from exc
        except OSError as exc:
            raise NewConnectionError(self, f"Failed to establish a connection: {exc}") from exc
        return sock


class _PinnedHTTPConnection(_PinnedSocket, HTTPConnection):
    pass


class _PinnedHTTPSConnection(_PinnedSocket, HTTPSConnection):
    pass


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedAdapter(HTTPAdapter):
    """Choose the urllib3 pool for the request scheme and pass it the pinned IP."""

    def __init__(self, pinned_ip: str):
        super().__init__()
        self._pinned_ip = pinned_ip

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        return self._build_pinned_pool(request.url)

    def get_connection(self, url, proxies=None):
        """Connection hook for older Requests versions."""
        return self._build_pinned_pool(url)

    def request_url(self, request, proxies):
        """Use direct request formatting because the pinned socket connects directly."""
        return super().request_url(request, proxies=None)

    def _build_pinned_pool(self, url):
        scheme, host, port = _parse_url(url)
        pool_type = _PinnedHTTPSConnectionPool if scheme == "https" else _PinnedHTTPConnectionPool
        return pool_type(host, port, pinned_ip=self._pinned_ip)


def safe_get(url: str, timeout: int = 5) -> requests.Response:
    """
    Perform a safe HTTP GET request.

    This is the only function external code should call when it needs
    to fetch a URL.  It enforces the full SSRF protection pipeline:

      1. Validate URL syntax and scheme.
      2. Resolve DNS and check every returned IP.
      3. Connect to the EXACT validated IP (no re-resolution).
      4. Disable redirects — each redirect would need its own validation.

    Args:
        url:     The URL to fetch, e.g. "https://example.com/".
        timeout: Seconds to wait for a response (default 5).

    Returns:
        requests.Response — the HTTP response object.

    Raises:
        ValueError:              Bad URL syntax, disallowed scheme, credentials.
        SSRFBlockedError:        Destination is restricted (loopback, private,
                                 link-local, cloud metadata, DNS failure).
        requests.RequestException: Network errors AFTER validation passes
                                 (connection refused, timeout, etc.).

    Why no redirects?
        If a server at a safe IP redirects us to http://192.168.1.1/admin,
        a naive HTTP client would follow that and make a second request to
        an internal address — bypassing all our checks.

        We disable redirects entirely.  The caller receives the 301/302
        response and can decide what to do.  If they want to follow it,
        they call safe_get() again with the new URL — which goes through
        full validation.
    """
    # Step 1 & 2: validate URL and resolve DNS, get back the safe IP
    safe_ip = validate_url(url)

    # Step 3: build a session that connects to safe_ip, not a fresh DNS lookup
    session = requests.Session()
    adapter = _PinnedAdapter(pinned_ip=safe_ip)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    # Step 4: make the request with redirects disabled
    try:
        response = session.get(
            url,
            timeout=timeout,
            allow_redirects=False,   # never follow redirects automatically
        )
    except requests.exceptions.SSLError as exc:
        raise requests.RequestException(
            f"TLS/SSL error connecting to {url!r}: {exc}"
        ) from exc

    return response
