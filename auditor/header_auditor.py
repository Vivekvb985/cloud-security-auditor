"""
header_auditor.py
-----------------
Fetches a URL and audits its HTTP response headers for security best practices.

Modern browsers rely on security headers to block attacks like XSS, clickjacking,
and MIME sniffing. A server that omits these headers leaves users unnecessarily
exposed.

CHECKLIST — headers this module will look for:
  - Content-Security-Policy   : Restricts resource origins to block XSS
  - Strict-Transport-Security : Forces HTTPS for all future visits (HSTS)
  - X-Content-Type-Options    : Prevents MIME-type sniffing (must be "nosniff")
  - X-Frame-Options           : Blocks the page from being iframed (clickjacking)
  - Referrer-Policy           : Controls how much referrer info is sent
  - Permissions-Policy        : Restricts access to browser APIs (camera, mic, etc.)

Data structures to define:
    SECURITY_HEADERS: dict[str, str]
        Maps each header name → a plain-English description of why it matters.
        Used by reporter.py to produce human-readable output.

Functions to implement:
    fetch_headers(url: str) -> dict[str, str]
        Uses ssrf_guard.safe_get() to fetch the URL safely.
        Returns a dict of all response headers (lowercased keys for consistency).

    audit_headers(url: str) -> dict
        Calls fetch_headers(), then checks each entry in SECURITY_HEADERS.
        Returns a structured result dict:
        {
            "url": <url>,
            "present": [list of found headers],
            "missing": [list of missing headers],
            "score": <int 0-6>,           # one point per present header
            "grade": <str "A"/"B"/"C"/"F">
        }

Grading scale (implement in audit_headers):
    6/6 → A   (excellent)
    4-5/6 → B (good)
    2-3/6 → C (needs work)
    0-1/6 → F (critically insecure)
"""
from auditor.ssrf_guard import safe_get

# Header name → why it matters
SECURITY_HEADERS: dict = {
    "content-security-policy": "Prevents XSS and data injection attacks.",
    "strict-transport-security": "Enforces HTTPS connections (HSTS).",
    "x-content-type-options": "Prevents MIME-type sniffing by the browser.",
    "x-frame-options": "Protects against clickjacking via iframes.",
    "referrer-policy": "Controls how much referrer information is shared.",
    "permissions-policy": "Restricts browser feature access (camera, mic, etc.).",
}


def fetch_headers(url: str) -> dict:
    """
    Safely fetch `url` and return its response headers as a lowercased dict.

    Raises:
        SSRFBlockedError: If the URL resolves to a restricted IP.
        requests.RequestException: For connection or timeout errors.
    """
    raise NotImplementedError("Implement me!")


def audit_headers(url: str) -> dict:
    """
    Run the full header audit for `url`.

    Returns:
        A result dict with keys: url, present, missing, score, grade.
    """
    raise NotImplementedError("Implement me!")
