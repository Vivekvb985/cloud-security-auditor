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
            "score": <int 0-6>,           # one point per baseline check passed
            "grade": <str "A"/"B"/"C"/"F">,
            "findings": [list of header and CORS observations],
        }

Grading scale (implement in audit_headers):
    6/6 → A
    4-5/6 → B
    2-3/6 → C
    0-1/6 → F
"""
from ipaddress import ip_address
import re
from urllib.parse import urlsplit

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

_REFERRER_POLICIES = {
    "no-referrer", "no-referrer-when-downgrade", "origin",
    "origin-when-cross-origin", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin", "unsafe-url",
}
_CSP_TRUSTED_SCRIPT = re.compile(r"'(?:nonce-|sha(?:256|384|512)-)[A-Za-z0-9+/_=-]+'")
_CSP_SCRIPT_SOURCE = re.compile(
    r"'(?:self|none)'|(?:[a-z][a-z0-9+.-]*://)?(?:\*\.)?[\w-]+"
    r"(?:\.[\w-]+)*(?::(?:[0-9]+|\*))?(?:/[^\s;,]*)?",
    re.IGNORECASE,
)
_PERMISSIONS_ALLOWLIST = re.compile(
    r'[\w-]+\s*=\s*(?:\*|\(\s*(?:(?:self|"https?://[^"\s]+")'
    r'(?:\s+(?:self|"https?://[^"\s]+"))*)?\s*\))'
)


def fetch_headers(url: str) -> dict[str, str]:
    """
    Safely fetch `url` and return all response headers with lowercase names.

    Raises:
        ValueError: If the URL is invalid.
        SSRFBlockedError: If the guard blocks the destination.
        requests.RequestException: If the request fails.
    """
    response = safe_get(url)
    return {name.lower(): value for name, value in response.headers.items()}


def audit_headers(url: str) -> dict:
    """Grade the six baseline checks on one response and report CORS separately."""
    headers = fetch_headers(url)
    present = []
    missing = []
    findings = []
    score = 0

    for name in SECURITY_HEADERS:
        if name not in headers:
            missing.append(name)
            continue
        present.append(name)
        issue = _header_issue(name, headers[name].strip(), url)
        if issue is None:
            score += 1
        else:
            findings.append(f"{name}: {issue}")

    findings.append(_cors_finding(headers))
    if score == 6:
        grade = "A"
    elif score >= 4:
        grade = "B"
    elif score >= 2:
        grade = "C"
    else:
        grade = "F"

    return {
        "url": url,
        "present": present,
        "missing": missing,
        "score": score,
        "grade": grade,
        "findings": findings,
    }


def _header_issue(name: str, value: str, url: str) -> str | None:
    if not value:
        return "The header value is empty."

    match name:
        case "content-security-policy":
            if not any(_csp_restricts_scripts(policy) for policy in value.split(",")):
                return "The policy lacks a usable baseline restriction on scripts."
        case "strict-transport-security":
            return _hsts_issue(value, url)
        case "x-content-type-options":
            if value.lower() != "nosniff":
                return "Expected nosniff."
        case "x-frame-options":
            if value.upper() not in {"DENY", "SAMEORIGIN"}:
                return "Expected DENY or SAMEORIGIN. ALLOW-FROM is obsolete."
        case "referrer-policy":
            for policy in reversed(value.lower().split(",")):
                policy = policy.strip()
                if policy in _REFERRER_POLICIES:
                    if policy in {"unsafe-url", "no-referrer-when-downgrade"}:
                        return f"{policy} allows the full referrer URL across origins."
                    return None
            return "No recognized referrer policy was found."
        case "permissions-policy":
            directives = [directive.strip() for directive in value.split(",")]
            if not all(_PERMISSIONS_ALLOWLIST.fullmatch(item) for item in directives):
                return "Expected feature allowlists such as geolocation=()."
            if any(item.endswith("*") for item in directives):
                return "A feature is allowed for all origins."
    return None


def _csp_restricts_scripts(policy: str) -> bool:
    directives = {}
    for directive in policy.split(";"):
        parts = directive.split()
        if parts:
            directives.setdefault(parts[0].lower(), parts[1:])

    default = directives.get("default-src", [])
    scripts = directives.get("script-src", default)
    source_lists = (
        scripts,
        directives.get("script-src-elem", scripts),
        directives.get("script-src-attr", scripts),
    )
    for sources in source_lists:
        keywords = {source.lower() for source in sources}
        has_nonce_or_hash = any(_CSP_TRUSTED_SCRIPT.fullmatch(source) for source in sources)
        if "'unsafe-inline'" in keywords and not has_nonce_or_hash:
            return False
        if "'unsafe-eval'" in keywords:
            return False
        if "*" in keywords and not (has_nonce_or_hash and "'strict-dynamic'" in keywords):
            return False
        if not has_nonce_or_hash and not any(_CSP_SCRIPT_SOURCE.fullmatch(source) for source in sources):
            return False
    return True


def _hsts_issue(value: str, url: str) -> str | None:
    destination = urlsplit(url)
    if destination.scheme != "https" or destination.hostname is None:
        return "Browsers only apply HSTS from HTTPS responses for a hostname."
    try:
        ip_address(destination.hostname)
    except ValueError:
        pass
    else:
        return "Browsers only apply HSTS to hostnames."

    max_ages = []
    for directive in value.split(";"):
        name, _, age = directive.partition("=")
        if name.strip().lower() == "max-age":
            max_ages.append(age.strip())

    if len(max_ages) != 1 or not re.fullmatch(r"[0-9]+", max_ages[0]):
        return "Expected one max-age directive with an integer number of seconds."
    if not max_ages[0].lstrip("0"):
        return "max-age=0 disables HSTS."
    return None


def _cors_finding(headers: dict[str, str]) -> str:
    origin = headers.get("access-control-allow-origin")
    allows_credentials = headers.get("access-control-allow-credentials", "").strip() == "true"
    if origin is None:
        return "CORS: This response advertised no allowed origin."
    origin = origin.strip()
    if origin == "*":
        if allows_credentials:
            return "CORS: The wildcard and credentials=true cannot allow a credentialed read."
        return "CORS: This response advertises any origin for non-credentialed reads."
    if not origin or "," in origin:
        return "CORS: Expected one allowed origin, a wildcard, or null."
    credentials = " with credentials allowed" if allows_credentials else ""
    return (
        f"CORS: This response advertises origin {origin!r}{credentials}. "
        "Review whether that access is intended."
    )
