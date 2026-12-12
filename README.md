# Cloud-Ready SSRF & Security Header Auditor

A beginner-friendly Python tool with two security superpowers:

1. **SSRF Guard** — Detects and blocks Server-Side Request Forgery attempts by
   inspecting resolved IP addresses before any HTTP request is made.
2. **Header Auditor** — Fetches a live URL and grades its HTTP security headers
   against a modern best-practices checklist.

---

## Project Structure

```
cloud-security-auditor/
├── auditor/
│   ├── __init__.py          # Package marker
│   ├── ssrf_guard.py        # SSRF detection & request blocking
│   ├── header_auditor.py    # Security header fetching & grading
│   ├── ip_utils.py          # IP classification helpers
│   └── reporter.py          # Terminal output formatter
├── tests/
│   ├── __init__.py
│   ├── test_ssrf_guard.py
│   ├── test_header_auditor.py
│   └── test_ip_utils.py
├── cli.py                   # Command-line entry point
├── requirements.txt
└── README.md
```

---

## Setup

```bash
# 1. Clone the repo
git clone <your-repo-url>
cd cloud-security-auditor

# 2. Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux

# 3. Install dependencies
pip install -r requirements.txt
```

---

## Usage

```bash
# Check whether a URL is safe (SSRF guard)
python cli.py --check-ssrf http://example.com

# Audit security headers of a website
python cli.py --audit-headers https://example.com

# Run both checks together
python cli.py --check-ssrf https://example.com --audit-headers https://example.com
```

---

## Running Tests

```bash
python -m pytest tests/ -v
```

---

## Security Checks Covered

### SSRF Guard
| Blocked Category | Example |
|---|---|
| Loopback addresses | `127.0.0.1`, `::1` |
| Private RFC-1918 ranges | `10.x.x.x`, `192.168.x.x`, `172.16-31.x.x` |
| Link-local addresses | `169.254.x.x` |
| Cloud metadata endpoints | `169.254.169.254` (AWS/GCP/Azure) |

### Security Headers Audited
| Header | Why It Matters |
|---|---|
| `Content-Security-Policy` | Prevents XSS and data injection |
| `Strict-Transport-Security` | Enforces HTTPS (HSTS) |
| `X-Content-Type-Options` | Stops MIME-type sniffing |
| `X-Frame-Options` | Prevents clickjacking |
| `Referrer-Policy` | Controls referrer data leakage |
| `Permissions-Policy` | Restricts browser feature access |

---

## Dependencies

- `requests` — HTTP client
- `colorama` — Cross-platform terminal colours
- `pytest` — Test runner

---

## License

MIT
