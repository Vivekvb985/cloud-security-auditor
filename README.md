# Cloud-Ready SSRF & Security Header Auditor

A Python command-line tool that checks six HTTP security headers and prints a baseline grade for one response.

Before fetching the URL, the server-side request forgery (SSRF) guard validates the URL and checks its resolved IP addresses. The connection goes directly to an approved IP, a technique called IP pinning. For HTTPS, the tool verifies the server certificate and hostname.

## Quick start

Clone the repository and open its folder in VS Code. With Python 3.10 or later installed, run these commands in the PowerShell terminal:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe cli.py --audit-headers https://example.com/
```

You can replace `https://example.com/` with an HTTP or HTTPS URL you're authorized to check.

## Reading the report

The report shows the URL, the baseline score out of six, the grade, and any findings. Each header that meets its baseline check earns one point.

| Label | Meaning | Points |
| --- | --- | --- |
| `[PASS]` | The header meets its baseline check. | 1 |
| `[NO POINT]` | The header is present, but its value failed the baseline check. The report explains why. | 0 |
| `[MISSING]` | The response did not include the header. | 0 |

| Score | Grade |
| --- | --- |
| 6 | A |
| 4–5 | B |
| 2–3 | C |
| 0–1 | F |

**CORS observations (unscored)** describe the cross-origin access advertised by the response. Whether that access is appropriate depends on the application and the data it serves.

### Exit codes

Reports go to standard output and errors go to standard error. In PowerShell, run `$LASTEXITCODE` immediately after the audit command to see its exit code.

| Exit code | Meaning |
| --- | --- |
| `0` | The audit completed, including when the grade is F. |
| `1` | The request failed. |
| `2` | The URL or command-line arguments were invalid. |
| `3` | The SSRF guard blocked the URL. |

## Security checks

### SSRF guard

| Blocked destination | Examples |
| --- | --- |
| Loopback | `127.0.0.1`, `::1` |
| Private networks | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` |
| Link-local | `169.254.0.0/16`, `fe80::/10` |
| Cloud metadata | `169.254.169.254` |
| Shared IPv4 address space | `100.64.0.0/10` |
| IPv4 and IPv6 multicast | `224.0.0.0/4`, `ff00::/8` |

### Headers in the baseline grade

| Header | What it checks |
| --- | --- |
| `Content-Security-Policy` | Whether a basic script restriction is in place. |
| `Strict-Transport-Security` | Whether the response sets a positive HSTS lifetime over HTTPS for a hostname. |
| `X-Content-Type-Options` | Whether the value is `nosniff`. |
| `X-Frame-Options` | Whether the value is `DENY` or `SAMEORIGIN`. |
| `Referrer-Policy` | Whether a recognized policy limits referrer information. |
| `Permissions-Policy` | Whether the header sets feature allowlists that meet the baseline. |

## Known limitations

- The auditor grades one GET response. It reports headers on a redirect response and leaves the redirect destination unfetched.
- The grade reflects the six baseline checks on that response. A broader security assessment would require reviewing the application and other responses.
- CORS observations come from the response headers. The tool does not vary the request origin, test credentialed browser requests, or send preflight requests.
- The standalone `--check-ssrf` flag is a placeholder. The `--audit-headers` command uses the SSRF guard for every audit request.

## Running tests

The quick-start install includes pytest through `requirements.txt`.

```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

The full suite passed in VS Code with **131 tests passed**.

## Project structure

| Path | Role |
| --- | --- |
| `cli.py` | Command-line arguments and exit codes |
| `auditor/ssrf_guard.py` | URL validation, DNS checks, and IP-pinned transport |
| `auditor/ip_utils.py` | IP address classification |
| `auditor/header_auditor.py` | Header fetching and baseline grading |
| `auditor/reporter.py` | Terminal report formatting |
| `tests/` | Unit tests, local transport tests, and TLS fixtures |
