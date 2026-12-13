"""
reporter.py
-----------
Handles all terminal output for the auditor tool.

This module contains ZERO business logic. Its only job is to take
structured result dicts (produced by ssrf_guard.py and header_auditor.py)
and print them in a clear, color-coded format.

Keeping output formatting separate from logic means:
  - Business logic is easier to test (no print() calls to mock).
  - You can swap reporters (e.g., JSON output, HTML report) without
    touching the core auditing code.

Dependencies:
  - colorama: Provides ANSI color codes that work on Windows too.
    Call colorama.init() once at startup.

Color scheme to use (feel free to adjust):
  - GREEN  → safe / header present / pass
  - RED    → blocked / header missing / fail
  - YELLOW → warnings or partial results
  - CYAN   → section headings

Functions to implement:
    print_ssrf_result(url: str, resolved_ip: str, blocked: bool, reason: str = "")
        Prints a one-line SSRF check summary.
        Example output:
          [BLOCKED] http://169.254.169.254 → 169.254.169.254 (cloud metadata endpoint)
          [SAFE]    https://example.com → 93.184.216.34

    print_header_audit(result: dict)
        Prints the baseline score, header outcomes, and unscored CORS observations.
"""
import colorama
from colorama import Fore, Style

from auditor.header_auditor import SECURITY_HEADERS

# Initialise colorama once when this module is imported.
# `autoreset=True` means each print() call resets color automatically.
colorama.init(autoreset=True)


def print_ssrf_result(url: str, resolved_ip: str, blocked: bool, reason: str = "") -> None:
    """Print a color-coded SSRF check result to stdout."""
    raise NotImplementedError("Implement me!")


def print_header_audit(result: dict) -> None:
    """Pretty-print a header audit result dict to stdout."""
    present = result["present"]
    missing = result["missing"]
    header_findings = {}
    cors_observations = []
    other_findings = []
    for finding in result.get("findings", []):
        subject, separator, reason = finding.partition(": ")
        if separator and subject == "CORS":
            cors_observations.append(reason)
        elif separator and subject in present:
            header_findings.setdefault(subject, []).append(reason)
        else:
            other_findings.append(finding)

    print(f"Header audit — {result['url']}")
    print(f"Baseline score {result['score']}/6  |  Grade {result['grade']}")

    print("\nPresent headers")
    if not present:
        print("  None")
    for name in present:
        if name in header_findings:
            reasons = " ".join(header_findings[name])
            print(f"  [NO POINT] {name} — {reasons}")
        else:
            print(f"  [PASS]     {name}")

    print("\nMissing headers")
    if not missing:
        print("  None")
    for name in missing:
        description = SECURITY_HEADERS.get(name)
        detail = f" — {description}" if description else ""
        print(f"  [MISSING]  {name}{detail}")

    if other_findings:
        print("\nFindings")
        for finding in other_findings:
            print(f"  {finding}")
    if cors_observations:
        print("\nCORS observations (unscored)")
        for observation in cors_observations:
            print(f"  {observation}")
