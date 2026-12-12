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
        Pretty-prints the full header audit result.
        Shows: URL, grade, score, a green checkmark for each present header,
        and a red cross for each missing header with its description.
        Example:
          === Header Audit: https://example.com ===
          Grade: B  (5/6 headers present)
          [✓] strict-transport-security
          [✓] x-content-type-options
          [✗] content-security-policy — Prevents XSS and data injection attacks.
"""
import colorama
from colorama import Fore, Style

# Initialise colorama once when this module is imported.
# `autoreset=True` means each print() call resets color automatically.
colorama.init(autoreset=True)


def print_ssrf_result(url: str, resolved_ip: str, blocked: bool, reason: str = "") -> None:
    """Print a color-coded SSRF check result to stdout."""
    raise NotImplementedError("Implement me!")


def print_header_audit(result: dict) -> None:
    """Pretty-print a header audit result dict to stdout."""
    raise NotImplementedError("Implement me!")
