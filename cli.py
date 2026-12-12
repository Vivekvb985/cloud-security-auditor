"""
cli.py
------
Command-line entry point for the Cloud-Ready SSRF & Security Header Auditor.

This file is intentionally thin — it only:
  1. Parses command-line arguments with argparse.
  2. Calls the appropriate auditor module function.
  3. Passes results to reporter.py for output.

No business logic or formatting belongs here.

Usage:
    python cli.py --check-ssrf <url>
    python cli.py --audit-headers <url>
    python cli.py --check-ssrf <url> --audit-headers <url>
    python cli.py --help

Arguments to implement (via argparse):
    --check-ssrf <url>      Run the SSRF guard check on this URL.
    --audit-headers <url>   Run the security header audit on this URL.

Both flags are optional but at least one must be provided.
Print a help message and exit if neither is given.
"""
import argparse


def main():
    """Parse args and dispatch to the correct auditor modules."""
    parser = argparse.ArgumentParser(
        prog="cloud-security-auditor",
        description="SSRF Guard & HTTP Security Header Auditor",
    )

    parser.add_argument(
        "--check-ssrf",
        metavar="URL",
        help="Check whether a URL is safe to request (SSRF detection).",
    )
    parser.add_argument(
        "--audit-headers",
        metavar="URL",
        help="Audit HTTP security headers returned by a URL.",
    )

    args = parser.parse_args()

    if not args.check_ssrf and not args.audit_headers:
        parser.print_help()
        return

    # TODO: import and call auditor modules here once implemented.
    # Example (uncomment when ready):
    #
    # from auditor.ssrf_guard import validate_url, SSRFBlockedError
    # from auditor.header_auditor import audit_headers
    # from auditor.reporter import print_ssrf_result, print_header_audit
    #
    # if args.check_ssrf:
    #     ...
    #
    # if args.audit_headers:
    #     ...

    print("CLI scaffolding ready — implement the auditor modules, then wire them up here.")


if __name__ == "__main__":
    main()
