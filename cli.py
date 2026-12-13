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
import sys


def main(argv=None) -> int:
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

    args = parser.parse_args(argv)

    if not args.check_ssrf and args.audit_headers is None:
        parser.print_help()
        return 0

    if args.check_ssrf:
        print("CLI scaffolding ready - implement the auditor modules, then wire them up here.")

    if args.audit_headers is None:
        return 0

    from requests import RequestException

    from auditor.header_auditor import audit_headers
    from auditor.reporter import print_header_audit
    from auditor.ssrf_guard import SSRFBlockedError

    try:
        result = audit_headers(args.audit_headers)
    except SSRFBlockedError as exc:
        print(f"URL blocked: {exc.reason}", file=sys.stderr)
        return 3
    except ValueError:
        print("Invalid URL: provide an HTTP or HTTPS URL without credentials.", file=sys.stderr)
        return 2
    except RequestException:
        print("Audit failed: could not retrieve the response.", file=sys.stderr)
        return 1

    print_header_audit(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
