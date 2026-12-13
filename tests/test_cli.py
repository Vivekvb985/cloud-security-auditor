"""Test the audit command without making network requests."""

from unittest.mock import patch

import pytest
from requests import Timeout

from auditor.ssrf_guard import SSRFBlockedError
from cli import main


def test_completed_grade_f_audit_exits_successfully(capsys):
    url = "https://example.com/path?audit=1"
    result = {"url": url, "score": 0, "grade": "F", "present": [], "missing": []}

    with (
        patch("auditor.header_auditor.audit_headers", return_value=result) as audit,
        patch("auditor.reporter.print_header_audit") as reporter,
    ):
        assert main(["--audit-headers", url]) == 0

    audit.assert_called_once_with(url)
    reporter.assert_called_once_with(result)
    assert reporter.call_args.args[0] is result
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize(
    ("url", "error", "exit_code", "message"),
    [
        ("ftp://example.com/", ValueError("Unsupported scheme"), 2, "Invalid URL"),
        (
            "http://127.0.0.1/",
            SSRFBlockedError("http://127.0.0.1/", "127.0.0.1", "Loopback address"),
            3,
            "URL blocked: Loopback address",
        ),
        ("https://example.com/", Timeout("Request timed out"), 1, "Audit failed"),
    ],
    ids=["invalid-url", "blocked-url", "request-failed"],
)
def test_audit_errors_go_to_stderr_and_skip_reporter(capsys, url, error, exit_code, message):
    with (
        patch("auditor.header_auditor.audit_headers", side_effect=error) as audit,
        patch("auditor.reporter.print_header_audit") as reporter,
    ):
        assert main(["--audit-headers", url]) == exit_code

    audit.assert_called_once_with(url)
    reporter.assert_not_called()
    output = capsys.readouterr()
    assert message in output.err
    assert output.out == ""
