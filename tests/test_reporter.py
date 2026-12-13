"""Tests for the terminal header audit report."""

from auditor.header_auditor import SECURITY_HEADERS
from auditor.reporter import print_header_audit


def test_print_header_audit_shows_outcomes_and_unscored_cors(capsys):
    result = {
        "url": "https://example.com/",
        "score": 4,
        "grade": "B",
        "present": [
            "content-security-policy",
            "strict-transport-security",
            "x-content-type-options",
            "referrer-policy",
            "x-frame-options",
        ],
        "missing": ["permissions-policy"],
        "findings": [
            "x-frame-options: ALLOW-FROM is obsolete.",
            "CORS: This response advertises any origin for non-credentialed reads.",
        ],
    }

    print_header_audit(result)

    output = capsys.readouterr().out
    assert "Header audit — https://example.com/" in output
    assert "Baseline score 4/6  |  Grade B" in output
    assert "Present headers\n  [PASS]     content-security-policy" in output
    assert output.count("[PASS]") == 4
    assert "[NO POINT] x-frame-options — ALLOW-FROM is obsolete." in output
    assert "Missing headers\n  [MISSING]  permissions-policy — " in output
    assert (
        "CORS observations (unscored)\n"
        "  This response advertises any origin for non-credentialed reads."
    ) in output


def test_print_header_audit_shows_no_missing_headers_for_grade_a(capsys):
    result = {
        "url": "https://example.com/",
        "score": 6,
        "grade": "A",
        "present": list(SECURITY_HEADERS),
        "missing": [],
        "findings": ["CORS: This response advertised no allowed origin."],
    }

    print_header_audit(result)

    output = capsys.readouterr().out
    assert "Baseline score 6/6  |  Grade A" in output
    assert output.count("[PASS]") == 6
    assert "Missing headers\n  None" in output
