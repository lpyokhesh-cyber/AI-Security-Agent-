"""Offline tests for Pydantic schemas, version sync, and Markdown/JSON/SARIF renderers."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from security_agent import __version__, models, renderer

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_and_package_version_in_sync() -> None:
    pyproject_text = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_text, re.MULTILINE)
    assert match is not None
    assert match.group(1) == __version__


def test_models_normalization_sorting_and_thresholds() -> None:
    finding_url = models.ConfirmedFinding(
        id=2,
        title="Missing CSP",
        severity="high",
        location="http://127.0.0.1:5000",
        rule_ids="passive-http.missing-header.content-security-policy",
        root_cause="CSP header missing.",
        exact_fix="Add Content-Security-Policy.",
    )
    assert finding_url.id == "2"
    assert finding_url.severity == "High"
    assert finding_url.file_path is None
    assert finding_url.start_line is None
    assert finding_url.end_line is None
    assert finding_url.patch is None
    assert finding_url.rule_ids == ["passive-http.missing-header.content-security-policy"]

    finding_crit = models.ConfirmedFinding(
        id="F-1",
        title="SQLi",
        severity="CRITICAL",
        location="app.py:44",
        rule_ids=["sqli"],
        root_cause="Raw f-string SQL.",
        exact_fix="Use placeholders.",
        file_path="app.py",
        start_line=44,
        end_line=46,
        patch=models.CodePatch(
            file_path="app.py",
            original_code="cursor.execute(f'SELECT {x}')",
            replacement_code="cursor.execute('SELECT ?', (x,))",
        ),
    )
    finding_info = models.ConfirmedFinding(
        id="F-3",
        title="HSTS on localhost",
        severity="info",
        location="http://127.0.0.1:5000",
        rule_ids=["hsts"],
        root_cause="Local HTTP server.",
        exact_fix="Enable in prod HTTPS.",
    )

    report = models.AuditReport(
        target="demo",
        scan_type="code",
        model="gemini-4-hydrogen",
        generated_at="2026-12-14 04:00:00 UTC",
        raw_finding_count=3,
        cached=True,
        summary="Test summary.",
        confirmed_findings=[finding_info, finding_url, finding_crit],
        consolidated_fixes=[
            models.ConsolidatedFix(
                title="Combined Flask Headers",
                target_file="app.py",
                explanation="Combine all security headers in one after_request hook.",
                code="```python\n@app.after_request\ndef h(r):\n    return r\n```",
                language="",
            )
        ],
    )
    assert [f.severity for f in report.confirmed_findings] == ["Critical", "High", "Info"]
    assert models.count_findings_at_or_above(["Info"], models.FailThreshold.LOW) == 0
    assert models.count_findings_at_or_above(["Critical", "Low"], models.FailThreshold.HIGH) == 1

    with pytest.raises(ValidationError):
        models.ConfirmedFinding(
            id="bad",
            title="Invalid severity",
            severity="severe",  # type: ignore[arg-type]
            location="app.py",
            root_cause="cause",
            exact_fix="fix",
        )


def test_markdown_json_and_sarif_rendering(tmp_path: Path) -> None:
    base_dir = tmp_path / "repo"
    base_dir.mkdir()
    report = models.AuditReport(
        target="demo_vuln",
        scan_type="code",
        model="gemini-4-hydrogen",
        generated_at="2026-12-14 06:00:00 UTC",
        raw_finding_count=3,
        cached=True,
        summary="Three issues.",
        confirmed_findings=[
            models.ConfirmedFinding(
                id="F-1",
                title="SQL Injection",
                severity="Critical",
                location=r"demo_vuln\sub\app.py:44",
                rule_ids=["r1"],
                root_cause="Raw f-string SQL.",
                exact_fix="Use placeholders.",
                file_path=r"demo_vuln\sub\app.py",
                start_line=44,
                end_line=46,
            ),
            models.ConfirmedFinding(
                id="F-2",
                title="Medium Issue",
                severity="Medium",
                location=r"demo_vuln\sub\app.py:20",
                rule_ids=["r1"],
                root_cause="Cause",
                exact_fix="Fix",
                file_path=r"demo_vuln\sub\app.py",
                start_line=20,
            ),
            models.ConfirmedFinding(
                id="F-3",
                title="Info Issue",
                severity="Info",
                location="http://127.0.0.1:5000",
                rule_ids=["r2"],
                root_cause="Localhost",
                exact_fix="None",
            ),
        ],
        consolidated_fixes=[
            models.ConsolidatedFix(
                title="Combined Headers",
                target_file="app.py",
                explanation="Combine hooks.",
                code="```python\n@app.after_request\ndef h(r):\n    return r\n```",
                language="",
            )
        ],
    )

    md = renderer.render_markdown_report(report)
    assert "## Executive Summary" in md
    assert "| Critical | 1 |" in md
    assert "| Info | 1 |" in md
    assert "(cached)" in md
    assert "```python\n@app.after_request" in md
    assert "```python\n```python" not in md

    json_str = renderer.render_json_report(report)
    parsed = models.AuditReport.model_validate_json(json_str)
    assert parsed.confirmed_findings[0].id == "F-1"

    sarif_obj = json.loads(renderer.render_sarif_report(report, base_dir=base_dir))
    assert sarif_obj["version"] == "2.1.0"
    assert len(sarif_obj["runs"][0]["tool"]["driver"]["rules"]) == 2
    results = sarif_obj["runs"][0]["results"]
    assert [item["level"] for item in results] == ["error", "warning", "note"]
    phys0 = results[0]["locations"][0]["physicalLocation"]
    assert phys0["artifactLocation"]["uri"] == "demo_vuln/sub/app.py"
    assert phys0["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
    assert phys0["region"] == {"startLine": 44, "endLine": 46}
