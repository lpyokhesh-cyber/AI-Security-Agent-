"""Offline tests for `.auditignore`, Semgrep scanning, CLI flags, and exit codes."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from security_agent import __version__, cli, models, patcher, scanner


def test_version_and_error_exit_codes(tmp_path: Path) -> None:
    runner = CliRunner()

    res_ver = runner.invoke(cli.app, ["--version"])
    assert res_ver.exit_code == 0
    assert f"security-agent {__version__}" in res_ver.output

    res_missing = runner.invoke(cli.app, ["scan-code", str(tmp_path / "does_not_exist")])
    assert res_missing.exit_code == 1

    res_bad_url = runner.invoke(cli.app, ["scan-url", "not-a-url"])
    assert res_bad_url.exit_code == 1

    res_fix_no_ai = runner.invoke(cli.app, ["scan-code", str(tmp_path), "--fix", "--no-ai"])
    assert res_fix_no_ai.exit_code == 1
    assert "Invalid Option Combination" in res_fix_no_ai.output


def test_auditignore_and_semgrep_wrapper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    (root / "dist").mkdir()
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / "src").mkdir()

    ignored_dist = root / "dist" / "bundle.js"
    ignored_nm = root / "node_modules" / "pkg" / "index.js"
    ignored_min = root / "src" / "app.min.js"
    kept_py = root / "src" / "main.py"
    kept_override = root / "dist" / "keep.py"

    for f in (ignored_dist, ignored_nm, ignored_min, kept_py, kept_override):
        f.write_text("# line1\n# line2\n", encoding="utf-8")

    (root / ".auditignore").write_text(
        "\n# Comments & blanks ignored\n\ndist/\nnode_modules/\n*.min.js\n!dist/keep.py\n",
        encoding="utf-8",
    )

    matcher = scanner._load_auditignore_matcher(root)
    assert matcher.is_ignored(ignored_dist, is_dir=False) is True
    assert matcher.is_ignored(ignored_nm, is_dir=False) is True
    assert matcher.is_ignored(ignored_min, is_dir=False) is True
    assert matcher.is_ignored(kept_py, is_dir=False) is False
    assert matcher.is_ignored(kept_override, is_dir=False) is False

    # Windows backslash ignore rules
    (root / ".auditignore").write_text("dist\\\nsrc\\*.min.js\n", encoding="utf-8")
    matcher_win = scanner._load_auditignore_matcher(root)
    assert matcher_win.is_ignored(ignored_dist, is_dir=False) is True
    assert matcher_win.is_ignored(ignored_min, is_dir=False) is True

    # Missing .git outside git repository raises ScannerError for --changed-only
    non_git_file = tmp_path / "standalone.py"
    non_git_file.write_text("print(1)\n", encoding="utf-8")
    monkeypatch.setattr(scanner, "_find_executable", lambda name: name)
    with pytest.raises(scanner.ScannerError, match=r"\.git"):
        scanner.run_semgrep_scan(str(non_git_file), changed_only=True)

    # Single ignored file skips semgrep invocation
    assert scanner.run_semgrep_scan(str(ignored_dist)) == []

    # Mocked Semgrep JSON parsing + PYTHONUTF8 + --changed-only repo-root path resolution
    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.formatted-sql-query",
                    "path": str(kept_py),
                    "start": {"line": 2},
                    "end": {"line": 2},
                    "extra": {"severity": "ERROR", "message": "Formatted SQL"},
                }
            ],
            "errors": [],
        }
    )
    captured_env: list[dict[str, str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if cmd[:3] == ["git", "rev-parse", "--show-toplevel"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{root}\n", stderr="")
        if cmd[:3] == ["git", "diff", "--name-only"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="src/main.py\n", stderr="")
        captured_env.append(kwargs["env"])  # type: ignore[arg-type]
        return subprocess.CompletedProcess(cmd, 0, stdout=semgrep_json, stderr="")

    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    findings = scanner.run_semgrep_scan(str(root / "src"), changed_only=True)
    assert len(findings) == 1
    assert captured_env[0]["PYTHONUTF8"] == "1"
    assert findings[0].severity == "High"
    assert ">    2 | # line2" in findings[0].snippet


def test_cli_no_ai_default_extensions_and_fail_on_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()

    # Mock passive URL transport returning CSP (Medium) + HSTS (Info on localhost)
    transport = httpx.MockTransport(
        lambda _req: httpx.Response(200, headers=[("Content-Type", "text/html")], text="ok")
    )
    real_client = httpx.Client
    monkeypatch.setattr(
        scanner.httpx,
        "Client",
        lambda *a, **kw: real_client(*a, **{**kw, "transport": transport}),
    )

    res_no_ai = runner.invoke(cli.app, ["scan-url", "http://127.0.0.1:5000", "--no-ai"])
    assert res_no_ai.exit_code == 0, res_no_ai.output
    assert not (Path.cwd() / "security_report.md").exists()

    custom_raw = tmp_path / "raw_url.md"
    res_raw_out = runner.invoke(
        cli.app,
        [
            "scan-url",
            "http://127.0.0.1:5000",
            "--no-ai",
            "--output",
            str(custom_raw),
            "--fail-on",
            "medium",
        ],
    )
    assert res_raw_out.exit_code == 2, res_raw_out.output
    assert custom_raw.is_file()

    # Mocked AI scan-code testing default format extensions and --fix before --fail-on
    target_file = tmp_path / "app.py"
    target_file.write_text("x = 1\n", encoding="utf-8")

    fake_findings = [
        cli.Finding(
            source="semgrep",
            rule_id="demo.high",
            severity="High",
            message="High issue",
            location=str(target_file),
            line=1,
            snippet="1 | x = 1",
        )
    ]
    fake_report = models.AuditReport(
        target=str(target_file),
        scan_type="code",
        model="gemini-4-hydrogen",
        generated_at="2026-12-14 06:00:00 UTC",
        raw_finding_count=1,
        cached=True,
        summary="One high issue.",
        confirmed_findings=[
            models.ConfirmedFinding(
                id="F-1",
                title="High Issue",
                severity="High",
                location=f"{target_file}:1",
                rule_ids=["demo.high"],
                root_cause="Cause",
                exact_fix="Fix",
                file_path=str(target_file),
                start_line=1,
                end_line=1,
            )
        ],
    )

    monkeypatch.setattr(cli, "run_semgrep_scan", lambda *_a, **_kw: fake_findings)
    monkeypatch.setattr(cli, "analyze_findings", lambda *_a, **_kw: fake_report)

    for fmt, default_name in (
        ("markdown", "security_report.md"),
        ("json", "security_report.json"),
        ("sarif", "security_report.sarif"),
    ):
        res_fmt = runner.invoke(cli.app, ["scan-code", str(target_file), "--format", fmt])
        assert res_fmt.exit_code == 0, res_fmt.output
        assert (Path.cwd() / default_name).is_file()
        assert "local SQLite cache" in res_fmt.output

    fix_called = False

    def fake_fix(*_a: object, **_kw: object) -> patcher.PatchRunSummary:
        nonlocal fix_called
        fix_called = True
        return patcher.PatchRunSummary(candidates=1, applied=1, verified=1)

    monkeypatch.setattr(cli, "apply_interactive_fixes", fake_fix)

    res_fail_high = runner.invoke(
        cli.app,
        ["scan-code", str(target_file), "--fix", "--fail-on", "high"],
    )
    assert res_fail_high.exit_code == 2, res_fail_high.output
    assert fix_called is True

    res_pass_crit = runner.invoke(
        cli.app,
        ["scan-code", str(target_file), "--fail-on", "critical"],
    )
    assert res_pass_crit.exit_code == 0, res_pass_crit.output
