"""Offline tests for interactive `--fix` patcher safety guards and Semgrep verification."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from rich.console import Console

from security_agent import models, patcher


def test_path_guards_redaction_noop_and_crlf(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")

    proj = tmp_path / "proj"
    sub = proj / "demo_vuln"
    sub.mkdir(parents=True)
    app_file = sub / "app.py"
    sibling = sub / "other.py"
    sibling.write_text("y = 2\n", encoding="utf-8")

    crlf_original = (
        'DUMMY_KEY = "example-not-real-secret-token"\r\n'
        "def greet(name):\r\n"
        '    return f"<h1>{name}</h1>"\r\n'
        "dup = 1\r\n"
        "dup = 1\r\n"
    )
    app_file.write_bytes(crlf_original.encode("utf-8"))

    monkeypatch.chdir(proj)
    assert patcher._resolve_safe_patch_path("demo_vuln/app.py", app_file) == app_file.resolve()
    assert patcher._resolve_safe_patch_path("app.py", app_file) == app_file.resolve()
    assert patcher._resolve_safe_patch_path(str(app_file), app_file) == app_file.resolve()
    assert patcher._resolve_safe_patch_path("other.py", app_file) is None
    assert patcher._resolve_safe_patch_path("../outside.py", app_file) is None
    assert patcher._resolve_safe_patch_path("../outside.py", proj) is None
    assert patcher._resolve_safe_patch_path(str(outside), proj) is None

    test_console = Console(record=True)

    f_redacted = models.ConfirmedFinding(
        id="F-1",
        title="Key",
        severity="High",
        location="app.py:1",
        rule_ids=["secret.rule"],
        root_cause="Secret",
        exact_fix="Env var",
        patch=models.CodePatch(
            file_path="app.py",
            original_code='DUMMY_KEY = "[REDACTED_API_KEY]"',
            replacement_code='DUMMY_KEY = os.environ["DUMMY_KEY"]',
        ),
    )
    assert (
        patcher._validate_patch_safety(f_redacted, f_redacted.patch, app_file, test_console)
        is None
    )

    f_zero = models.ConfirmedFinding(
        id="F-2",
        title="Missing",
        severity="Low",
        location="app.py:2",
        rule_ids=["r"],
        root_cause="c",
        exact_fix="f",
        patch=models.CodePatch(
            file_path="app.py",
            original_code="nonexistent_line",
            replacement_code="z",
        ),
    )
    assert patcher._validate_patch_safety(f_zero, f_zero.patch, app_file, test_console) is None

    f_ambig = models.ConfirmedFinding(
        id="F-3",
        title="Ambiguous",
        severity="Low",
        location="app.py:4",
        rule_ids=["r"],
        root_cause="c",
        exact_fix="f",
        patch=models.CodePatch(
            file_path="app.py",
            original_code="dup = 1",
            replacement_code="dup = 2",
        ),
    )
    assert patcher._validate_patch_safety(f_ambig, f_ambig.patch, app_file, test_console) is None

    f_valid = models.ConfirmedFinding(
        id="F-4",
        title="XSS",
        severity="Medium",
        location="app.py:3",
        rule_ids=["xss.rule"],
        root_cause="Unescaped",
        exact_fix="Escape",
        patch=models.CodePatch(
            file_path="app.py",
            original_code='    return f"<h1>{name}</h1>"',
            replacement_code='    return f"<h1>{escape(name)}</h1>"',
        ),
    )
    validated = patcher._validate_patch_safety(f_valid, f_valid.patch, app_file, test_console)
    assert validated is not None
    cand, _orig_bytes, line_ending, raw_lf, updated_lf = validated
    assert cand == app_file.resolve()
    assert line_ending == "\r\n"
    diff_text = patcher._build_colored_diff(raw_lf, updated_lf, cand.name)
    assert '-    return f"<h1>{name}</h1>"' in diff_text.plain
    assert '+    return f"<h1>{escape(name)}</h1>"' in diff_text.plain

    final_bytes = updated_lf.replace("\n", line_ending).encode("utf-8")
    assert b"\r\r\n" not in final_bytes
    assert b"\r\n" in final_bytes


def test_syntax_guard_semgrep_reverify_and_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app_copy = tmp_path / "app.py"
    original_src = (
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        '@app.route("/greet")\n'
        "def greet():\n"
        '    name = request.args.get("name", "guest")\n'
        '    return f"<html><body><h2>Welcome, {name}!</h2></body></html>"\n'
    )
    app_copy.write_text(original_src, encoding="utf-8")
    original_bytes = app_copy.read_bytes()

    rule_id = "python.flask.security.audit.directly-returned-format-string"
    report_good = models.AuditReport(
        target=str(app_copy),
        scan_type="code",
        model="gemini-4-hydrogen",
        generated_at="2026-12-14 06:10:00 UTC",
        raw_finding_count=1,
        summary="Summary",
        confirmed_findings=[
            models.ConfirmedFinding(
                id="F-1",
                title="Reflected XSS",
                severity="Medium",
                location=f"{app_copy}:6",
                rule_ids=[rule_id],
                root_cause="Unescaped HTML",
                exact_fix="Use escape",
                file_path=str(app_copy),
                start_line=6,
                end_line=6,
                patch=models.CodePatch(
                    file_path=str(app_copy),
                    original_code=(
                        '    return f"<html><body><h2>Welcome, {name}!</h2></body></html>"'
                    ),
                    replacement_code='    return render_template("greet.html", name=name)',
                ),
            )
        ],
    )

    # Non-interactive stdin skips cleanly
    monkeypatch.setattr(patcher, "_is_interactive_tty", lambda: False)
    s_nontty = patcher.apply_interactive_fixes(report_good, app_copy, Console(record=True))
    assert s_nontty.applied == 0
    assert s_nontty.skipped == 1
    assert app_copy.read_bytes() == original_bytes

    # Syntax failure -> rollback restores original bytes
    report_bad_syntax = models.AuditReport(
        target=str(app_copy),
        scan_type="code",
        model="gemini-4-hydrogen",
        generated_at="2026-12-14 06:10:00 UTC",
        raw_finding_count=1,
        summary="Summary",
        confirmed_findings=[
            models.ConfirmedFinding(
                id="F-1",
                title="Broken syntax",
                severity="Medium",
                location=f"{app_copy}:6",
                rule_ids=[rule_id],
                root_cause="Unescaped",
                exact_fix="Fix",
                patch=models.CodePatch(
                    file_path=str(app_copy),
                    original_code=(
                        '    return f"<html><body><h2>Welcome, {name}!</h2></body></html>"'
                    ),
                    replacement_code='    return f"<html>({broken syntax"',
                ),
            )
        ],
    )

    monkeypatch.setattr(patcher, "_find_executable", lambda _name: "semgrep")

    def fake_semgrep_clean(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs["env"]["PYTHONUTF8"] == "1"  # type: ignore[index]
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"results": []}), stderr="")

    monkeypatch.setattr(patcher.subprocess, "run", fake_semgrep_clean)
    answers = iter([True, True])
    monkeypatch.setattr(patcher.typer, "confirm", lambda *_a, **_kw: next(answers))

    s_syntax = patcher.apply_interactive_fixes(
        report_bad_syntax, app_copy, Console(record=True), interactive=True
    )
    assert s_syntax.applied == 1
    assert s_syntax.rolled_back == 1
    assert app_copy.read_bytes() == original_bytes

    # Targeted rule still triggering -> rollback restores original bytes
    def fake_semgrep_persists(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs["env"]["PYTHONUTF8"] == "1"  # type: ignore[index]
        return subprocess.CompletedProcess(
            cmd, 0, stdout=json.dumps({"results": [{"check_id": rule_id}]}), stderr=""
        )

    monkeypatch.setattr(patcher.subprocess, "run", fake_semgrep_persists)
    answers2 = iter([True, True])
    monkeypatch.setattr(patcher.typer, "confirm", lambda *_a, **_kw: next(answers2))

    s_still = patcher.apply_interactive_fixes(
        report_good, app_copy, Console(record=True), interactive=True
    )
    assert s_still.applied == 1
    assert s_still.rolled_back == 1
    assert app_copy.read_bytes() == original_bytes

    # Successful verification -> targeted rule disappears
    call_idx = 0

    def fake_semgrep_cleared(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        nonlocal call_idx
        call_idx += 1
        assert kwargs["env"]["PYTHONUTF8"] == "1"  # type: ignore[index]
        results = [{"check_id": rule_id}] if call_idx == 1 else []
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"results": results}),
            stderr="",
        )

    monkeypatch.setattr(patcher.subprocess, "run", fake_semgrep_cleared)
    monkeypatch.setattr(patcher.typer, "confirm", lambda *_a, **_kw: True)

    s_ok = patcher.apply_interactive_fixes(
        report_good, app_copy, Console(record=True), interactive=True
    )
    assert s_ok.applied == 1
    assert s_ok.verified == 1
    assert s_ok.rolled_back == 0
    assert 'render_template("greet.html", name=name)' in app_copy.read_text(encoding="utf-8")
