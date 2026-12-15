"""Safe interactive patch application, syntax validation, and Semgrep re-verification."""

from __future__ import annotations

import ast
import difflib
import json
import os
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from security_agent.models import AuditReport, CodePatch, ConfirmedFinding
from security_agent.scanner import ScannerError, _find_executable


@dataclass(slots=True)
class PatchRunSummary:
    """Counters summarizing an interactive `--fix` session."""

    candidates: int = 0
    applied: int = 0
    verified: int = 0
    skipped: int = 0
    rolled_back: int = 0


def _is_interactive_tty() -> bool:
    """Return True when stdin is attached to an interactive terminal."""
    isatty = getattr(sys.stdin, "isatty", None)
    return bool(isatty and isatty())


def _resolve_safe_patch_path(patch_file_path: str, scanned_target: Path) -> Path | None:
    """Resolve `patch_file_path` strictly inside `scanned_target`, blocking traversal/symlinks."""
    cleaned = patch_file_path.strip().replace("\\", "/")
    if not cleaned:
        return None

    scanned_resolved = scanned_target.expanduser().resolve()
    is_single_file = scanned_resolved.is_file()
    boundary = scanned_resolved.parent if is_single_file else scanned_resolved

    raw_path = Path(cleaned).expanduser()
    if raw_path.is_absolute():
        candidate = raw_path.resolve()
    else:
        candidate = (boundary / raw_path).resolve()
        cwd_resolved = Path.cwd().resolve()
        if ".." not in raw_path.parts and cwd_resolved != boundary:
            cwd_candidate = (cwd_resolved / raw_path).resolve()
            if (
                is_single_file
                and candidate != scanned_resolved
                and cwd_candidate == scanned_resolved
            ):
                candidate = cwd_candidate
            elif (
                not is_single_file
                and not candidate.is_file()
                and cwd_candidate.is_file()
                and (cwd_candidate == boundary or cwd_candidate.is_relative_to(boundary))
            ):
                candidate = cwd_candidate

    if is_single_file:
        if candidate != scanned_resolved:
            return None
    else:
        if candidate != boundary and not candidate.is_relative_to(boundary):
            return None

    return candidate if candidate.is_file() else None


def _run_single_file_semgrep_counts(file_path: Path) -> Counter[str]:
    """Run `semgrep scan --config auto --json` on one file and return rule hit counts."""
    semgrep_bin = _find_executable("semgrep")
    if not semgrep_bin:
        raise ScannerError("Semgrep executable not found on PATH for post-patch verification.")

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"

    try:
        proc = subprocess.run(
            [semgrep_bin, "scan", "--config", "auto", "--json", str(file_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except OSError as exc:
        raise ScannerError(f"Failed to launch Semgrep for verification: {exc}") from exc

    payload: dict[str, Any] | None = None
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = None

    if proc.returncode != 0 or payload is None:
        detail = proc.stderr.strip() or f"Semgrep exited with code {proc.returncode}"
        raise ScannerError(f"Semgrep verification failed: {detail}")

    counts: Counter[str] = Counter()
    for item in payload.get("results") or []:
        if isinstance(item, dict):
            check_id = str(item.get("check_id") or "").strip()
            if check_id:
                counts[check_id] += 1
    return counts


def _build_colored_diff(
    original_lf: str,
    updated_lf: str,
    display_path: str,
) -> Text:
    """Render a color-coded unified diff using `difflib.unified_diff` and Rich Text."""
    diff_lines = list(
        difflib.unified_diff(
            original_lf.splitlines(),
            updated_lf.splitlines(),
            fromfile=f"a/{display_path}",
            tofile=f"b/{display_path}",
            lineterm="",
        )
    )
    text = Text()
    for idx, line in enumerate(diff_lines):
        if idx > 0:
            text.append("\n")
        if line.startswith(("---", "+++")):
            text.append(line, style="bold white")
        elif line.startswith("@@"):
            text.append(line, style="bold cyan")
        elif line.startswith("+"):
            text.append(line, style="green")
        elif line.startswith("-"):
            text.append(line, style="red")
        else:
            text.append(line, style="dim")
    return text


def _offer_rollback(
    candidate: Path,
    original_bytes: bytes,
    console: Console,
    reason: str,
) -> bool:
    """Ask the user whether to restore `original_bytes` after a verification failure."""
    console.print(f"[bold red]Verification issue:[/bold red] {reason}")
    if typer.confirm("Roll back to original file content?", default=True):
        candidate.write_bytes(original_bytes)
        console.print(f"[yellow]Rolled back[/yellow] {candidate} to original content.")
        return True
    console.print(f"[dim]Kept modified file: {candidate}[/dim]")
    return False


def _validate_patch_safety(
    finding: ConfirmedFinding,
    patch: CodePatch,
    scanned_target: Path,
    console: Console,
) -> tuple[Path, bytes, str, str, str] | None:
    """Validate path containment, redaction guard, no-op guard, and exact substring match."""
    if "[REDACTED" in patch.original_code or "[REDACTED" in patch.replacement_code:
        console.print(
            f"[yellow]Skipping `{finding.id}`:[/yellow] patch contains a `[REDACTED...]` "
            "placeholder and must be rotated/updated manually."
        )
        return None

    candidate = _resolve_safe_patch_path(patch.file_path, scanned_target)
    if candidate is None:
        console.print(
            f"[bold red]Skipping `{finding.id}`:[/bold red] blocked unsafe or out-of-scope path "
            f"`{patch.file_path}`."
        )
        return None

    try:
        original_bytes = candidate.read_bytes()
    except OSError as exc:
        console.print(f"[red]Skipping `{finding.id}`:[/red] unable to read `{candidate}`: {exc}")
        return None

    original_text = original_bytes.decode("utf-8", errors="replace")
    line_ending = "\r\n" if "\r\n" in original_text else "\n"
    raw_lf = original_text.replace("\r\n", "\n")
    orig_lf = patch.original_code.replace("\r\n", "\n")
    repl_lf = patch.replacement_code.replace("\r\n", "\n")

    if orig_lf == repl_lf:
        console.print(f"[dim]Skipping `{finding.id}`: patch makes no changes.[/dim]")
        return None

    match_count = raw_lf.count(orig_lf)
    if match_count == 0:
        console.print(
            f"[yellow]Skipping `{finding.id}`:[/yellow] `original_code` was not found "
            f"verbatim in `{candidate}`."
        )
        return None
    if match_count > 1:
        console.print(
            f"[yellow]Skipping `{finding.id}`:[/yellow] `original_code` matched {match_count} "
            f"locations ambiguously in `{candidate}`."
        )
        return None

    updated_lf = raw_lf.replace(orig_lf, repl_lf, 1)
    return candidate, original_bytes, line_ending, raw_lf, updated_lf


def apply_interactive_fixes(
    report: AuditReport,
    scanned_target: Path,
    console: Console,
    interactive: bool | None = None,
) -> PatchRunSummary:
    """Interactively preview, apply, and verify patches from `report.confirmed_findings`."""
    summary = PatchRunSummary()
    patchable = [f for f in report.confirmed_findings if f.patch is not None]
    if not patchable:
        console.print(
            "[dim]No automatic localized patches were suggested for these findings.[/dim]"
        )
        return summary

    summary.candidates = len(patchable)
    can_prompt = _is_interactive_tty() if interactive is None else interactive
    if not can_prompt:
        console.print(
            "[yellow]Non-interactive stdin detected; skipping interactive `--fix` prompts.[/yellow]"
        )
        summary.skipped = len(patchable)
        return summary

    for finding in patchable:
        assert finding.patch is not None
        validated = _validate_patch_safety(finding, finding.patch, scanned_target, console)
        if validated is None:
            summary.skipped += 1
            continue

        candidate, original_bytes, line_ending, raw_lf, updated_lf = validated
        diff_text = _build_colored_diff(raw_lf, updated_lf, candidate.name)
        console.print(
            Panel(
                diff_text,
                title=(
                    f"[bold cyan]{finding.id} [{finding.severity}] {finding.title}[/bold cyan] "
                    f"({candidate})"
                ),
                border_style="cyan",
            )
        )

        if not typer.confirm("Apply this fix?", default=False):
            summary.skipped += 1
            console.print(f"[dim]Skipped fix for {finding.id}.[/dim]")
            continue

        try:
            before_counts: Counter[str] | None = _run_single_file_semgrep_counts(candidate)
            before_error: str | None = None
        except ScannerError as exc:
            before_counts = None
            before_error = str(exc)

        final_text = updated_lf.replace("\n", line_ending)
        try:
            candidate.write_text(final_text, encoding="utf-8", newline="")
        except OSError as exc:
            console.print(f"[red]Failed writing `{candidate}`: {exc}[/red]")
            summary.skipped += 1
            continue

        summary.applied += 1

        # 1. Syntax guard for Python files
        if candidate.suffix.lower() == ".py":
            try:
                ast.parse(updated_lf, filename=str(candidate))
            except SyntaxError as exc:
                if _offer_rollback(
                    candidate,
                    original_bytes,
                    console,
                    f"Python syntax validation failed at line {exc.lineno}: {exc.msg}",
                ):
                    summary.rolled_back += 1
                continue

        # 2. Single-file Semgrep re-verification
        if before_error is not None or before_counts is None:
            if _offer_rollback(
                candidate,
                original_bytes,
                console,
                f"Unable to run pre-patch Semgrep baseline ({before_error}).",
            ):
                summary.rolled_back += 1
            continue

        try:
            after_counts = _run_single_file_semgrep_counts(candidate)
        except ScannerError as exc:
            if _offer_rollback(candidate, original_bytes, console, str(exc)):
                summary.rolled_back += 1
            continue

        target_rules = set(finding.rule_ids)
        still_present = [
            rid
            for rid in sorted(target_rules)
            if (
                after_counts[rid] >= before_counts[rid]
                if before_counts[rid] > 0
                else after_counts[rid] > 0
            )
        ]
        new_rules = sorted(
            rid
            for rid in after_counts
            if before_counts[rid] == 0 and rid not in target_rules
        )

        if still_present or new_rules:
            reasons: list[str] = []
            if still_present:
                reasons.append(f"targeted rule(s) still triggered: {', '.join(still_present)}")
            if new_rules:
                reasons.append(f"patch introduced new rule(s): {', '.join(new_rules)}")
            if _offer_rollback(candidate, original_bytes, console, "; ".join(reasons)):
                summary.rolled_back += 1
            continue

        summary.verified += 1
        console.print(
            f"[bold green]Verified `{finding.id}`:[/bold green] syntax valid and targeted "
            "rule(s) cleared."
        )

    return summary
