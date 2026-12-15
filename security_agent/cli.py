"""Typer CLI entrypoint for scanning source code and passive HTTP endpoints."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from security_agent import __version__
from security_agent.analyzer import AnalyzerError, analyze_findings, redact_secrets
from security_agent.config import (
    PROVIDER_PRESETS,
    ConfigError,
    get_global_config_path,
    load_llm_config,
    mask_api_key,
    save_global_config,
)
from security_agent.deps import run_dependency_scan
from security_agent.models import (
    SEVERITY_DISPLAY_ORDER,
    FailThreshold,
    OutputFormat,
    count_findings_at_or_above,
)
from security_agent.patcher import apply_interactive_fixes
from security_agent.renderer import (
    render_raw_report,
    render_report,
    save_report,
)
from security_agent.scanner import (
    Finding,
    ScannerError,
    run_passive_url_scan,
    run_semgrep_scan,
)

app = typer.Typer(
    name="security-agent",
    help=(
        "Zero-cost, defensive CLI security auditing agent using Semgrep, "
        "passive HTTP checks, and LLMs."
    ),
    add_completion=False,
    no_args_is_help=True,
)

console = Console()
err_console = Console(stderr=True)

_SEVERITY_STYLES: dict[str, str] = {
    "Critical": "bold white on red",
    "High": "bold red",
    "Medium": "bold yellow",
    "Low": "cyan",
    "Info": "dim",
}


def _print_error(title: str, message: str) -> None:
    """Render a clean Rich error panel to stderr."""
    err_console.print(Panel.fit(message, title=f"[bold red]{title}[/bold red]", border_style="red"))


def _render_summary_table(findings: list[Finding], target_label: str) -> None:
    """Print a Rich summary table of normalized scanner findings."""
    if not findings:
        console.print(
            Panel.fit(
                f"No security issues flagged for [bold]{target_label}[/bold].",
                title="[bold green]Clean Scan[/bold green]",
                border_style="green",
            )
        )
        return

    table = Table(
        title=f"Scanner Summary ({len(findings)} raw finding(s))",
        show_lines=True,
        header_style="bold magenta",
    )
    table.add_column("#", style="dim", width=4, justify="right")
    table.add_column("Severity", width=10)
    table.add_column("Rule / Check", style="cyan", max_width=36)
    table.add_column("Location", style="green", max_width=36)
    table.add_column("Message", max_width=52)

    for idx, finding in enumerate(findings, start=1):
        sev_style = _SEVERITY_STYLES.get(finding.severity, "white")
        loc = f"{finding.location}:{finding.line}" if finding.line else finding.location
        table.add_row(
            str(idx),
            f"[{sev_style}]{finding.severity}[/{sev_style}]",
            finding.rule_id,
            loc,
            finding.message,
        )

    console.print(table)


def _render_raw_findings_details(findings: list[Finding]) -> None:
    """Print detailed raw snippets/evidence in terminal for `--no-ai` mode."""
    for idx, finding in enumerate(findings, start=1):
        if not finding.snippet:
            continue
        loc = f"{finding.location}:{finding.line}" if finding.line else finding.location
        console.print(
            Panel(
                finding.snippet,
                title=f"#{idx} [{finding.severity}] {finding.rule_id} ({loc})",
                border_style="yellow",
            )
        )


def _enforce_fail_threshold(
    severities: list[str],
    fail_on: FailThreshold | None,
) -> None:
    """Exit with code 2 when any finding meets or exceeds `--fail-on`."""
    if fail_on is None:
        return

    breach_count = count_findings_at_or_above(severities, fail_on)
    if breach_count > 0:
        err_console.print(
            f"[bold red]CI threshold triggered (--fail-on {fail_on.value}):[/bold red] "
            f"{breach_count} finding(s) at or above {fail_on.value.title()}."
        )
        raise typer.Exit(code=2)


def _default_output_path(output_format: OutputFormat) -> Path:
    """Choose the default report filename matching the requested output format."""
    if output_format == OutputFormat.JSON:
        return Path("security_report.json")
    if output_format == OutputFormat.SARIF:
        return Path("security_report.sarif")
    return Path("security_report.md")


def _resolve_sarif_base_dir(target_path: Path) -> Path:
    """Resolve `%SRCROOT%` for SARIF URIs, preferring cwd when target lies inside cwd."""
    resolved = target_path.expanduser().resolve()
    cwd = Path.cwd().resolve()
    if resolved == cwd or resolved.is_relative_to(cwd):
        return cwd
    return resolved if resolved.is_dir() else resolved.parent


def _finalize_scan(
    findings: list[Finding],
    target_label: str,
    scan_type: str,
    output: Path | None,
    no_ai: bool,
    fail_on: FailThreshold | None,
    output_format: OutputFormat = OutputFormat.MARKDOWN,
    no_cache: bool = False,
    base_dir: Path | None = None,
    fix_target: Path | None = None,
) -> None:
    """Render terminal summary, optionally analyze and save report, and enforce `--fail-on`."""
    _render_summary_table(findings, target_label)

    if no_ai:
        if findings:
            _render_raw_findings_details(findings)
        if output is not None:
            raw_report = render_raw_report(
                findings,
                target=target_label,
                scan_type=scan_type,
                output_format=output_format,
                base_dir=base_dir,
                redact_fn=redact_secrets,
            )
            try:
                saved_path = save_report(raw_report, output)
            except OSError as exc:
                _print_error("Report Write Error", f"Could not write report to `{output}`: {exc}")
                raise typer.Exit(code=1) from exc
            console.print(
                f"[green]Raw {output_format.value} report saved to[/green] "
                f"[bold]{saved_path}[/bold]"
            )
        else:
            console.print(
                "[dim]--no-ai enabled: skipped LLM analysis and report file creation "
                "(pass --output to write raw findings).[/dim]"
            )

        _enforce_fail_threshold([finding.severity for finding in findings], fail_on)
        return

    report_path = output if output is not None else _default_output_path(output_format)
    try:
        with console.status("Analyzing findings and filtering false positives...", spinner="line"):
            report = analyze_findings(
                findings=findings,
                target=target_label,
                scan_type=scan_type,
                use_cache=not no_cache,
            )
        rendered_report = render_report(report, output_format=output_format, base_dir=base_dir)
        saved_path = save_report(rendered_report, report_path)
    except AnalyzerError as exc:
        _print_error("AI Analysis Error", str(exc))
        raise typer.Exit(code=1) from exc
    except OSError as exc:
        _print_error("Report Write Error", f"Could not write report to `{report_path}`: {exc}")
        raise typer.Exit(code=1) from exc

    counts = report.severity_counts()
    counts_summary = ", ".join(f"{lvl}: {counts[lvl]}" for lvl in SEVERITY_DISPLAY_ORDER)
    cache_line = (
        "\n[cyan]Cache:[/cyan] served from local SQLite cache (`cached`)"
        if report.cached
        else ""
    )
    console.print(
        Panel.fit(
            f"Confirmed ({len(report.confirmed_findings)}): {counts_summary}{cache_line}\n"
            f"{output_format.value.upper()} audit report saved to [bold]{saved_path}[/bold]",
            title="[bold green]Audit Complete[/bold green]",
            border_style="green",
        )
    )

    if fix_target is not None:
        patch_summary = apply_interactive_fixes(
            report=report,
            scanned_target=fix_target,
            console=console,
        )
        if patch_summary.candidates > 0:
            console.print(
                f"[bold]Fix summary:[/bold] candidates={patch_summary.candidates}, "
                f"applied={patch_summary.applied}, verified={patch_summary.verified}, "
                f"rolled_back={patch_summary.rolled_back}, skipped={patch_summary.skipped}"
            )

    _enforce_fail_threshold(
        [finding.severity for finding in report.confirmed_findings],
        fail_on,
    )


def _version_callback(value: bool) -> None:
    """Print version and exit immediately when `--version` is passed."""
    if value:
        console.print(f"security-agent {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            "-V",
            help="Show the security-agent version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = None,
) -> None:
    """Defensive CLI security auditing tool."""


@app.command("scan-code")
def scan_code(
    path: Annotated[
        Path,
        typer.Argument(help="Local file or directory path to scan with Semgrep."),
    ],
    changed_only: Annotated[
        bool,
        typer.Option(
            "--changed-only",
            help="Scan only modified files returned by `git diff --name-only`.",
        ),
    ] = False,
    include_deps: Annotated[
        bool,
        typer.Option(
            "--include-deps",
            help="Also scan `requirements.txt` and `package-lock.json` via OSV.",
        ),
    ] = False,
    output: Annotated[
        Optional[Path],
        typer.Option(
            "--output",
            "-o",
            help="Report path (defaults to `security_report.{md,json,sarif}` when AI is enabled).",
        ),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            case_sensitive=False,
            help="Output report format (`markdown`, `json`, or `sarif`).",
        ),
    ] = OutputFormat.MARKDOWN,
    no_ai: Annotated[
        bool,
        typer.Option(
            "--no-ai",
            help="Print raw scanner findings only without calling the LLM.",
        ),
    ] = False,
    no_cache: Annotated[
        bool,
        typer.Option(
            "--no-cache",
            help="Bypass local SQLite LLM cache and force a fresh API request.",
        ),
    ] = False,
    fix: Annotated[
        bool,
        typer.Option(
            "--fix",
            help="Interactively preview, apply, and verify localized AI patches.",
        ),
    ] = False,
    fail_on: Annotated[
        Optional[FailThreshold],
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help=(
                "Exit with code 2 when findings meet or exceed severity "
                "(critical, high, medium, low)."
            ),
        ),
    ] = None,
) -> None:
    """Scan local website source code for security vulnerabilities using Semgrep."""
    if fix and no_ai:
        _print_error(
            "Invalid Option Combination",
            "`--fix` requires AI analysis to propose verified patches and cannot be combined "
            "with `--no-ai`.",
        )
        raise typer.Exit(code=1)

    resolved_path = path.expanduser()
    try:
        with console.status(f"Running Semgrep scan on `{resolved_path}`...", spinner="line"):
            findings = run_semgrep_scan(str(resolved_path), changed_only=changed_only)
        if include_deps:
            deps_target = resolved_path if resolved_path.is_dir() else resolved_path.parent
            with console.status(
                f"Scanning dependencies in `{deps_target}` via OSV...",
                spinner="line",
            ):
                findings.extend(run_dependency_scan(str(deps_target)))
    except ScannerError as exc:
        _print_error("Code Scan Error", str(exc))
        raise typer.Exit(code=1) from exc

    scan_label = "code (git diff)" if changed_only else "code"
    if include_deps:
        scan_label = f"{scan_label} + deps"

    _finalize_scan(
        findings=findings,
        target_label=str(resolved_path),
        scan_type=scan_label,
        output=output,
        no_ai=no_ai,
        fail_on=fail_on,
        output_format=output_format,
        no_cache=no_cache,
        base_dir=_resolve_sarif_base_dir(resolved_path),
        fix_target=resolved_path if fix else None,
    )


@app.command("scan-deps")
def scan_deps(
    path: Annotated[
        Path,
        typer.Argument(
            help="File (`requirements.txt` / `package-lock.json`) or directory to scan via OSV.",
        ),
    ] = Path("."),
    output: Annotated[
        Optional[Path],
        typer.Option(
            "--output",
            "-o",
            help="Report path (defaults to `security_report.{md,json,sarif}` when AI is enabled).",
        ),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            case_sensitive=False,
            help="Output report format (`markdown`, `json`, or `sarif`).",
        ),
    ] = OutputFormat.MARKDOWN,
    no_ai: Annotated[
        bool,
        typer.Option(
            "--no-ai",
            help="Print raw OSV findings only without calling the LLM.",
        ),
    ] = False,
    no_cache: Annotated[
        bool,
        typer.Option(
            "--no-cache",
            help="Bypass local SQLite LLM cache and force a fresh API request.",
        ),
    ] = False,
    fail_on: Annotated[
        Optional[FailThreshold],
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help=(
                "Exit with code 2 when findings meet or exceed severity "
                "(critical, high, medium, low)."
            ),
        ),
    ] = None,
) -> None:
    """Scan `requirements.txt` and `package-lock.json` manifests via Google's OSV API."""
    resolved_path = path.expanduser()
    try:
        with console.status(
            f"Scanning dependencies in `{resolved_path}` via OSV...",
            spinner="line",
        ):
            findings = run_dependency_scan(str(resolved_path))
    except ScannerError as exc:
        _print_error("Dependency Scan Error", str(exc))
        raise typer.Exit(code=1) from exc

    _finalize_scan(
        findings=findings,
        target_label=str(resolved_path),
        scan_type="deps",
        output=output,
        no_ai=no_ai,
        fail_on=fail_on,
        output_format=output_format,
        no_cache=no_cache,
        base_dir=_resolve_sarif_base_dir(resolved_path),
    )


@app.command("scan-url")
def scan_url(
    url: Annotated[
        str,
        typer.Argument(help="Local or staging HTTP/HTTPS URL to inspect passively."),
    ],
    output: Annotated[
        Optional[Path],
        typer.Option(
            "--output",
            "-o",
            help="Markdown report path (defaults to `security_report.md` when AI is enabled).",
        ),
    ] = None,
    no_ai: Annotated[
        bool,
        typer.Option(
            "--no-ai",
            help="Print raw scanner findings only without calling the LLM.",
        ),
    ] = False,
    no_cache: Annotated[
        bool,
        typer.Option(
            "--no-cache",
            help="Bypass local SQLite LLM cache and force a fresh API request.",
        ),
    ] = False,
    fail_on: Annotated[
        Optional[FailThreshold],
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help=(
                "Exit with code 2 when findings meet or exceed severity "
                "(critical, high, medium, low)."
            ),
        ),
    ] = None,
) -> None:
    """Passively inspect HTTP security headers, cookies, server banners, and CORS."""
    try:
        with console.status(f"Performing passive HTTP audit of `{url}`...", spinner="line"):
            findings = run_passive_url_scan(url)
    except ScannerError as exc:
        _print_error("URL Scan Error", str(exc))
        raise typer.Exit(code=1) from exc

    _finalize_scan(
        findings=findings,
        target_label=url,
        scan_type="passive-url",
        output=output,
        no_ai=no_ai,
        fail_on=fail_on,
        no_cache=no_cache,
    )


def _short_source_tag(source_label: str) -> str:
    """Return a concise source badge for display in `config --show`."""
    if source_label.startswith("shell"):
        return "shell env"
    if source_label.startswith("local"):
        return "local ./.env"
    if source_label.startswith("global"):
        return "global ~/.security-agent/.env"
    return "default"


def _render_active_config() -> None:
    """Display active LLM configuration source, base URL, model, and masked key."""
    cfg = load_llm_config(require_api_key=False)
    try:
        global_path: Path | None = get_global_config_path().resolve()
    except RuntimeError:
        global_path = None
    local_path = (Path.cwd() / ".env").resolve()

    url_src = _short_source_tag(cfg.field_sources.get("LLM_BASE_URL", "default"))
    model_src = _short_source_tag(cfg.field_sources.get("LLM_MODEL", "default"))
    key_src = _short_source_tag(cfg.field_sources.get("LLM_API_KEY", "default"))

    lines = [
        f"[cyan]Active Source:[/cyan] {cfg.source}",
        f"[cyan]LLM Base URL:[/cyan]  [green]{cfg.base_url}[/green] [dim]({url_src})[/dim]",
        f"[cyan]LLM Model:[/cyan]     [green]{cfg.model}[/green] [dim]({model_src})[/dim]",
        f"[cyan]LLM API Key:[/cyan]   [green]{mask_api_key(cfg.api_key)}[/green] "
        f"[dim]({key_src})[/dim]",
        "",
        (
            f"[cyan]Global Config:[/cyan] {global_path} "
            f"([green]{'exists' if global_path.is_file() else 'not created'}[/green])"
            if global_path is not None
            else "[cyan]Global Config:[/cyan] [dim](home directory unavailable)[/dim]"
        ),
        (
            f"[cyan]Local ./.env:[/cyan]  {local_path} "
            f"([green]{'exists' if local_path.is_file() else 'not present'}[/green])"
        ),
    ]
    console.print(
        Panel.fit(
            "\n".join(lines),
            title="[bold magenta]Active Security Agent Configuration[/bold magenta]",
            border_style="magenta",
        )
    )


@app.command("config")
def configure(
    show: Annotated[
        bool,
        typer.Option(
            "--show",
            help="Display active LLM configuration source, base URL, model, and masked key.",
        ),
    ] = False,
) -> None:
    """Configure global LLM credentials in `~/.security-agent/.env` or inspect active settings."""
    if show:
        _render_active_config()
        return

    preset_table = Table(
        title="Select an LLM Provider Preset",
        show_lines=True,
        header_style="bold magenta",
    )
    preset_table.add_column("#", style="bold cyan", width=4, justify="right")
    preset_table.add_column("Provider", style="green")
    preset_table.add_column("Endpoint")
    preset_table.add_column("Default Model", style="yellow")

    for preset in PROVIDER_PRESETS:
        preset_table.add_row(
            preset.key,
            preset.label,
            preset.base_url or "<custom>",
            preset.default_model or "<custom>",
        )
    console.print(preset_table)

    choice = typer.prompt("Select provider [1-5]", default="1").strip()
    preset_map = {item.key: item for item in PROVIDER_PRESETS}
    selected = preset_map.get(choice)
    if selected is None:
        _print_error("Configuration Error", f"Invalid provider choice `{choice}`. Choose 1-5.")
        raise typer.Exit(code=1)

    if selected.key == "5":
        base_url = typer.prompt("LLM Base URL (e.g. https://api.example.com/v1)").strip()
        model = typer.prompt("LLM Model").strip()
    else:
        base_url = selected.base_url
        model = typer.prompt("LLM Model", default=selected.default_model).strip()

    if not selected.requires_api_key:
        api_key = (
            typer.prompt(
                "API Key (optional, press Enter for 'ollama')",
                default="ollama",
                hide_input=True,
                show_default=False,
            ).strip()
            or "ollama"
        )
    else:
        api_key = typer.prompt("API Key", hide_input=True).strip()

    try:
        saved_path = save_global_config(base_url=base_url, api_key=api_key, model=model)
    except (ConfigError, OSError) as exc:
        _print_error("Configuration Error", str(exc))
        raise typer.Exit(code=1) from exc

    perm_note = "\nPermissions: 0600 (owner read/write only)" if os.name != "nt" else ""
    console.print(
        Panel.fit(
            f"Saved global configuration to [bold]{saved_path}[/bold]\n"
            f"Provider URL: {base_url}\n"
            f"Model: {model}\n"
            f"API Key: {mask_api_key(api_key)}{perm_note}",
            title="[bold green]Configuration Saved[/bold green]",
            border_style="green",
        )
    )


if __name__ == "__main__":
    app()
