"""Deterministic Markdown renderer and file writer for audit reports."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from security_agent import __version__
from security_agent.models import (
    SEVERITY_DISPLAY_ORDER,
    SEVERITY_RANK,
    AuditReport,
    ConsolidatedFix,
    OutputFormat,
)
from security_agent.scanner import Finding

_SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
_SARIF_LEVEL_MAP: dict[str, str] = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}
_TRAILING_LINE_SPAN_RE = re.compile(r":(\d+)(?:-(\d+))?$")

_FENCE_WRAPPER_RE = re.compile(
    r"^\s*```(?P<lang>[A-Za-z0-9_+-]*)\s*\r?\n(?P<body>[\s\S]*?)\r?\n```\s*$"
)

_EXT_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "jsx",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".conf": "nginx",
    ".nginx": "nginx",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".html": "html",
    ".htm": "html",
    ".sh": "bash",
    ".ps1": "powershell",
}


def _strip_outer_code_fence(code: str) -> tuple[str, str]:
    """Strip accidental Markdown code fences from LLM code snippets."""
    match = _FENCE_WRAPPER_RE.match(code)
    if match:
        return match.group("body"), match.group("lang").strip()
    return code.strip(), ""


def _resolve_code_language(fix: ConsolidatedFix, detected_fence_lang: str) -> str:
    """Pick the cleanest syntax-highlighting language for a ConsolidatedFix block."""
    if fix.language.strip():
        return fix.language.strip().lower()
    if detected_fence_lang:
        return detected_fence_lang.lower()

    target_lower = fix.target_file.strip().lower()
    if "nginx" in target_lower:
        return "nginx"
    if "apache" in target_lower or ".htaccess" in target_lower:
        return "apache"

    suffix = Path(target_lower).suffix
    return _EXT_LANGUAGE_MAP.get(suffix, "")


def _format_source_span(
    file_path: str | None,
    start_line: int | None,
    end_line: int | None,
) -> str | None:
    """Format file path and line span consistently when available."""
    if not file_path and start_line is None:
        return None
    base = file_path or "<target>"
    if start_line is not None and end_line is not None and end_line != start_line:
        return f"`{base}:{start_line}-{end_line}`"
    if start_line is not None:
        return f"`{base}:{start_line}`"
    return f"`{base}`"


def render_markdown_report(report: AuditReport) -> str:
    """Render an `AuditReport` into one deterministic Markdown format for code and URL scans."""
    counts = report.severity_counts()
    lines: list[str] = [
        "# Security Audit Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Scan Type:** `{report.scan_type}`",
        f"- **Raw Findings:** {report.raw_finding_count}",
        f"- **Confirmed Findings:** {len(report.confirmed_findings)}",
        f"- **Filtered False Positives:** {len(report.filtered_false_positives)}",
        f"- **Model:** `{report.model}`{' (cached)' if report.cached else ''}",
        f"- **Generated:** {report.generated_at}",
        "",
        "## Executive Summary",
        "",
        report.summary.strip(),
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]

    for severity in SEVERITY_DISPLAY_ORDER:
        lines.append(f"| {severity} | {counts[severity]} |")

    lines.extend(["", "## Prioritized Findings", ""])
    if not report.confirmed_findings:
        lines.append("No confirmed vulnerabilities were identified.")
        lines.append("")
    else:
        for idx, finding in enumerate(report.confirmed_findings, start=1):
            rule_text = (
                ", ".join(f"`{rule}`" for rule in finding.rule_ids)
                if finding.rule_ids
                else "`N/A`"
            )
            lines.extend(
                [
                    f"### {idx}. [{finding.severity}] {finding.title}",
                    "",
                    f"- **ID:** `{finding.id}`",
                    f"- **Location:** `{finding.location}`",
                ]
            )
            source_span = _format_source_span(
                finding.file_path, finding.start_line, finding.end_line
            )
            if source_span:
                lines.append(f"- **Source Span:** {source_span}")
            lines.extend(
                [
                    f"- **Rule ID(s):** {rule_text}",
                    f"- **Root Cause:** {finding.root_cause.strip()}",
                    "",
                    "**Exact Fix:**",
                    "",
                    finding.exact_fix.strip(),
                    "",
                ]
            )

    lines.extend(["## Consolidated Fixes", ""])
    if not report.consolidated_fixes:
        lines.append("None.")
        lines.append("")
    else:
        for idx, fix in enumerate(report.consolidated_fixes, start=1):
            code_body, fence_lang = _strip_outer_code_fence(fix.code)
            language = _resolve_code_language(fix, fence_lang)
            lines.extend(
                [
                    f"### {idx}. {fix.title}",
                    "",
                    f"- **Target File / Component:** `{fix.target_file}`",
                    "",
                    fix.explanation.strip(),
                    "",
                    f"```{language}",
                    code_body,
                    "```",
                    "",
                ]
            )

    lines.extend(["## Filtered False Positives", ""])
    if not report.filtered_false_positives:
        lines.append("None.")
        lines.append("")
    else:
        for fp in report.filtered_false_positives:
            lines.append(f"- **Finding `{fp.id}` (`{fp.rule_id}`):** {fp.reason.strip()}")
        lines.append("")

    lines.extend(
        [
            "---",
            f"_Generated by `security-agent` using model `{report.model}` on "
            f"{report.generated_at} for `{report.target}`._",
            "",
        ]
    )
    return "\n".join(lines)


def render_raw_markdown_report(
    findings: list[Finding],
    target: str,
    scan_type: str,
    redact_fn: Callable[[str], str] | None = None,
) -> str:
    """Build a deterministic Markdown report directly from raw scanner findings (`--no-ai`)."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    sorted_findings = sorted(
        findings,
        key=lambda item: (-SEVERITY_RANK.get(item.severity, 0), item.location, item.line or 0),
    )
    scrub = redact_fn if redact_fn is not None else (lambda text: text)

    lines = [
        "# Security Audit Report (Raw Scanner Output)",
        "",
        f"- **Target:** `{target}`",
        f"- **Scan Type:** `{scan_type}`",
        f"- **Generated:** {timestamp}",
        f"- **Total Raw Findings:** {len(sorted_findings)}",
        "",
    ]

    if not sorted_findings:
        lines.extend(
            [
                "## Summary",
                "",
                "No security findings were detected by the automated scanner.",
                "",
            ]
        )
        return "\n".join(lines)

    lines.extend(["## Findings", ""])
    for idx, finding in enumerate(sorted_findings, start=1):
        loc = f"{finding.location}:{finding.line}" if finding.line else finding.location
        lines.extend(
            [
                f"### {idx}. [{finding.severity}] `{finding.rule_id}`",
                "",
                f"- **Location:** `{loc}`",
                f"- **Source:** `{finding.source}`",
                f"- **Details:** {scrub(finding.message)}",
                "",
            ]
        )
        if finding.snippet:
            fence_lang = "http" if finding.source == "passive_url" else "text"
            lines.extend(
                [
                    f"```{fence_lang}",
                    scrub(finding.snippet),
                    "```",
                    "",
                ]
            )

    return "\n".join(lines)


def save_report(content: str, output_path: Path) -> Path:
    """Write a rendered report (Markdown, JSON, or SARIF) to disk using UTF-8 encoding."""
    resolved = output_path.expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    resolved.write_text(content, encoding="utf-8")
    return resolved


save_markdown_report = save_report


def _build_sarif_location(
    raw_location: str,
    file_path: str | None,
    start_line: int | None,
    end_line: int | None,
    src_root: Path,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 physicalLocation object with cross-platform POSIX URIs."""
    candidate_text = (file_path or raw_location).strip()
    resolved_start = start_line
    resolved_end = end_line

    if not candidate_text.lower().startswith(("http://", "https://")):
        span_match = _TRAILING_LINE_SPAN_RE.search(candidate_text)
        if span_match:
            candidate_text = candidate_text[: span_match.start()]
            if resolved_start is None:
                resolved_start = int(span_match.group(1))
            if resolved_end is None and span_match.group(2):
                resolved_end = int(span_match.group(2))

        candidate_text = candidate_text.replace("\\", "/")
        resolved_path = Path(candidate_text).expanduser()
        if not resolved_path.is_absolute():
            resolved_path = (src_root / resolved_path).resolve()
        else:
            resolved_path = resolved_path.resolve()

        try:
            rel_uri = resolved_path.relative_to(src_root).as_posix()
            artifact_location: dict[str, Any] = {
                "uri": rel_uri or ".",
                "uriBaseId": "%SRCROOT%",
            }
        except ValueError:
            artifact_location = {"uri": resolved_path.as_uri()}
    else:
        artifact_location = {"uri": candidate_text}

    physical_location: dict[str, Any] = {"artifactLocation": artifact_location}
    if resolved_start is not None and resolved_start >= 1:
        region: dict[str, int] = {"startLine": resolved_start}
        if resolved_end is not None and resolved_end >= resolved_start:
            region["endLine"] = resolved_end
        physical_location["region"] = region

    return {"physicalLocation": physical_location}


def _build_sarif_document(
    entries: list[dict[str, Any]],
    src_root: Path,
) -> str:
    """Assemble a valid SARIF 2.1.0 JSON payload from normalized result entries."""
    rules: list[dict[str, Any]] = []
    rule_index_map: dict[str, int] = {}
    results: list[dict[str, Any]] = []

    for entry in entries:
        rule_id = entry["rule_id"]
        if rule_id not in rule_index_map:
            rule_index_map[rule_id] = len(rules)
            rule_obj: dict[str, Any] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": entry["title"]},
                "defaultConfiguration": {"level": entry["level"]},
            }
            if entry.get("full_description"):
                rule_obj["fullDescription"] = {"text": entry["full_description"]}
            if entry.get("help_markdown"):
                rule_obj["help"] = {
                    "text": entry.get("help_text", entry["help_markdown"]),
                    "markdown": entry["help_markdown"],
                }
            rules.append(rule_obj)

        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rule_index_map[rule_id],
                "level": entry["level"],
                "message": {"text": entry["message"]},
                "locations": [
                    _build_sarif_location(
                        raw_location=entry["raw_location"],
                        file_path=entry.get("file_path"),
                        start_line=entry.get("start_line"),
                        end_line=entry.get("end_line"),
                        src_root=src_root,
                    )
                ],
                "properties": entry.get("properties", {}),
            }
        )

    sarif_payload: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "security-agent",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "originalUriBaseIds": {
                    "%SRCROOT%": {"uri": f"{src_root.as_uri().rstrip('/')}/"}
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_payload, indent=2) + "\n"


def render_json_report(report: AuditReport) -> str:
    """Serialize `AuditReport` to formatted JSON."""
    return report.model_dump_json(indent=2) + "\n"


def render_sarif_report(report: AuditReport, base_dir: Path | None = None) -> str:
    """Render an `AuditReport` as valid SARIF 2.1.0 JSON for VS Code SARIF Viewer."""
    src_root = (base_dir or Path.cwd()).expanduser().resolve()
    entries: list[dict[str, Any]] = []

    for finding in report.confirmed_findings:
        primary_rule = finding.rule_ids[0] if finding.rule_ids else finding.id
        level = _SARIF_LEVEL_MAP.get(finding.severity, "warning")
        entries.append(
            {
                "rule_id": primary_rule,
                "title": finding.title,
                "level": level,
                "full_description": finding.root_cause.strip(),
                "help_text": finding.exact_fix.strip(),
                "help_markdown": (
                    f"**Root Cause:** {finding.root_cause.strip()}\n\n"
                    f"**Exact Fix:**\n\n{finding.exact_fix.strip()}"
                ),
                "message": (
                    f"[{finding.severity}] {finding.title}: {finding.root_cause.strip()} "
                    f"Fix: {finding.exact_fix.strip()}"
                ),
                "raw_location": finding.location,
                "file_path": finding.file_path,
                "start_line": finding.start_line,
                "end_line": finding.end_line,
                "properties": {
                    "id": finding.id,
                    "severity": finding.severity,
                    "rule_ids": finding.rule_ids,
                },
            }
        )

    return _build_sarif_document(entries, src_root=src_root)


def render_report(
    report: AuditReport,
    output_format: OutputFormat,
    base_dir: Path | None = None,
) -> str:
    """Render `AuditReport` in the requested format (`markdown`, `json`, or `sarif`)."""
    if output_format == OutputFormat.JSON:
        return render_json_report(report)
    if output_format == OutputFormat.SARIF:
        return render_sarif_report(report, base_dir=base_dir)
    return render_markdown_report(report)


def render_raw_json_report(
    findings: list[Finding],
    target: str,
    scan_type: str,
    redact_fn: Callable[[str], str] | None = None,
) -> str:
    """Serialize raw scanner findings to JSON (`--no-ai --format json`)."""
    scrub = redact_fn if redact_fn is not None else (lambda text: text)
    payload = {
        "target": target,
        "scan_type": scan_type,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "raw_finding_count": len(findings),
        "findings": [
            {
                "source": f.source,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "message": scrub(f.message),
                "location": f.location,
                "line": f.line,
                "snippet": scrub(f.snippet),
                "metadata": f.metadata,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def render_raw_sarif_report(
    findings: list[Finding],
    base_dir: Path | None = None,
    redact_fn: Callable[[str], str] | None = None,
) -> str:
    """Render raw scanner findings as SARIF 2.1.0 JSON (`--no-ai --format sarif`)."""
    src_root = (base_dir or Path.cwd()).expanduser().resolve()
    scrub = redact_fn if redact_fn is not None else (lambda text: text)
    entries: list[dict[str, Any]] = []

    for f in findings:
        level = _SARIF_LEVEL_MAP.get(f.severity, "warning")
        end_line = f.metadata.get("end_line")
        end_int = int(end_line) if isinstance(end_line, int) else None
        entries.append(
            {
                "rule_id": f.rule_id,
                "title": f.rule_id,
                "level": level,
                "full_description": scrub(f.message),
                "message": f"[{f.severity}] {scrub(f.message)}",
                "raw_location": f.location,
                "file_path": None if f.source == "passive_url" else f.location,
                "start_line": f.line,
                "end_line": end_int,
                "properties": {"source": f.source, "severity": f.severity},
            }
        )

    return _build_sarif_document(entries, src_root=src_root)


def render_raw_report(
    findings: list[Finding],
    target: str,
    scan_type: str,
    output_format: OutputFormat,
    base_dir: Path | None = None,
    redact_fn: Callable[[str], str] | None = None,
) -> str:
    """Render raw scanner findings in the requested format (`markdown`, `json`, or `sarif`)."""
    if output_format == OutputFormat.JSON:
        return render_raw_json_report(
            findings,
            target=target,
            scan_type=scan_type,
            redact_fn=redact_fn,
        )
    if output_format == OutputFormat.SARIF:
        return render_raw_sarif_report(findings, base_dir=base_dir, redact_fn=redact_fn)
    return render_raw_markdown_report(
        findings,
        target=target,
        scan_type=scan_type,
        redact_fn=redact_fn,
    )
