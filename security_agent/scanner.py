"""Static code scanning (Semgrep) and passive HTTP security inspection."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx


class ScannerError(Exception):
    """Raised when a scan cannot be executed due to configuration, tool, or network issues."""


@dataclass(slots=True)
class Finding:
    """Normalized security finding produced by either Semgrep or passive URL checks."""

    source: Literal["semgrep", "passive_url", "osv_deps"]
    rule_id: str
    severity: str
    message: str
    location: str
    line: int | None = None
    snippet: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


_SEMGREP_SEVERITY_MAP: dict[str, str] = {
    "CRITICAL": "Critical",
    "ERROR": "High",
    "HIGH": "High",
    "WARNING": "Medium",
    "MEDIUM": "Medium",
    "INFO": "Low",
    "LOW": "Low",
}

_REQUIRED_SECURITY_HEADERS: list[tuple[str, str, str]] = [
    (
        "Content-Security-Policy",
        "Medium",
        "Missing Content-Security-Policy (CSP) header increases risk of XSS and "
        "unauthorized resource execution.",
    ),
    (
        "Strict-Transport-Security",
        "Medium",
        "Missing Strict-Transport-Security (HSTS) header allows potential protocol downgrade "
        "and cookie hijacking.",
    ),
    (
        "X-Content-Type-Options",
        "Low",
        "Missing X-Content-Type-Options header allows browsers to MIME-sniff responses "
        "away from declared content types.",
    ),
    (
        "Referrer-Policy",
        "Low",
        "Missing Referrer-Policy header may leak full URLs or query parameters to "
        "third-party origins.",
    ),
]

_BANNER_HEADERS: tuple[str, ...] = (
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
)

_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass(slots=True)
class _AuditIgnoreRule:
    """Single compiled rule parsed from a `.auditignore` file."""

    base_dir: Path
    negated: bool
    semgrep_exclude: str | None
    pattern: re.Pattern[str]


class _AuditIgnoreMatcher:
    """Gitignore-style matcher supporting blank lines, `#` comments, directories, and globs."""

    def __init__(self, rules: list[_AuditIgnoreRule]) -> None:
        self._rules = rules

    @property
    def has_rules(self) -> bool:
        return bool(self._rules)

    def semgrep_excludes(self) -> list[str]:
        """Return safe unanchored `--exclude` globs for Semgrep when no negation rules exist."""
        if any(rule.negated for rule in self._rules):
            return []
        seen: list[str] = []
        for rule in self._rules:
            if rule.semgrep_exclude and rule.semgrep_exclude not in seen:
                seen.append(rule.semgrep_exclude)
        return seen

    def is_ignored(self, path: Path, is_dir: bool | None = None) -> bool:
        """Return True if `path` matches active `.auditignore` rules."""
        if not self._rules:
            return False

        resolved = path.resolve()
        dir_flag = resolved.is_dir() if is_dir is None else is_dir
        ignored = False

        for rule in self._rules:
            try:
                rel_posix = resolved.relative_to(rule.base_dir).as_posix()
            except ValueError:
                continue
            if not rel_posix or rel_posix == ".":
                continue

            match_target = f"{rel_posix}/" if dir_flag else rel_posix
            if rule.pattern.search(match_target):
                ignored = not rule.negated

        return ignored


def _glob_to_regex(pattern: str) -> str:
    """Convert a normalized POSIX glob (`**`, `*`, `?`) into a regex fragment."""
    out: list[str] = []
    i = 0
    length = len(pattern)
    while i < length:
        if pattern.startswith("**/", i):
            out.append("(?:.+/)?")
            i += 3
        elif pattern.startswith("/**", i) and i + 3 == length:
            out.append("/.*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return "".join(out)


def _parse_auditignore_file(ignore_file: Path) -> list[_AuditIgnoreRule]:
    """Parse one `.auditignore` file into compiled gitignore-style rules."""
    base_dir = ignore_file.parent.resolve()
    try:
        raw_lines = ignore_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    rules: list[_AuditIgnoreRule] = []
    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:].strip()
        elif line.startswith(r"\#") or line.startswith(r"\!"):
            line = line[1:]

        if not line:
            continue

        normalized = line.replace("\\", "/")
        dir_only = normalized.endswith("/")
        normalized = normalized.rstrip("/")
        if not normalized:
            continue

        leading_slash = normalized.startswith("/")
        normalized = normalized.lstrip("/")
        if not normalized:
            continue

        anchored = leading_slash or ("/" in normalized)
        glob_regex = _glob_to_regex(normalized)

        if anchored:
            regex_str = f"^{glob_regex}/" if dir_only else f"^{glob_regex}(?:/|$)"
            semgrep_exclude = None
        else:
            regex_str = (
                f"(?:^|/){glob_regex}/" if dir_only else f"(?:^|/){glob_regex}(?:/|$)"
            )
            semgrep_exclude = normalized if not negated else None

        rules.append(
            _AuditIgnoreRule(
                base_dir=base_dir,
                negated=negated,
                semgrep_exclude=semgrep_exclude,
                pattern=re.compile(regex_str),
            )
        )

    return rules


def _load_auditignore_matcher(target: Path) -> _AuditIgnoreMatcher:
    """Discover `.auditignore` files from repo/cwd down to `target` and build a matcher."""
    target_dir = target.resolve() if target.is_dir() else target.resolve().parent
    cwd = Path.cwd().resolve()

    # Walk from `target_dir` upward until the Git root (or filesystem root / cwd boundary).
    ancestors: list[Path] = [target_dir, *target_dir.parents]
    search_dirs: list[Path] = []
    for directory in ancestors:
        search_dirs.append(directory)
        if (directory / ".git").exists() or directory == cwd:
            break

    if cwd not in search_dirs:
        search_dirs.append(cwd)

    seen_files: set[Path] = set()
    rules: list[_AuditIgnoreRule] = []
    # Apply outer/root rules first, then deeper directory rules.
    for directory in reversed(search_dirs):
        candidate = (directory / ".auditignore").resolve()
        if candidate not in seen_files and candidate.is_file():
            seen_files.add(candidate)
            rules.extend(_parse_auditignore_file(candidate))

    return _AuditIgnoreMatcher(rules)


def _is_localhost_url(url: str) -> bool:
    """Return True when `url` targets a local loopback hostname."""
    host = (urlparse(url).hostname or "").lower()
    return host in _LOCALHOST_HOSTS


def _find_executable(name: str) -> str | None:
    """Locate an executable on PATH or inside the active Python environment's bin/Scripts dir."""
    found = shutil.which(name)
    if found:
        return found

    suffix = ".exe" if os.name == "nt" else ""
    local_candidate = Path(sys.executable).resolve().parent / f"{name}{suffix}"
    if local_candidate.is_file():
        return str(local_candidate)
    return None


def _extract_code_snippet(
    file_path: Path,
    line_number: int | None,
    context_lines: int = 10,
) -> str:
    """Read ~20 lines of surrounding source code centered on `line_number`."""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return f"[Unable to read source context: {exc}]"

    if not lines:
        return ""

    anchor = line_number if (line_number is not None and line_number >= 1) else 1
    anchor = min(anchor, len(lines))
    start_idx = max(0, anchor - 1 - context_lines)
    end_idx = min(len(lines), anchor + context_lines)

    formatted_lines: list[str] = []
    for idx in range(start_idx, end_idx):
        current_line = idx + 1
        marker = ">" if line_number is not None and current_line == line_number else " "
        formatted_lines.append(f"{marker} {current_line:4d} | {lines[idx]}")
    return "\n".join(formatted_lines)


def _get_git_changed_files(target: Path) -> list[Path]:
    """Return existing modified files from `git diff --name-only` scoped to `target`."""
    git_bin = _find_executable("git")
    if not git_bin:
        raise ScannerError("Git CLI was not found on PATH; cannot use `--changed-only`.")

    git_cwd = target if target.is_dir() else target.parent
    repo_check = subprocess.run(
        [git_bin, "rev-parse", "--show-toplevel"],
        cwd=str(git_cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if repo_check.returncode != 0 or not repo_check.stdout.strip():
        raise ScannerError(
            f"No Git repository (.git) found for `{target}`. Remove `--changed-only` or "
            "initialize Git first."
        )

    repo_root = Path(repo_check.stdout.strip()).resolve()
    diff_proc = subprocess.run(
        [git_bin, "diff", "--name-only"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if diff_proc.returncode != 0:
        detail = diff_proc.stderr.strip() or "Unknown git diff failure."
        raise ScannerError(f"Failed to list modified files via `git diff --name-only`: {detail}")

    resolved_target = target.resolve()
    changed_files: list[Path] = []
    for rel_path in diff_proc.stdout.splitlines():
        rel_clean = rel_path.strip()
        if not rel_clean:
            continue
        candidate = (repo_root / rel_clean).resolve()
        if not candidate.is_file():
            continue

        if resolved_target.is_file():
            if candidate == resolved_target:
                changed_files.append(candidate)
        elif candidate == resolved_target or candidate.is_relative_to(resolved_target):
            changed_files.append(candidate)

    return changed_files


def run_semgrep_scan(target_path: str, changed_only: bool = False) -> list[Finding]:
    """Run `semgrep scan --config auto --json` against a file/directory and normalize findings.

    Args:
        target_path: File or directory path to scan.
        changed_only: When True, scan only existing files returned by `git diff --name-only`.

    Returns:
        A list of normalized `Finding` instances with ~20 lines of surrounding source context.
    """
    target = Path(target_path).expanduser().resolve()
    if not target.exists():
        raise ScannerError(f"Target path does not exist: {target}")

    semgrep_bin = _find_executable("semgrep")
    if not semgrep_bin:
        raise ScannerError(
            "Semgrep is not installed or not on PATH. Install dependencies with "
            "`pip install -r requirements.txt`."
        )

    ignore_matcher = _load_auditignore_matcher(target)

    scan_targets: list[Path]
    if changed_only:
        scan_targets = [
            path
            for path in _get_git_changed_files(target)
            if not ignore_matcher.is_ignored(path, is_dir=False)
        ]
        if not scan_targets:
            return []
    else:
        if target.is_file() and ignore_matcher.is_ignored(target, is_dir=False):
            return []
        scan_targets = [target]

    cmd = [
        semgrep_bin,
        "scan",
        "--config",
        "auto",
        "--json",
    ]
    for exclude_pat in ignore_matcher.semgrep_excludes():
        cmd.extend(["--exclude", exclude_pat])
    cmd.extend(str(path) for path in scan_targets)

    # Force UTF-8 I/O so Semgrep runs reliably on Windows consoles.
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except FileNotFoundError as exc:
        raise ScannerError("Semgrep executable could not be launched.") from exc
    except OSError as exc:
        raise ScannerError(f"Failed to execute Semgrep: {exc}") from exc

    payload: dict[str, Any] | None = None
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout)
            if isinstance(parsed, dict):
                payload = parsed
        except json.JSONDecodeError:
            payload = None

    if proc.returncode != 0:
        if payload and payload.get("errors"):
            error_msgs = [
                str(err.get("message") or err.get("short_msg") or err)
                for err in payload["errors"][:3]
            ]
            raise ScannerError(f"Semgrep scan failed: {'; '.join(error_msgs)}")
        stderr_detail = proc.stderr.strip() or f"Exited with status code {proc.returncode}."
        raise ScannerError(f"Semgrep scan failed: {stderr_detail}")

    if payload is None:
        stderr_detail = proc.stderr.strip() or "Semgrep did not return valid JSON output."
        raise ScannerError(f"Unable to parse Semgrep JSON output: {stderr_detail}")

    raw_results = payload.get("results", [])
    findings: list[Finding] = []
    for item in raw_results:
        if not isinstance(item, dict):
            continue

        raw_file = item.get("path")
        file_path = Path(raw_file).resolve() if raw_file else target
        if ignore_matcher.is_ignored(file_path, is_dir=False):
            continue
        start_info = item.get("start") or {}
        line_num = start_info.get("line")
        line_int = int(line_num) if isinstance(line_num, int) else None

        extra = item.get("extra") or {}
        raw_sev = str(extra.get("severity", "INFO")).upper()
        severity = _SEMGREP_SEVERITY_MAP.get(raw_sev, "Low")
        message = str(extra.get("message") or "Potential security issue detected.").strip()
        rule_id = str(item.get("check_id") or "semgrep.unknown-rule")

        snippet = _extract_code_snippet(file_path, line_int, context_lines=10)
        findings.append(
            Finding(
                source="semgrep",
                rule_id=rule_id,
                severity=severity,
                message=message,
                location=str(file_path),
                line=line_int,
                snippet=snippet,
                metadata={
                    "end_line": (item.get("end") or {}).get("line"),
                    "cwe": (extra.get("metadata") or {}).get("cwe"),
                    "owasp": (extra.get("metadata") or {}).get("owasp"),
                },
            )
        )

    return findings


def _sanitize_set_cookie_header(raw_cookie: str) -> str:
    """Redact cookie value while preserving name and security attributes for safe reporting."""
    parts = [segment.strip() for segment in raw_cookie.split(";") if segment.strip()]
    if not parts:
        return ""
    name_value = parts[0]
    if "=" in name_value:
        cookie_name, _ = name_value.split("=", 1)
        redacted_head = f"{cookie_name.strip()}=[REDACTED]"
    else:
        redacted_head = name_value
    return "; ".join([redacted_head, *parts[1:]])


def _check_cookies(headers: httpx.Headers, final_url: str) -> list[Finding]:
    """Inspect Set-Cookie headers passively for missing HttpOnly, Secure, and SameSite flags."""
    findings: list[Finding] = []
    is_https = urlparse(final_url).scheme.lower() == "https"

    for raw_cookie in headers.get_list("set-cookie"):
        segments = [seg.strip() for seg in raw_cookie.split(";") if seg.strip()]
        if not segments:
            continue

        cookie_name = segments[0].split("=", 1)[0].strip() or "<unnamed>"
        attr_tokens = [seg.lower() for seg in segments[1:]]
        attr_names = {token.split("=", 1)[0].strip() for token in attr_tokens}

        missing_flags: list[str] = []
        if "httponly" not in attr_names:
            missing_flags.append("HttpOnly")
        if "secure" not in attr_names:
            missing_flags.append("Secure")

        samesite_vals = [
            token.split("=", 1)[1].strip()
            for token in attr_tokens
            if token.startswith("samesite=") and "=" in token
        ]
        if "samesite" not in attr_names:
            missing_flags.append("SameSite")
        elif "none" in samesite_vals and "secure" not in attr_names:
            missing_flags.append("Secure (required with SameSite=None)")

        if missing_flags:
            high_risk_cookie = "HttpOnly" in missing_flags or (
                is_https and "Secure" in missing_flags
            )
            severity = "Medium" if high_risk_cookie else "Low"
            sanitized_header = _sanitize_set_cookie_header(raw_cookie)
            findings.append(
                Finding(
                    source="passive_url",
                    rule_id="passive-http.insecure-cookie",
                    severity=severity,
                    message=(
                        f"Cookie `{cookie_name}` is missing security attribute(s): "
                        f"{', '.join(missing_flags)}."
                    ),
                    location=final_url,
                    snippet=f"Set-Cookie: {sanitized_header}",
                    metadata={"cookie_name": cookie_name, "missing_flags": missing_flags},
                )
            )

    return findings


def _check_cors(headers: httpx.Headers, probe_origin: str, final_url: str) -> list[Finding]:
    """Inspect CORS response headers passively for wildcard or arbitrary-origin reflection."""
    findings: list[Finding] = []
    acao = headers.get("access-control-allow-origin")
    if acao is None:
        return findings

    acao_clean = acao.strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower() == "true"

    evidence_lines = [f"Access-Control-Allow-Origin: {acao_clean}"]
    if "access-control-allow-credentials" in headers:
        evidence_lines.append(
            f"Access-Control-Allow-Credentials: {headers.get('access-control-allow-credentials')}"
        )
    snippet = "\n".join(evidence_lines)

    if acao_clean == "*" and acac:
        findings.append(
            Finding(
                source="passive_url",
                rule_id="passive-http.permissive-cors-wildcard-credentials",
                severity="High",
                message=(
                    "Response sets wildcard `Access-Control-Allow-Origin: *` alongside "
                    "`Access-Control-Allow-Credentials: true`, indicating an unsafe CORS setup."
                ),
                location=final_url,
                snippet=snippet,
            )
        )
    elif acao_clean == "*":
        findings.append(
            Finding(
                source="passive_url",
                rule_id="passive-http.permissive-cors-wildcard",
                severity="Medium",
                message=(
                    "Overly permissive CORS header `Access-Control-Allow-Origin: *` allows any "
                    "website to read responses from this endpoint."
                ),
                location=final_url,
                snippet=snippet,
            )
        )
    elif acao_clean == probe_origin:
        severity = "High" if acac else "Medium"
        cred_note = " with `Access-Control-Allow-Credentials: true`" if acac else ""
        findings.append(
            Finding(
                source="passive_url",
                rule_id="passive-http.permissive-cors-reflected-origin",
                severity=severity,
                message=(
                    f"Server reflects arbitrary `Origin` headers (`{probe_origin}`){cred_note}, "
                    "which can expose sensitive data cross-origin."
                ),
                location=final_url,
                snippet=f"Request Origin: {probe_origin}\n{snippet}",
            )
        )
    elif acao_clean.lower() == "null":
        findings.append(
            Finding(
                source="passive_url",
                rule_id="passive-http.permissive-cors-null-origin",
                severity="Medium",
                message=(
                    "`Access-Control-Allow-Origin: null` trusts sandboxed iframes and local files, "
                    "which attackers can abuse to bypass origin checks."
                ),
                location=final_url,
                snippet=snippet,
            )
        )

    return findings


def run_passive_url_scan(url: str) -> list[Finding]:
    """Perform a read-only passive HTTP GET inspection of headers, cookies, banners, and CORS.

    Args:
        url: HTTP or HTTPS URL to inspect passively (no active attack payloads are sent).

    Returns:
        A list of normalized `Finding` instances describing defensive header/cookie/CORS issues.
    """
    cleaned_url = url.strip()
    parsed = urlparse(cleaned_url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ScannerError(
            f"Invalid URL `{url}`. Provide a full HTTP/HTTPS URL such as `http://127.0.0.1:5000`."
        )

    probe_origin = (
        "https://untrusted-audit-check.example"
        if parsed.netloc != "untrusted-audit-check.example"
        else "https://other-audit-check.example"
    )
    request_headers = {
        "User-Agent": "security-agent/0.1 (passive-defensive-audit)",
        "Origin": probe_origin,
    }

    try:
        with httpx.Client(follow_redirects=True, timeout=15.0) as client:
            response = client.get(cleaned_url, headers=request_headers)
    except httpx.TimeoutException as exc:
        raise ScannerError(f"Timed out while connecting to `{cleaned_url}`: {exc}") from exc
    except httpx.ConnectError as exc:
        raise ScannerError(f"Could not connect to `{cleaned_url}`: {exc}") from exc
    except httpx.HTTPError as exc:
        raise ScannerError(f"HTTP error while scanning `{cleaned_url}`: {exc}") from exc

    final_url = str(response.url)
    headers = response.headers
    findings: list[Finding] = []
    is_localhost = _is_localhost_url(cleaned_url) or _is_localhost_url(final_url)

    # 1. Missing defensive security headers
    for header_name, severity, msg in _REQUIRED_SECURITY_HEADERS:
        header_val = headers.get(header_name)
        if header_val is None or not header_val.strip():
            effective_severity = severity
            effective_msg = msg
            if header_name == "Strict-Transport-Security" and is_localhost:
                effective_severity = "Info"
                effective_msg = (
                    "Missing Strict-Transport-Security (HSTS) header (informational: HSTS applies "
                    "to production HTTPS only and is not applicable to localhost HTTP development)."
                )
            findings.append(
                Finding(
                    source="passive_url",
                    rule_id=f"passive-http.missing-header.{header_name.lower()}",
                    severity=effective_severity,
                    message=effective_msg,
                    location=final_url,
                    snippet=(
                        f"HTTP {response.status_code} {final_url}\nMissing header: {header_name}"
                    ),
                    metadata={
                        "header": header_name,
                        "status_code": response.status_code,
                        "localhost": is_localhost,
                    },
                )
            )
        elif header_name == "X-Content-Type-Options" and header_val.strip().lower() != "nosniff":
            findings.append(
                Finding(
                    source="passive_url",
                    rule_id="passive-http.invalid-header.x-content-type-options",
                    severity="Low",
                    message="X-Content-Type-Options should be set strictly to `nosniff`.",
                    location=final_url,
                    snippet=f"X-Content-Type-Options: {header_val}",
                    metadata={"header": header_name, "value": header_val},
                )
            )

    # 2. Insecure cookies
    findings.extend(_check_cookies(headers, final_url))

    # 3. Server / technology banner exposure
    exposed_banners: list[str] = []
    for banner_header in _BANNER_HEADERS:
        banner_value = headers.get(banner_header)
        if banner_value and banner_value.strip():
            exposed_banners.append(f"{banner_header}: {banner_value.strip()}")

    if exposed_banners:
        findings.append(
            Finding(
                source="passive_url",
                rule_id="passive-http.server-banner-exposure",
                severity="Low",
                message=(
                    "Response exposes server or framework banner header(s) that aid "
                    "technology fingerprinting."
                ),
                location=final_url,
                snippet="\n".join(exposed_banners),
                metadata={"banners": exposed_banners},
            )
        )

    # 4. Overly permissive CORS
    findings.extend(_check_cors(headers, probe_origin, final_url))

    return findings
