"""LLM-powered false-positive filtering and structured JSON vulnerability analysis."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from security_agent.cache import (
    compute_cache_key,
    get_cached_payload,
    store_cached_payload,
)
from security_agent.config import ConfigError, LLMConfig, load_llm_config
from security_agent.models import AuditReport, LLMAnalysisPayload
from security_agent.scanner import Finding


class AnalyzerError(Exception):
    """Raised when LLM configuration, connectivity, or structured output parsing fails."""


# Patterns for obvious API keys, tokens, and private keys to redact before cloud LLM calls.
_TOKEN_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_GOOGLE_API_KEY]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        re.compile(r"\bsk[-_](?:live|test|proj|or-v1|ant-api\d*)?[-_A-Za-z0-9]{12,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        re.compile(r"\b(?:pk_live|pk_test|rk_live|rk_test|gsk|hf)_[A-Za-z0-9_-]{12,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(r"\b(Bearer\s+)[A-Za-z0-9\-._~+/=]{12,}\b", re.IGNORECASE),
        r"\1[REDACTED_TOKEN]",
    ),
)

_GENERIC_SECRET_ASSIGNMENT_RE = re.compile(
    r"""(?i)(\b[a-z0-9_]*(?:api_?key|secret(?:_?key)?|access_?token|auth_?token|client_?secret|private_?key|password|passwd|pwd|token)[a-z0-9_]*\s*[:=]\s*)(["'])([^"'\r\n]{6,})\2"""
)

_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\r?\n([\s\S]*?)\r?\n```\s*$", re.IGNORECASE)

_SCHEMA_JSON = json.dumps(LLMAnalysisPayload.model_json_schema(), indent=2)

_SYSTEM_PROMPT = f"""You are a senior application security engineer performing a defensive \
code and configuration audit.

You will receive normalized findings from either static analysis (Semgrep) or passive HTTP \
response inspection, along with surrounding source code or HTTP header evidence.

Your tasks:
1. Discard obvious false positives (for example: out-of-context framework rules like Django rules \
on a Flask app, or safe test fixtures) and record each dropped finding in \
`filtered_false_positives`.
2. Deduplicate overlapping rules targeting the exact same vulnerability into a single \
`ConfirmedFinding` entry with all applicable `rule_ids` listed.
3. Rank all confirmed issues strictly from highest to lowest severity using: `Critical`, \
`High`, `Medium`, `Low`, or `Info`. Preserve `Info` for informational findings such as missing \
HSTS on localhost HTTP.
4. For every confirmed issue:
   - Provide `id` (e.g. `"F-1"`), concise `title`, `severity`, `location`, `rule_ids`, \
`root_cause`, and `exact_fix`.
   - For source code findings, populate `file_path`, `start_line`, and `end_line` when known; \
for passive URL findings, set `file_path`, `start_line`, and `end_line` to `null`.
   - Note: Redacted literals appear as `[REDACTED_...]`; treat them as hardcoded credential \
exposures without inventing fake values.
   - Optional `patch` (`file_path`, `original_code`, `replacement_code`): Populate `patch` ONLY \
when a localized, minimal, reversible replacement within the provided snippet cleanly fixes the \
vulnerability while preserving existing code style, indentation, imports, and function signatures \
without unrelated refactoring. `original_code` must be an exact verbatim substring copied from \
the provided snippet (without line numbers or `>` markers). Set `patch` to `null` for passive \
URL findings, dependency upgrades, architectural changes, multi-location edits, or hardcoded \
secret rotation where `[REDACTED_...]` appears.
5. Whenever multiple findings require overlapping code or configuration changes in the same file \
or hook (for example, multiple Flask `@app.after_request` security headers or multiple Nginx \
`add_header` directives), combine them into one cohesive `ConsolidatedFix` object in \
`consolidated_fixes` (setting `language`, e.g. `"python"` or `"nginx"`), instead of emitting \
colliding duplicate functions across individual findings. Reference the consolidated fix briefly \
in each individual finding's `exact_fix`.

Output requirements:
Return ONLY a single valid JSON object matching this exact Pydantic JSON Schema \
(`LLMAnalysisPayload`) with NO extra keys and NO surrounding commentary:
```json
{_SCHEMA_JSON}
```
"""


def redact_secrets(text: str) -> str:
    """Redact obvious API keys, tokens, and hardcoded secret literals from text."""
    if not text:
        return text

    sanitized = text
    for pattern, replacement in _TOKEN_REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)

    def _redact_assignment(match: re.Match[str]) -> str:
        prefix, quote, value = match.group(1), match.group(2), match.group(3)
        if value.startswith("[REDACTED"):
            return match.group(0)
        return f"{prefix}{quote}[REDACTED_SECRET]{quote}"

    sanitized = _GENERIC_SECRET_ASSIGNMENT_RE.sub(_redact_assignment, sanitized)
    return sanitized


def _serialize_findings_for_llm(findings: list[Finding]) -> str:
    """Convert normalized findings into sanitized JSON for LLM triage."""
    payload: list[dict[str, Any]] = []
    for idx, finding in enumerate(findings, start=1):
        payload.append(
            {
                "id": idx,
                "source": finding.source,
                "rule_id": finding.rule_id,
                "initial_severity": finding.severity,
                "location": finding.location,
                "line": finding.line,
                "end_line": finding.metadata.get("end_line"),
                "message": redact_secrets(finding.message),
                "evidence_or_snippet": redact_secrets(finding.snippet),
                "metadata": finding.metadata,
            }
        )
    return json.dumps(payload, indent=2)


def _strip_json_wrapping(raw_text: str) -> str:
    """Strip Markdown code fences and surrounding prose around a JSON object if present."""
    cleaned = raw_text.strip()
    fence_match = _CODE_FENCE_RE.match(cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    if not cleaned.startswith("{"):
        start_idx = cleaned.find("{")
        end_idx = cleaned.rfind("}")
        if start_idx != -1 and end_idx > start_idx:
            cleaned = cleaned[start_idx : end_idx + 1]
    return cleaned


def _parse_llm_payload(raw_text: str) -> LLMAnalysisPayload:
    """Parse and validate LLM text output into `LLMAnalysisPayload`."""
    json_candidate = _strip_json_wrapping(raw_text)
    if not json_candidate:
        raise ValueError("Empty response content from LLM.")
    return LLMAnalysisPayload.model_validate_json(json_candidate)


def _request_completion(
    client: Any,
    config: LLMConfig,
    messages: list[dict[str, str]],
    openai_errors: tuple[type[Exception], ...],
) -> str:
    """Call chat completions in JSON mode, falling back if `response_format` is unsupported."""
    rate_limit_cls, auth_cls, conn_cls, timeout_cls, status_cls, base_err_cls = openai_errors

    def _invoke(use_json_mode: bool) -> Any:
        kwargs: dict[str, Any] = {
            "model": config.model,
            "temperature": 0.1,
            "messages": messages,
        }
        if use_json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        return client.chat.completions.create(**kwargs)

    try:
        try:
            response = _invoke(use_json_mode=True)
        except TypeError:
            response = _invoke(use_json_mode=False)
        except status_cls as exc:
            status_code = getattr(exc, "status_code", None)
            err_msg = str(getattr(exc, "message", exc)).lower()
            if status_code in {400, 422} and (
                "response_format" in err_msg or "json_object" in err_msg
            ):
                response = _invoke(use_json_mode=False)
            else:
                raise
    except rate_limit_cls as exc:
        raise AnalyzerError(
            "LLM provider returned HTTP 429 (rate limit exceeded). Please retry shortly or switch "
            "`LLM_MODEL` in `.env` to `gemini-3.5-flash-lite` (or use local Ollama)."
        ) from exc
    except auth_cls as exc:
        raise AnalyzerError(
            "LLM authentication failed. Verify `LLM_API_KEY` and `LLM_BASE_URL` in `.env`."
        ) from exc
    except (conn_cls, timeout_cls) as exc:
        raise AnalyzerError(
            f"Could not reach LLM endpoint `{config.base_url}`. Check your internet connection or "
            "ensure local Ollama is running (`ollama serve`)."
        ) from exc
    except status_cls as exc:
        status_code = getattr(exc, "status_code", "unknown")
        if status_code == 429:
            raise AnalyzerError(
                "LLM provider returned HTTP 429 (rate limit exceeded). Please retry shortly or "
                "switch `LLM_MODEL` in `.env` to `gemini-3.5-flash-lite` (or use local Ollama)."
            ) from exc
        raise AnalyzerError(
            f"LLM API returned HTTP {status_code}: {getattr(exc, 'message', exc)}"
        ) from exc
    except base_err_cls as exc:
        raise AnalyzerError(f"LLM analysis failed: {exc}") from exc

    content = ""
    if getattr(response, "choices", None):
        content = (response.choices[0].message.content or "").strip()
    if not content:
        raise AnalyzerError("LLM returned an empty response; no report could be generated.")
    return content


def analyze_findings(
    findings: list[Finding],
    target: str,
    scan_type: str,
    env_path: Path | None = None,
    use_cache: bool = True,
    cache_db_path: Path | None = None,
) -> AuditReport:
    """Filter false positives, validate structured JSON (with 1 retry), and build `AuditReport`.

    Args:
        findings: Normalized findings returned by `scanner.py` or `deps.py`.
        target: File path, directory, or URL that was scanned.
        scan_type: Label describing the scan mode (e.g. `code`, `passive-url`, or `deps`).
        env_path: Optional path to a `.env` file.
        use_cache: When True, reuse a matching cached LLM triage result from SQLite.
        cache_db_path: Optional override path for the SQLite cache database.

    Returns:
        Validated `AuditReport` combining deterministic metadata and LLM analysis.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    if not findings:
        return AuditReport(
            target=target,
            scan_type=scan_type,
            model="none (no findings)",
            generated_at=timestamp,
            raw_finding_count=0,
            summary=(
                "No security issues were flagged by the automated scanner. "
                "Nothing to remediate."
            ),
        )

    try:
        config = load_llm_config(env_path=env_path, require_api_key=True)
    except ConfigError as exc:
        raise AnalyzerError(str(exc)) from exc

    sanitized_findings_json = _serialize_findings_for_llm(findings)
    cache_key = compute_cache_key(sanitized_findings_json, config.model, scan_type=scan_type)

    if use_cache:
        cached_payload = get_cached_payload(cache_key, db_path=cache_db_path)
        if cached_payload is not None:
            return AuditReport(
                target=target,
                scan_type=scan_type,
                model=config.model,
                generated_at=timestamp,
                raw_finding_count=len(findings),
                cached=True,
                summary=cached_payload.summary,
                confirmed_findings=cached_payload.confirmed_findings,
                consolidated_fixes=cached_payload.consolidated_fixes,
                filtered_false_positives=cached_payload.filtered_false_positives,
            )

    try:
        from openai import (
            APIConnectionError,
            APIStatusError,
            APITimeoutError,
            AuthenticationError,
            OpenAI,
            OpenAIError,
            RateLimitError,
        )
    except ImportError as exc:
        raise AnalyzerError(
            "The `openai` package is not installed. Run `pip install -r requirements.txt` "
            "or `pip install openai` to enable AI analysis."
        ) from exc

    user_prompt = (
        f"Audit Target: `{target}`\n"
        f"Scan Type: `{scan_type}`\n"
        f"Raw Finding Count: {len(findings)}\n\n"
        "Analyze the following scanner findings and return a single valid JSON object matching "
        "`LLMAnalysisPayload`:\n\n"
        f"```json\n{sanitized_findings_json}\n```"
    )

    client = OpenAI(base_url=config.base_url, api_key=config.api_key, timeout=60.0)
    openai_errors = (
        RateLimitError,
        AuthenticationError,
        APIConnectionError,
        APITimeoutError,
        APIStatusError,
        OpenAIError,
    )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    raw_output = _request_completion(client, config, messages, openai_errors)
    try:
        llm_payload = _parse_llm_payload(raw_output)
    except (ValidationError, json.JSONDecodeError, ValueError) as first_err:
        retry_messages = [
            *messages,
            {"role": "assistant", "content": raw_output},
            {
                "role": "user",
                "content": (
                    "Your response failed JSON / Pydantic schema validation with this error:\n"
                    f"{first_err}\n\n"
                    "Return ONLY a strictly valid JSON object matching `LLMAnalysisPayload` "
                    "(with no extra fields and no markdown commentary)."
                ),
            },
        ]
        retry_output = _request_completion(client, config, retry_messages, openai_errors)
        try:
            llm_payload = _parse_llm_payload(retry_output)
        except (ValidationError, json.JSONDecodeError, ValueError) as second_err:
            raise AnalyzerError(
                f"LLM failed to return valid structured JSON after retry: {second_err}"
            ) from second_err

    store_cached_payload(cache_key, config.model, llm_payload, db_path=cache_db_path)

    return AuditReport(
        target=target,
        scan_type=scan_type,
        model=config.model,
        generated_at=timestamp,
        raw_finding_count=len(findings),
        cached=False,
        summary=llm_payload.summary,
        confirmed_findings=llm_payload.confirmed_findings,
        consolidated_fixes=llm_payload.consolidated_fixes,
        filtered_false_positives=llm_payload.filtered_false_positives,
    )
