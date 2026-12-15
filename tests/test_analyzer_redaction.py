"""Offline tests for secret redaction, LLM JSON parsing, retries, and error handling."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from security_agent import analyzer, scanner


def test_redact_secrets_covers_tokens_keys_and_assignments() -> None:
    sample = (
        'GOOGLE="AIzaSyD1234567890abcdef1234567890abcd"\n'
        'AWS="AKIAIOSFODNN7EXAMPLE"\n'
        'GH="ghp_abcdefghijklmnopqrstuvwxyz1234"\n'
        'STRIPE="sk_test_DEMO0000000000000000000000"\n'
        'JWT="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturevalue123"\n'
        'AUTH="Bearer abcdefghijklmnopqrstuvwxyz1234"\n'
        'DB_PASSWORD = "my-super-secret-password"\n'
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n"
    )
    redacted = analyzer.redact_secrets(sample)
    for leaked in (
        "AIzaSyD1234567890",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_abcdef",
        "sk_test_DEMO0000",
        "eyJhbGciOiJIUzI1NiJ9",
        "abcdefghijklmnopqrstuvwxyz1234",
        "my-super-secret-password",
        "MIIEpAIBAAKCAQEAtest",
    ):
        assert leaked not in redacted


def _make_fake_openai_module(
    handler: object,
) -> types.ModuleType:
    mod = types.ModuleType("openai")

    class FakeRateLimitError(Exception):
        pass

    class FakeAuthError(Exception):
        pass

    class FakeConnError(Exception):
        pass

    class FakeTimeoutError(Exception):
        pass

    class FakeAPIStatusError(Exception):
        def __init__(self, status_code: int, message: str) -> None:
            super().__init__(message)
            self.status_code = status_code
            self.message = message

    class FakeOpenAIError(Exception):
        pass

    class FakeCompletions:
        def create(self, **kwargs: object) -> object:
            return handler(kwargs, FakeRateLimitError, FakeAPIStatusError)  # type: ignore[operator]

    class FakeChat:
        def __init__(self) -> None:
            self.completions = FakeCompletions()

    class FakeOpenAI:
        def __init__(self, **kwargs: object) -> None:  # noqa: ARG002
            self.chat = FakeChat()

    mod.OpenAI = FakeOpenAI  # type: ignore[attr-defined]
    mod.RateLimitError = FakeRateLimitError  # type: ignore[attr-defined]
    mod.AuthenticationError = FakeAuthError  # type: ignore[attr-defined]
    mod.APIConnectionError = FakeConnError  # type: ignore[attr-defined]
    mod.APITimeoutError = FakeTimeoutError  # type: ignore[attr-defined]
    mod.APIStatusError = FakeAPIStatusError  # type: ignore[attr-defined]
    mod.OpenAIError = FakeOpenAIError  # type: ignore[attr-defined]
    return mod


def test_analyze_findings_zero_findings_shortcut() -> None:
    report = analyzer.analyze_findings([], target="demo_vuln/app.py", scan_type="code")
    assert report.raw_finding_count == 0
    assert "No security issues" in report.summary


def test_analyze_findings_redacts_secrets_and_retries_invalid_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("LLM_API_KEY=dummy-test-key\nLLM_MODEL=custom-model\n", encoding="utf-8")
    db_file = tmp_path / "cache.db"

    calls: list[dict[str, object]] = []
    valid_payload = {
        "summary": "Found 1 real issue.",
        "confirmed_findings": [
            {
                "id": "F-1",
                "title": "Hardcoded Stripe API key",
                "severity": "HIGH",
                "location": "demo_vuln/app.py:16",
                "rule_ids": ["generic.secrets.security.detected-stripe-api-key"],
                "root_cause": "Hardcoded [REDACTED_API_KEY].",
                "exact_fix": "Load from os.environ.",
                "file_path": "demo_vuln/app.py",
                "start_line": 16,
                "end_line": 16,
            }
        ],
        "consolidated_fixes": [],
        "filtered_false_positives": [],
    }

    def handler(
        kwargs: dict[str, object],
        _rl: type[Exception],
        status_cls: type[Exception],
    ) -> object:
        calls.append(kwargs)
        if "response_format" in kwargs and len(calls) == 1:
            raise status_cls(400, "Unknown parameter: response_format")  # type: ignore[call-arg]
        if len(calls) <= 2:
            bad_json = (
                '```json\n{"summary": "bad", '
                '"confirmed_findings": [{"id": "1", "severity": "nope"}]}\n```'
            )
            return types.SimpleNamespace(
                choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=bad_json))]
            )
        good_json = f"```json\n{json.dumps(valid_payload)}\n```"
        return types.SimpleNamespace(
            choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=good_json))]
        )

    monkeypatch.setitem(sys.modules, "openai", _make_fake_openai_module(handler))

    fake_stripe_key = "sk_" + "live_FAKE00000000000000000000"
    finding = [
        scanner.Finding(
            source="semgrep",
            rule_id="generic.secrets.security.detected-stripe-api-key",
            severity="High",
            message="Stripe key",
            location="demo_vuln/app.py",
            line=16,
            snippet=f'DUMMY_STRIPE_API_KEY = "{fake_stripe_key}"',
        )
    ]

    report = analyzer.analyze_findings(
        finding,
        target="demo_vuln/app.py",
        scan_type="code",
        env_path=env_file,
        cache_db_path=db_file,
    )
    assert report.model == "custom-model"
    assert report.confirmed_findings[0].severity == "High"
    assert len(calls) == 3
    assert calls[0]["temperature"] == 0.1
    sent_payload = json.dumps(calls[2]["messages"])
    assert fake_stripe_key[:16] not in sent_payload
    assert "[REDACTED_API_KEY]" in sent_payload


def test_analyze_findings_rate_limit_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("LLM_API_KEY=dummy-test-key\n", encoding="utf-8")

    def handler(
        _kwargs: dict[str, object],
        rl_cls: type[Exception],
        _st: type[Exception],
    ) -> object:
        raise rl_cls("429 Too Many Requests")

    monkeypatch.setitem(sys.modules, "openai", _make_fake_openai_module(handler))

    finding = [
        scanner.Finding(
            source="semgrep",
            rule_id="demo.rule",
            severity="Medium",
            message="Demo issue",
            location="app.py",
            line=1,
            snippet="1 | pass",
        )
    ]
    with pytest.raises(analyzer.AnalyzerError, match="gemini-3.5-flash-lite"):
        analyzer.analyze_findings(
            finding,
            target="app.py",
            scan_type="code",
            env_path=env_file,
            use_cache=False,
        )
