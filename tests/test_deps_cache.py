"""Offline tests for OSV dependency scanning and SQLite LLM cache."""

from __future__ import annotations

import json
import sqlite3
import sys
import types
from pathlib import Path

import httpx
import pytest

from security_agent import analyzer, cache, deps, scanner


def test_manifest_discovery_prunes_ignored_dirs_and_parses_specs(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / ".git").mkdir(parents=True)
    (root / ".venv" / "lib").mkdir(parents=True)
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / "ignored_dir").mkdir(parents=True)
    (root / "app").mkdir(parents=True)

    (root / ".venv" / "lib" / "requirements.txt").write_text("Flask==0.12.2\n", encoding="utf-8")
    (root / "node_modules" / "pkg" / "package-lock.json").write_text("{}", encoding="utf-8")
    (root / ".git" / "requirements.txt").write_text("Flask==0.12.2\n", encoding="utf-8")
    (root / "ignored_dir" / "requirements.txt").write_text("Flask==0.12.2\n", encoding="utf-8")
    (root / "app" / "requirements.txt").write_text(
        "# comment\n"
        "\n"
        "Flask[async,dotenv]==0.12.2 --hash=sha256:abc ; python_version >= '3.8' # inline\n"
        "requests==2.19.1\n"
        "unpinned-lib>=2.0\n"
        "-r base.txt\n",
        encoding="utf-8",
    )
    (root / "app" / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "demo-web",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo-web", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.15"},
                },
            }
        ),
        encoding="utf-8",
    )
    (root / ".auditignore").write_text("ignored_dir/\n", encoding="utf-8")

    manifests = deps.discover_dependency_manifests(root)
    assert [m.resolve() for m in manifests] == [
        (root / "app" / "package-lock.json").resolve(),
        (root / "app" / "requirements.txt").resolve(),
    ]

    req_specs = deps._parse_requirements_txt(root / "app" / "requirements.txt")
    assert [(s.name, s.version, s.line) for s in req_specs] == [
        ("flask", "0.12.2", 3),
        ("requests", "2.19.1", 4),
    ]

    npm_specs = deps._parse_package_lock_json(root / "app" / "package-lock.json")
    assert [(s.name, s.version) for s in npm_specs] == [("lodash", "4.17.15")]


def test_cvss_v3_mapping_and_mocked_osv_deduplication(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert (
        deps._extract_severity_from_osv(
            {
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    }
                ]
            }
        )
        == "Critical"
    )
    assert (
        deps._extract_severity_from_osv(
            {
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    }
                ]
            }
        )
        == "Medium"
    )

    req_file = tmp_path / "requirements.txt"
    req_file.write_text("Flask==0.12.2\n", encoding="utf-8")

    def mock_osv(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            return httpx.Response(
                200,
                json={"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "PYSEC-1"}]}]},
            )
        if request.url.path == "/v1/vulns/GHSA-1":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-1",
                    "aliases": ["CVE-2018-1000656"],
                    "summary": "Flask JSON DoS",
                    "database_specific": {"severity": "MEDIUM"},
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "Flask"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.12.3"}]}],
                        }
                    ],
                },
            )
        if request.url.path == "/v1/vulns/PYSEC-1":
            return httpx.Response(
                200,
                json={
                    "id": "PYSEC-1",
                    "aliases": ["CVE-2018-1000656"],
                    "summary": "Flask JSON DoS",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [],
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(mock_osv)
    real_client = httpx.Client

    def patched_client(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(deps.httpx, "Client", patched_client)

    findings = deps.run_dependency_scan(str(req_file))
    # GHSA-1 and PYSEC-1 map to the same CVE and deduplicate cleanly, preserving higher severity.
    assert len(findings) == 1
    assert findings[0].rule_id == "osv.CVE-2018-1000656"
    assert findings[0].severity == "High"
    assert findings[0].line == 1
    assert "0.12.3" in findings[0].message


def test_sqlite_cache_versioning_corruption_and_hit_miss(
    isolate_user_env: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert cache.CACHE_SCHEMA_VERSION == "2"

    k_code = cache.compute_cache_key("[]", "gemini-4-hydrogen", scan_type="code")
    k_deps = cache.compute_cache_key("[]", "gemini-4-hydrogen", scan_type="deps")
    k_old = cache.compute_cache_key("[]", "gemini-4-hydrogen", scan_type="code", schema_version="1")
    assert len({k_code, k_deps, k_old}) == 3

    # Corrupt row purge test
    db_file = isolate_user_env / ".security-agent" / "cache.db"
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_file))
    conn.execute(cache._CREATE_TABLE_SQL)
    conn.execute(
        "INSERT INTO llm_cache (cache_key, model, payload_json, created_at) VALUES (?, ?, ?, ?)",
        (k_code, "gemini-4-hydrogen", "{bad-json", "2026-12-14 00:00:00 UTC"),
    )
    conn.commit()
    conn.close()
    assert cache.get_cached_payload(k_code, db_path=db_file) is None
    conn_check = sqlite3.connect(str(db_file))
    count = conn_check.execute(
        "SELECT count(*) FROM llm_cache WHERE cache_key = ?",
        (k_code,),
    ).fetchone()[0]
    conn_check.close()
    assert count == 0

    # End-to-end hit / miss / --no-cache via analyze_findings
    llm_calls = 0

    class DummyErr(Exception):
        pass

    mod = types.ModuleType("openai")

    class FakeCompletions:
        def create(self, **kwargs: object) -> object:  # noqa: ARG002
            nonlocal llm_calls
            llm_calls += 1
            payload = {
                "summary": f"Call #{llm_calls}",
                "confirmed_findings": [],
                "consolidated_fixes": [],
                "filtered_false_positives": [],
            }
            return types.SimpleNamespace(
                choices=[types.SimpleNamespace(message=types.SimpleNamespace(content=json.dumps(payload)))]
            )

    class FakeChat:
        def __init__(self) -> None:
            self.completions = FakeCompletions()

    class FakeOpenAI:
        def __init__(self, **kwargs: object) -> None:  # noqa: ARG002
            self.chat = FakeChat()

    mod.OpenAI = FakeOpenAI  # type: ignore[attr-defined]
    mod.RateLimitError = DummyErr  # type: ignore[attr-defined]
    mod.AuthenticationError = DummyErr  # type: ignore[attr-defined]
    mod.APIConnectionError = DummyErr  # type: ignore[attr-defined]
    mod.APITimeoutError = DummyErr  # type: ignore[attr-defined]
    mod.APIStatusError = DummyErr  # type: ignore[attr-defined]
    mod.OpenAIError = DummyErr  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "openai", mod)

    env_file = tmp_path / ".env"
    env_file.write_text("LLM_API_KEY=test-key\nLLM_MODEL=gemini-4-hydrogen\n", encoding="utf-8")
    finding_v1 = [
        scanner.Finding(
            source="osv_deps",
            rule_id="osv.CVE-2018-1000656",
            severity="High",
            message="Flask 0.12.2 vuln",
            location="requirements.txt",
            line=1,
            snippet=">    1 | Flask==0.12.2",
        )
    ]

    r1 = analyzer.analyze_findings(
        finding_v1,
        target="requirements.txt",
        scan_type="deps",
        env_path=env_file,
        cache_db_path=db_file,
    )
    assert r1.cached is False
    assert llm_calls == 1

    r2 = analyzer.analyze_findings(
        finding_v1,
        target="requirements.txt",
        scan_type="deps",
        env_path=env_file,
        cache_db_path=db_file,
    )
    assert r2.cached is True
    assert llm_calls == 1

    r3 = analyzer.analyze_findings(
        finding_v1,
        target="requirements.txt",
        scan_type="deps",
        env_path=env_file,
        use_cache=False,
        cache_db_path=db_file,
    )
    assert r3.cached is False
    assert llm_calls == 2
