"""Offline tests for passive HTTP header, cookie, banner, and CORS inspection."""

from __future__ import annotations

import httpx
import pytest

from security_agent import scanner


def _install_mock_transport(monkeypatch: pytest.MonkeyPatch, handler: object) -> None:
    transport = httpx.MockTransport(handler)  # type: ignore[arg-type]
    real_client = httpx.Client

    def client_with_mock(*args: object, **kwargs: object) -> httpx.Client:
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(scanner.httpx, "Client", client_with_mock)


def test_passive_url_headers_cookies_banner_and_cors(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/reflected-cors":
            origin = request.headers.get("origin", "")
            headers = [("Content-Type", "text/plain")]
            if origin:
                headers.append(("Access-Control-Allow-Origin", origin))
                headers.append(("Access-Control-Allow-Credentials", "true"))
            return httpx.Response(200, headers=headers, text="ok")

        if request.url.path == "/null-cors":
            return httpx.Response(
                200,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Access-Control-Allow-Origin", "null"),
                    ("X-Content-Type-Options", "invalid-val"),
                ],
                text="ok",
            )

        headers = [
            ("Server", "DemoServer/1.2"),
            ("Set-Cookie", "session_id=supersecretvalue123; Path=/"),
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Content-Type", "text/html"),
        ]
        return httpx.Response(200, headers=headers, text="<html><body>hello</body></html>")

    _install_mock_transport(monkeypatch, handler)

    findings = scanner.run_passive_url_scan("https://app.example.com/")
    rule_ids = {f.rule_id for f in findings}
    assert "passive-http.missing-header.content-security-policy" in rule_ids
    assert "passive-http.missing-header.strict-transport-security" in rule_ids
    assert "passive-http.missing-header.x-content-type-options" in rule_ids
    assert "passive-http.missing-header.referrer-policy" in rule_ids
    assert "passive-http.insecure-cookie" in rule_ids
    assert "passive-http.server-banner-exposure" in rule_ids
    assert "passive-http.permissive-cors-wildcard-credentials" in rule_ids

    prod_hsts = next(
        f for f in findings if f.rule_id == "passive-http.missing-header.strict-transport-security"
    )
    assert prod_hsts.severity == "Medium"

    cookie_finding = next(f for f in findings if f.rule_id == "passive-http.insecure-cookie")
    assert "supersecretvalue123" not in cookie_finding.snippet
    assert "session_id=[REDACTED]" in cookie_finding.snippet

    reflected_findings = scanner.run_passive_url_scan("https://app.example.com/reflected-cors")
    assert any(
        f.rule_id == "passive-http.permissive-cors-reflected-origin" and f.severity == "High"
        for f in reflected_findings
    )

    null_findings = scanner.run_passive_url_scan("https://app.example.com/null-cors")
    null_rules = {f.rule_id for f in null_findings}
    assert "passive-http.permissive-cors-null-origin" in null_rules
    assert "passive-http.invalid-header.x-content-type-options" in null_rules


def test_localhost_hsts_downgraded_to_info(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_mock_transport(
        monkeypatch,
        lambda req: httpx.Response(200, headers=[("Content-Type", "text/html")], text="ok"),
    )

    for local_url in ("http://127.0.0.1:5000/", "http://localhost:8000/"):
        findings = scanner.run_passive_url_scan(local_url)
        hsts = next(
            f
            for f in findings
            if f.rule_id == "passive-http.missing-header.strict-transport-security"
        )
        assert hsts.severity == "Info"
        assert "production https" in hsts.message.lower()


def test_invalid_url_raises_scanner_error() -> None:
    with pytest.raises(scanner.ScannerError, match="Invalid URL"):
        scanner.run_passive_url_scan("not-a-valid-url")
