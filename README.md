# Security Agent (`yokhesh`)

A zero-cost, defensive Python CLI security auditing tool (`yokhesh` / `security-agent`) combining **Semgrep** static analysis, **Google OSV** dependency scanning, **passive HTTP inspection**, and **OpenAI-compatible LLM triage** (Google Gemini free tier, Groq, OpenRouter, or 100% local Ollama) with deterministic Markdown, JSON, and SARIF 2.1.0 output.

---

## Scope & Privacy Notice

- **Defensive Only:** `scan-url` executes strictly read-only `GET` requests to inspect HTTP headers, cookies, banners, and CORS configuration. It never sends exploit payloads or mutating requests.
- **Cloud LLM Privacy & Redaction:** When AI triage is enabled against a cloud endpoint (such as Gemini free tier, Groq, or OpenRouter), finding messages and ~20-line code snippets are sent to that LLM API after running `redact_secrets()` (which scrubs common API keys, JWTs, bearer tokens, private keys, and hardcoded secret literals into `[REDACTED_...]`).
- **Zero-Egress / Offline Options:** Configure **Local Ollama** (`yokhesh config`, preset `4`) to keep all LLM inference local, or pass `--no-ai` to run scanners and inspect/export raw findings with zero LLM calls.

---

## Installation

### Recommended (`pip`, `pipx`, or `uv`)

```bash
pip install yokhesh
```
or globally in an isolated environment:
```bash
pipx install yokhesh
```
or with `uv`:
```bash
uv tool install yokhesh
```

*(Both `yokhesh` and `security-agent` CLI commands are installed.)*

### From Source (Editable Development Install)

```bash
git clone https://github.com/lpyokhesh-cyber/AI-Security-Agent-.git
cd AI-Security-Agent-
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate
pip install -e .
```

To also run the intentionally vulnerable local demo app (`demo_vuln/app.py`), install the optional `demo` extra:
```bash
pip install -e ".[demo]"
```

---

## Configuration

Run the interactive setup wizard once so `yokhesh` works from any directory without copying `.env` files into every repository:

```bash
yokhesh config
```

Supported presets:
1. **Google Gemini Free Tier** (`https://generativelanguage.googleapis.com/v1beta/openai/`, default `gemini-4-hydrogen`)
2. **Groq Free Tier** (`https://api.groq.com/openai/v1`)
3. **OpenRouter** (`https://openrouter.ai/api/v1`)
4. **Local Ollama** (`http://localhost:11434/v1`, no real API key required)
5. **Custom OpenAI-compatible endpoint**

Credentials are saved to `~/.security-agent/.env` (with `0600` file permissions on POSIX). Inspect the active source, base URL, model, and masked key at any time:

```bash
yokhesh config --show
```

**Resolution Precedence:**
1. Active shell environment variables (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`)
2. Local `./.env` in the current working directory
3. Global `~/.security-agent/.env`

---

## Usage Examples

### 1. Static Code Audit (`scan-code`)

Scan a project directory or file (outputs `security_report.md` by default):
```bash
yokhesh scan-code .
```

Scan only files modified in `git diff --name-only` and include dependency manifests:
```bash
yokhesh scan-code . --changed-only --include-deps
```

Export **SARIF 2.1.0** for inline diagnostics in VS Code's SARIF Viewer, or **JSON**:
```bash
yokhesh scan-code . --format sarif --output security_report.sarif
yokhesh scan-code . --format json --output security_report.json
```

Bypass the local SQLite LLM cache (`~/.security-agent/cache.db`):
```bash
yokhesh scan-code . --no-cache
```

Run raw Semgrep output without calling any LLM:
```bash
yokhesh scan-code demo_vuln/app.py --no-ai
```

### 2. Interactive Patch Mode (`--fix`)

Preview color-coded unified diffs for localized fixes, confirm `[y/n]`, validate Python syntax via `ast.parse`, and automatically re-verify with Semgrep (with rollback offered on failure):
```bash
yokhesh scan-code path/to/app.py --fix
```

### 3. Dependency Vulnerability Audit (`scan-deps`)

Parse `requirements.txt` and `package-lock.json` using Python's standard library and query Google's public OSV batch API (`api.osv.dev`):
```bash
yokhesh scan-deps .
yokhesh scan-deps requirements.txt --no-ai --format sarif --output deps.sarif
```

### 4. Passive URL Inspection (`scan-url`)

Inspect missing security headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `Referrer-Policy`), insecure cookies (`HttpOnly`, `Secure`, `SameSite`), server banners, and permissive CORS:
```bash
yokhesh scan-url http://127.0.0.1:5000 --output url_report.md
```
> When scanning `localhost` or `127.0.0.1`, missing `Strict-Transport-Security` (HSTS) is automatically reported as `Info` since HSTS applies to production HTTPS only.

### 5. Ignoring Paths (`.auditignore`)

Create `.auditignore` in your repository or scan root using gitignore-style globs (`#` comments and blank lines are skipped):
```gitignore
dist/
node_modules/
*.min.js
demo_vuln/
```

### 6. CI Exit Codes (`--fail-on`)

Pass `--fail-on` (`critical`, `high`, `medium`, `low`) on `scan-code`, `scan-deps`, or `scan-url`:
- `0`: Below threshold (or `--fail-on` omitted)
- `1`: Configuration, scanner, network, or API error
- `2`: Report generated and findings met or exceeded the threshold

```bash
yokhesh scan-code . --format sarif --fail-on high
```

---

## Contributing & Offline Testing

All unit and CLI tests run 100% offline with isolated temporary `Path.home()`, `cwd`, and environment variables:

```bash
pip install -e ".[dev,demo]"
ruff check .
pytest -v
python -m build
twine check dist/*
```

## License

[MIT](LICENSE)
