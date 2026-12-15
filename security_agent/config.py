"""Cross-platform user configuration and precedence resolution for LLM settings."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from dotenv import dotenv_values

DEFAULT_LLM_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
DEFAULT_LLM_MODEL = "gemini-4-hydrogen"

_PLACEHOLDER_KEYS = frozenset(
    {
        "",
        "your_gemini_api_key_here",
        "your_groq_api_key_here",
        "your_openrouter_api_key_here",
    }
)


class ConfigError(Exception):
    """Raised when configuration values are invalid or missing."""


@dataclass(frozen=True, slots=True)
class ProviderPreset:
    """Built-in OpenAI-compatible provider preset for `security-agent config`."""

    key: str
    label: str
    base_url: str
    default_model: str
    requires_api_key: bool = True


PROVIDER_PRESETS: tuple[ProviderPreset, ...] = (
    ProviderPreset(
        key="1",
        label="Google Gemini Free Tier",
        base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
        default_model="gemini-4-hydrogen",
        requires_api_key=True,
    ),
    ProviderPreset(
        key="2",
        label="Groq Free Tier",
        base_url="https://api.groq.com/openai/v1",
        default_model="llama-3.3-70b-versatile",
        requires_api_key=True,
    ),
    ProviderPreset(
        key="3",
        label="OpenRouter",
        base_url="https://openrouter.ai/api/v1",
        default_model="meta-llama/llama-3.3-70b-instruct:free",
        requires_api_key=True,
    ),
    ProviderPreset(
        key="4",
        label="Local Ollama (no real API key required)",
        base_url="http://localhost:11434/v1",
        default_model="llama3.1",
        requires_api_key=False,
    ),
    ProviderPreset(
        key="5",
        label="Custom OpenAI-compatible endpoint",
        base_url="",
        default_model="",
        requires_api_key=True,
    ),
)


@dataclass(slots=True)
class LLMConfig:
    """Resolved OpenAI-compatible LLM client settings and provenance."""

    base_url: str
    api_key: str
    model: str
    source: str = "default"
    field_sources: dict[str, str] = field(default_factory=dict)


def get_global_config_path() -> Path:
    """Return the user-level config file path (`~/.security-agent/.env`)."""
    return Path.home() / ".security-agent" / ".env"


def _safe_global_config_path() -> Path | None:
    """Resolve global config path without crashing if HOME/USERPROFILE is unset."""
    try:
        return get_global_config_path().resolve()
    except RuntimeError:
        return None


def _is_posix() -> bool:
    """Return True on POSIX operating systems."""
    return os.name != "nt"


def is_local_endpoint(base_url: str) -> bool:
    """Return True if `base_url` targets localhost/loopback (e.g., local Ollama)."""
    host = (urlparse(base_url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"}


def mask_api_key(api_key: str) -> str:
    """Return a safely masked representation of an API key for terminal display."""
    cleaned = api_key.strip()
    if not cleaned:
        return "(not set)"
    if cleaned in _PLACEHOLDER_KEYS:
        return "(placeholder - not configured)"
    if cleaned == "ollama":
        return "ollama (local)"
    if len(cleaned) <= 4:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}...****"


def _read_env_file(path: Path) -> dict[str, str]:
    """Read key-value pairs from a `.env` file without mutating `os.environ`."""
    if not path.is_file():
        return {}
    raw = dotenv_values(path)
    return {k: v.strip() for k, v in raw.items() if k and isinstance(v, str) and v.strip()}


def _resolve_setting(
    key: str,
    default: str,
    shell_env: dict[str, str],
    local_env: dict[str, str],
    local_label: str,
    global_env: dict[str, str],
    global_label: str,
) -> tuple[str, str]:
    """Resolve one setting in strict order: shell env -> local ./.env -> global .env -> default."""
    if key in shell_env and shell_env[key].strip():
        return shell_env[key].strip(), "shell environment"
    if key in local_env and local_env[key].strip():
        return local_env[key].strip(), local_label
    if key in global_env and global_env[key].strip():
        return global_env[key].strip(), global_label
    return default, "default"


def _summarize_source(field_sources: dict[str, str]) -> str:
    """Produce a concise summary label describing where active settings came from."""
    non_default = [src for src in field_sources.values() if src != "default"]
    if not non_default:
        return "defaults (no .env or environment overrides found)"
    unique = list(dict.fromkeys(non_default))
    if len(unique) == 1:
        return unique[0]
    return "mixed (" + ", ".join(f"{k}: {v}" for k, v in field_sources.items()) + ")"


def load_llm_config(
    env_path: Path | None = None,
    require_api_key: bool = True,
) -> LLMConfig:
    """Load LLM configuration in strict priority order.

    Precedence:
      1. Active shell environment variables (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`)
      2. Local `./.env` in the current working directory (or explicit `env_path` when supplied)
      3. Global `~/.security-agent/.env`
    """
    shell_env = {
        key: os.environ[key]
        for key in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL")
        if key in os.environ and os.environ[key].strip()
    }

    local_path = (
        env_path.expanduser().resolve()
        if env_path is not None
        else (Path.cwd() / ".env").resolve()
    )
    global_path = _safe_global_config_path()

    local_env = _read_env_file(local_path)
    global_env = (
        _read_env_file(global_path)
        if (global_path is not None and global_path != local_path)
        else {}
    )

    local_label = f"local ({local_path})"
    global_label = f"global ({global_path})" if global_path is not None else "global (unavailable)"

    base_url, url_src = _resolve_setting(
        "LLM_BASE_URL",
        DEFAULT_LLM_BASE_URL,
        shell_env,
        local_env,
        local_label,
        global_env,
        global_label,
    )
    model, model_src = _resolve_setting(
        "LLM_MODEL",
        DEFAULT_LLM_MODEL,
        shell_env,
        local_env,
        local_label,
        global_env,
        global_label,
    )
    api_key, key_src = _resolve_setting(
        "LLM_API_KEY",
        "",
        shell_env,
        local_env,
        local_label,
        global_env,
        global_label,
    )

    if is_local_endpoint(base_url) and (not api_key or api_key in _PLACEHOLDER_KEYS):
        api_key = "ollama"
        if key_src == "default":
            key_src = url_src
    elif require_api_key and api_key in _PLACEHOLDER_KEYS:
        raise ConfigError(
            "LLM_API_KEY is missing or still set to a placeholder. Run `security-agent config` "
            "to configure `~/.security-agent/.env`, add a local `./.env`, or pass `--no-ai`."
        )

    field_sources = {
        "LLM_BASE_URL": url_src,
        "LLM_MODEL": model_src,
        "LLM_API_KEY": key_src,
    }
    return LLMConfig(
        base_url=base_url,
        api_key=api_key,
        model=model,
        source=_summarize_source(field_sources),
        field_sources=field_sources,
    )


def _sanitize_env_value(value: str) -> str:
    """Strip CR/LF characters before writing `.env` entries."""
    return value.replace("\r", "").replace("\n", "").strip()


def save_global_config(base_url: str, api_key: str, model: str) -> Path:
    """Write LLM settings to `~/.security-agent/.env` with owner-only permissions on POSIX."""
    clean_url = _sanitize_env_value(base_url)
    clean_key = _sanitize_env_value(api_key)
    clean_model = _sanitize_env_value(model)

    parsed = urlparse(clean_url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ConfigError(f"Invalid LLM_BASE_URL `{clean_url}`. Must start with http:// or https://.")
    if not clean_model:
        raise ConfigError("LLM_MODEL cannot be empty.")
    if not clean_key:
        if is_local_endpoint(clean_url):
            clean_key = "ollama"
        else:
            raise ConfigError("LLM_API_KEY cannot be empty for remote endpoints.")

    try:
        config_path = get_global_config_path()
    except RuntimeError as exc:
        raise ConfigError(f"Unable to determine user home directory: {exc}") from exc
    config_path.parent.mkdir(parents=True, exist_ok=True)
    is_posix = _is_posix()
    if is_posix:
        os.chmod(config_path.parent, 0o700)

    content = "\n".join(
        [
            "# Managed by `security-agent config`",
            f"LLM_BASE_URL={clean_url}",
            f"LLM_API_KEY={clean_key}",
            f"LLM_MODEL={clean_model}",
            "",
        ]
    )

    if is_posix:
        fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
        finally:
            os.chmod(config_path, 0o600)
    else:
        config_path.write_text(content, encoding="utf-8")

    return config_path
