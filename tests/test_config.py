"""Offline tests for cross-folder configuration precedence, masking, and CLI wizard."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from security_agent import analyzer, cli, config


def test_mask_api_key_never_exposes_secrets() -> None:
    assert config.mask_api_key("") == "(not set)"
    assert config.mask_api_key("your_gemini_api_key_here") == "(placeholder - not configured)"
    assert config.mask_api_key("ollama") == "ollama (local)"
    assert config.mask_api_key("AIzaSyFakeTestKey12345") == "AIza...****"
    assert "FakeTestKey" not in config.mask_api_key("AIzaSyFakeTestKey12345")


def test_strict_config_precedence(
    isolate_user_env: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    global_cfg_dir = isolate_user_env / ".security-agent"
    global_cfg_dir.mkdir(parents=True, exist_ok=True)
    (global_cfg_dir / ".env").write_text(
        "\n".join(
            [
                "LLM_BASE_URL=https://global.example/v1",
                "LLM_API_KEY=glob_secret_12345",
                "LLM_MODEL=global-model",
            ]
        ),
        encoding="utf-8",
    )

    work_dir = Path.cwd()
    # (c) Global config only
    cfg_global = config.load_llm_config()
    assert cfg_global.base_url == "https://global.example/v1"
    assert cfg_global.api_key == "glob_secret_12345"
    assert cfg_global.model == "global-model"
    assert "global" in cfg_global.source

    # (b) Local ./.env overrides global
    (work_dir / ".env").write_text(
        "LLM_API_KEY=locl_secret_67890\nLLM_MODEL=local-model\n",
        encoding="utf-8",
    )
    cfg_local = config.load_llm_config()
    assert cfg_local.base_url == "https://global.example/v1"
    assert cfg_local.api_key == "locl_secret_67890"
    assert cfg_local.model == "local-model"
    assert "local" in cfg_local.field_sources["LLM_API_KEY"]

    # (a) Shell environment overrides both local and global
    monkeypatch.setenv("LLM_BASE_URL", "https://shell.example/v1")
    monkeypatch.setenv("LLM_API_KEY", "shel_secret_abcde")
    monkeypatch.setenv("LLM_MODEL", "shell-model")

    cfg_shell = config.load_llm_config()
    assert cfg_shell.base_url == "https://shell.example/v1"
    assert cfg_shell.api_key == "shel_secret_abcde"
    assert cfg_shell.model == "shell-model"
    assert cfg_shell.source == "shell environment"

    # Missing HOME resilience during reads
    other_dir = tmp_path / "no_home_cwd"
    other_dir.mkdir()
    monkeypatch.chdir(other_dir)
    monkeypatch.setattr(Path, "home", lambda: (_ for _ in ()).throw(RuntimeError("no home")))
    cfg_no_home = config.load_llm_config(require_api_key=False)
    assert cfg_no_home.base_url == "https://shell.example/v1"


def test_config_wizard_and_show_across_directories(
    isolate_user_env: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()
    other_dir = tmp_path / "elsewhere"
    other_dir.mkdir()
    monkeypatch.chdir(other_dir)

    # Preset 1: Google Gemini Free Tier
    res = runner.invoke(cli.app, ["config"], input="1\n\nAIzaSyWizardSecret987654\n")
    assert res.exit_code == 0, res.output
    assert "AIzaSyWizardSecret987654" not in res.output
    assert "AIza...****" in res.output

    saved_file = isolate_user_env / ".security-agent" / ".env"
    assert saved_file.is_file()
    saved_text = saved_file.read_text(encoding="utf-8")
    assert "LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/" in saved_text
    assert "LLM_MODEL=gemini-4-hydrogen" in saved_text
    assert "LLM_API_KEY=AIzaSyWizardSecret987654" in saved_text

    # --show from separate directory with no ./.env
    res_show = runner.invoke(cli.app, ["config", "--show"])
    assert res_show.exit_code == 0, res_show.output
    assert "AIzaSyWizardSecret987654" not in res_show.output
    assert "AIza...****" in res_show.output
    assert "gemini-4-hydrogen" in res_show.output
    assert "global" in res_show.output

    # Preset 4: Local Ollama
    res_ollama = runner.invoke(cli.app, ["config"], input="4\n\n\n")
    assert res_ollama.exit_code == 0, res_ollama.output
    assert "http://localhost:11434/v1" in saved_file.read_text(encoding="utf-8")

    # Preset 5: Custom endpoint
    res_custom = runner.invoke(
        cli.app,
        ["config"],
        input="5\nhttps://custom.api.local/v1\ncustom-coder\ncust_secret_123456\n",
    )
    assert res_custom.exit_code == 0, res_custom.output
    assert "cust_secret_123456" not in res_custom.output
    assert "cust...****" in res_custom.output


def test_posix_chmod_called_when_saving_config(
    isolate_user_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chmod_calls: list[tuple[Path, int]] = []
    orig_chmod = os.chmod

    def spy_chmod(path: os.PathLike[str] | str, mode: int) -> None:
        chmod_calls.append((Path(path), mode))
        if os.name != "nt":
            orig_chmod(path, mode)

    monkeypatch.setattr(config.os, "chmod", spy_chmod)

    if os.name == "nt":
        monkeypatch.setattr(config, "_is_posix", lambda: True)
        orig_open = os.open

        def fake_open(path: os.PathLike[str] | str, flags: int, mode: int = 0o777) -> int:
            return orig_open(path, flags, mode)

        monkeypatch.setattr(config.os, "open", fake_open)

    saved = config.save_global_config(
        "https://api.example.com/v1",
        "key_123456",
        "demo-model",
    )
    assert saved.is_file()
    assert saved.parent == isolate_user_env / ".security-agent"
    assert any(path == saved and mode == 0o600 for path, mode in chmod_calls)
    if os.name != "nt":
        assert (saved.stat().st_mode & 0o777) == 0o600


def test_analyzer_uses_config_module() -> None:
    assert analyzer.load_llm_config is config.load_llm_config
