"""Shared pytest fixtures ensuring strict isolation of home, env, and cwd."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def isolate_user_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate `Path.home()`, LLM env vars, and cwd for every test."""
    fake_home = tmp_path / "home"
    work_dir = tmp_path / "work"
    fake_home.mkdir()
    work_dir.mkdir()

    monkeypatch.setattr(Path, "home", lambda: fake_home)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    for var_name in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(var_name, raising=False)
    monkeypatch.chdir(work_dir)
    return fake_home
