"""Tests for the stdlib .env loader and its integration with ${VAR} expansion."""

import safeguard.config.env as envmod
from safeguard.config.env import find_dotenv, load_dotenv, parse_dotenv
from safeguard.config.loader import load_settings


def test_parse_basic_export_quotes_and_comments():
    text = "\n".join([
        "# a comment",
        "",
        "SAFEGUARD_LLM_MODEL=my-model",
        "export SAFEGUARD_LLM_BASE_URL=https://ep.example/v1",
        'SAFEGUARD_LLM_API_KEY="sk-quoted"',
        "SINGLE='raw value'",
        "NOEQUALS",
    ])
    parsed = parse_dotenv(text)
    assert parsed["SAFEGUARD_LLM_MODEL"] == "my-model"
    assert parsed["SAFEGUARD_LLM_BASE_URL"] == "https://ep.example/v1"
    assert parsed["SAFEGUARD_LLM_API_KEY"] == "sk-quoted"
    assert parsed["SINGLE"] == "raw value"
    assert "NOEQUALS" not in parsed


def test_load_applies_only_unset_keys(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("FOO_NEW=fromfile\nFOO_SET=fromfile\n", encoding="utf-8")
    monkeypatch.setenv("FOO_SET", "fromenv")   # real env must win
    monkeypatch.delenv("FOO_NEW", raising=False)

    applied = load_dotenv(env_file)
    assert applied == {"FOO_NEW": "fromfile"}          # only the unset key applied
    import os
    assert os.environ["FOO_NEW"] == "fromfile"
    assert os.environ["FOO_SET"] == "fromenv"          # unchanged


def test_override_true_replaces(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text("BAR=fromfile\n", encoding="utf-8")
    monkeypatch.setenv("BAR", "fromenv")
    load_dotenv(env_file, override=True)
    import os
    assert os.environ["BAR"] == "fromfile"


def test_find_dotenv_honours_explicit_override(tmp_path, monkeypatch):
    target = tmp_path / "custom.env"
    target.write_text("X=1\n", encoding="utf-8")
    monkeypatch.setenv("SAFEGUARD_DOTENV", str(target))
    assert find_dotenv() == target


def test_settings_expansion_reads_dotenv(tmp_path, monkeypatch):
    """load_settings() should resolve ${SAFEGUARD_LLM_*} from a .env file."""
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "SAFEGUARD_LLM_BASE_URL=https://new-endpoint/v1\n"
        "SAFEGUARD_LLM_MODEL=new-model\n"
        "SAFEGUARD_LLM_API_KEY=sk-test\n", encoding="utf-8")
    settings_yaml = tmp_path / "settings.yaml"
    settings_yaml.write_text(
        "llm:\n"
        '  model: "${SAFEGUARD_LLM_MODEL:-qwen3-32b}"\n'
        '  base_url: "${SAFEGUARD_LLM_BASE_URL}"\n'
        '  api_key_env: "SAFEGUARD_LLM_API_KEY"\n', encoding="utf-8")

    # Point the auto-loader at our temp .env and let it run again this call.
    monkeypatch.setenv("SAFEGUARD_DOTENV", str(dotenv))
    for k in ("SAFEGUARD_LLM_BASE_URL", "SAFEGUARD_LLM_MODEL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(envmod, "_auto_loaded", False)

    settings = load_settings(settings_yaml)
    assert settings.llm_base_url == "https://new-endpoint/v1"
    assert settings.llm_model == "new-model"
