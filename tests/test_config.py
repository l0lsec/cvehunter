"""Tests for env-driven LLM endpoint/model overrides in config."""

from __future__ import annotations

from cvehunter.config import ModelConfig, ModelTier, Settings, apply_model_name_overrides


def _models() -> dict[ModelTier, ModelConfig]:
    return {
        tier: ModelConfig(
            provider="anthropic",
            model_name=f"default-{tier.value}",
            tier=tier,
            cost_per_1m_input=1.0,
            cost_per_1m_output=5.0,
        )
        for tier in ModelTier
    }


def test_tier_model_name_override(monkeypatch):
    """<TIER>_MODEL_NAME replaces the model id for exactly that tier."""
    monkeypatch.setenv("CHEAP_MODEL_NAME", "gateway/small")
    monkeypatch.setenv("SMART_MODEL_NAME", "gateway/large")
    monkeypatch.delenv("HEAVY_MODEL_NAME", raising=False)

    models = _models()
    apply_model_name_overrides(models)

    assert models[ModelTier.CHEAP].model_name == "gateway/small"
    assert models[ModelTier.SMART].model_name == "gateway/large"
    assert models[ModelTier.HEAVY].model_name == "default-heavy"


def test_blank_override_is_ignored(monkeypatch):
    monkeypatch.setenv("CHEAP_MODEL_NAME", "   ")
    models = _models()
    apply_model_name_overrides(models)
    assert models[ModelTier.CHEAP].model_name == "default-cheap"


def test_anthropic_base_url_setting(monkeypatch):
    """ANTHROPIC_BASE_URL is exposed on Settings for gateway deployments."""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:9999")
    assert Settings().anthropic_base_url == "http://127.0.0.1:9999"


def test_anthropic_base_url_defaults_empty(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "")
    assert Settings().anthropic_base_url == ""
