from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from ravage.model_core.providers import (
    DIRECT_CHAT_PROVIDERS,
    ModelTier,
    ProviderKind,
    TokenPrices,
    load_model_registry,
    provider_standard_token_prices,
    ready_model_routes,
    render_model_routes,
    resolve_model_routes,
    route_is_nonbillable_local,
)

if TYPE_CHECKING:
    from pathlib import Path

OPENAI_MINI_STANDARD_PRICES = (0.75, 0.075, 4.5)
GPT_5_4_HIGH_OUTPUT_TOKENS = 16_384
ANTHROPIC_STANDARD_ROUTES = (
    ("high", "claude-opus-4-7", (5.0, 0.5, 25.0)),
    ("mid", "claude-sonnet-4-6", (3.0, 0.3, 15.0)),
    ("low", "claude-haiku-4-5-20251001", (1.0, 0.1, 5.0)),
)
ABLITERATION_STANDARD_ROUTES = (
    ("high", "abliterated-model-large-v2", (5.0, 0.5, 5.0)),
    ("mid", "abliterated-model-large", (5.0, 0.5, 5.0)),
    ("low", "abliterated-model", (3.0, 0.3, 3.0)),
)
UNSUPPORTED_DIRECT_PROVIDERS: tuple[ProviderKind, ...] = (
    "azure",
    "bedrock",
    "vertex",
)
NEW_DIRECT_PROVIDER_PROFILES: tuple[
    tuple[str, ProviderKind, str, str, str, str, tuple[float, float, float]], ...
] = (
    (
        "hosted-gemini",
        "gemini",
        "mid",
        "gemini-2.5-flash",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "GOOGLE_API_KEY",
        (0.15, 0.0375, 0.60),
    ),
    (
        "hosted-openrouter",
        "openrouter",
        "mid",
        "anthropic/claude-sonnet-4-6",
        "https://openrouter.ai/api/v1",
        "OPENROUTER_API_KEY",
        (3.0, 0.3, 15.0),
    ),
    (
        "hosted-groq",
        "groq",
        "mid",
        "llama-3.3-70b-versatile",
        "https://api.groq.com/openai/v1",
        "GROQ_API_KEY",
        (0.59, 0.59, 0.79),
    ),
    (
        "hosted-together",
        "together",
        "mid",
        "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "https://api.together.xyz/v1",
        "TOGETHER_API_KEY",
        (0.88, 0.88, 0.88),
    ),
    (
        "hosted-fireworks",
        "fireworks",
        "mid",
        "accounts/fireworks/models/deepseek-v3",
        "https://api.fireworks.ai/inference/v1",
        "FIREWORKS_API_KEY",
        (0.90, 0.90, 0.90),
    ),
    (
        "hosted-mistral",
        "mistral",
        "high",
        "mistral-large-latest",
        "https://api.mistral.ai/v1",
        "MISTRAL_API_KEY",
        (2.0, 2.0, 6.0),
    ),
    (
        "hosted-deepseek",
        "deepseek",
        "mid",
        "deepseek-chat",
        "https://api.deepseek.com/v1",
        "DEEPSEEK_API_KEY",
        (0.27, 0.07, 1.10),
    ),
    (
        "hosted-xai",
        "xai",
        "mid",
        "grok-4.3",
        "https://api.x.ai/v1",
        "XAI_API_KEY",
        (1.0, 0.25, 3.0),
    ),
)


def test_local_ollama_profile_is_ready_without_api_key() -> None:
    registry = load_model_registry(env={})

    routes = resolve_model_routes(
        registry,
        profile_name="local-ollama",
        tier="mid",
        env={},
    )

    assert len(routes) == 1
    assert routes[0].ready
    assert routes[0].provider == "ollama"
    assert routes[0].model == "qwen2.5-coder:14b"
    assert routes[0].base_url == "http://localhost:11434/v1"
    assert route_is_nonbillable_local(routes[0])


def test_remote_endpoint_under_local_provider_label_requires_pricing() -> None:
    env = {"OLLAMA_BASE_URL": "https://paid-model.example/v1"}
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name="local-ollama",
        tier="mid",
        env=env,
    )[0]

    assert route.base_url == "https://paid-model.example/v1"
    assert not route_is_nonbillable_local(route)
    assert route.missing_pricing == (
        "input_cost_per_1m_tokens",
        "cached_input_cost_per_1m_tokens",
        "output_cost_per_1m_tokens",
    )
    assert not route.ready


def test_credentialed_loopback_route_requires_pricing(tmp_path: Path) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  credentialed-local:
    routes:
      mid:
        - provider: ollama
          model: private-local-model
          base_url: http://127.0.0.1:11434/v1
          api_key_env: LOCAL_MODEL_API_KEY
""".lstrip(),
        encoding="utf-8",
    )
    env = {"LOCAL_MODEL_API_KEY": "test-key"}
    registry = load_model_registry(config_path, env=env)

    route = resolve_model_routes(
        registry,
        profile_name="credentialed-local",
        tier="mid",
        env=env,
    )[0]

    assert not route_is_nonbillable_local(route)
    assert route.missing_pricing
    assert not route.ready


def test_required_credential_without_environment_variable_is_invalid(tmp_path: Path) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  invalid-local:
    routes:
      mid:
        - provider: ollama
          model: private-local-model
          base_url: http://127.0.0.1:11434/v1
          api_key_required: true
""".lstrip(),
        encoding="utf-8",
    )

    with pytest.raises(
        ValueError,
        match="api_key_env is required when api_key_required is true",
    ):
        load_model_registry(config_path, env={})


def test_hosted_openai_profile_reports_missing_key() -> None:
    registry = load_model_registry(env={})

    routes = resolve_model_routes(
        registry,
        profile_name="hosted-openai",
        tier="high",
        env={},
    )

    assert not routes[0].ready
    assert routes[0].missing_env == ("OPENAI_API_KEY",)
    assert ready_model_routes(routes) == ()


def test_hosted_openai_gpt_5_4_high_profile_is_pinned_and_accountable() -> None:
    env = {"OPENAI_API_KEY": "test-key"}
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name="hosted-openai-gpt-5.4-high",
        tier="high",
        env=env,
    )[0]

    assert route.ready
    assert route.model == "gpt-5.4-2026-03-05"
    assert route.reasoning_effort == "high"
    assert route.max_output_tokens == GPT_5_4_HIGH_OUTPUT_TOKENS
    assert (
        route.input_cost_per_1m_tokens,
        route.cached_input_cost_per_1m_tokens,
        route.output_cost_per_1m_tokens,
    ) == (2.5, 0.25, 15.0)


def test_hosted_openai_low_route_has_pinned_standard_pricing() -> None:
    env = {"OPENAI_API_KEY": "test-key"}
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name="hosted-openai",
        tier="low",
        env=env,
    )[0]

    assert route.model == "gpt-5.4-mini-2026-03-17"
    assert (
        route.input_cost_per_1m_tokens,
        route.cached_input_cost_per_1m_tokens,
        route.output_cost_per_1m_tokens,
    ) == OPENAI_MINI_STANDARD_PRICES


def test_hosted_openai_unknown_model_override_remains_unpriced() -> None:
    env = {
        "OPENAI_API_KEY": "test-key",
        "RAVAGE_OPENAI_LOW_MODEL": "custom-future-model",
    }
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name="hosted-openai",
        tier="low",
        env=env,
    )[0]

    assert route.model == "custom-future-model"
    assert route.input_cost_per_1m_tokens is None
    assert route.cached_input_cost_per_1m_tokens is None
    assert route.output_cost_per_1m_tokens is None
    assert route.missing_pricing == (
        "input_cost_per_1m_tokens",
        "cached_input_cost_per_1m_tokens",
        "output_cost_per_1m_tokens",
    )
    assert not route.ready
    assert ready_model_routes((route,)) == ()


def test_hosted_openai_known_alias_override_uses_standard_pricing() -> None:
    env = {
        "OPENAI_API_KEY": "test-key",
        "RAVAGE_OPENAI_LOW_MODEL": "gpt-5.4-mini",
    }
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name="hosted-openai",
        tier="low",
        env=env,
    )[0]

    assert (
        route.input_cost_per_1m_tokens,
        route.cached_input_cost_per_1m_tokens,
        route.output_cost_per_1m_tokens,
    ) == OPENAI_MINI_STANDARD_PRICES


@pytest.mark.parametrize(("tier", "model", "prices"), ANTHROPIC_STANDARD_ROUTES)
def test_hosted_anthropic_profile_has_pinned_accountable_pricing(
    tier: ModelTier,
    model: str,
    prices: tuple[float, float, float],
) -> None:
    env = {"ANTHROPIC_API_KEY": "sk-ant-test"}
    registry = load_model_registry(env=env)

    routes = resolve_model_routes(
        registry,
        profile_name="hosted-anthropic",
        tier=tier,
        env=env,
    )

    assert len(routes) == 1
    assert routes[0].ready
    assert routes[0].provider == "anthropic"
    assert routes[0].model == model
    assert routes[0].base_url == "https://api.anthropic.com"
    assert routes[0].api_key_env == "ANTHROPIC_API_KEY"
    assert (
        routes[0].input_cost_per_1m_tokens,
        routes[0].cached_input_cost_per_1m_tokens,
        routes[0].output_cost_per_1m_tokens,
    ) == prices


def test_hosted_anthropic_unknown_override_is_not_ready_for_paid_call() -> None:
    env = {
        "ANTHROPIC_API_KEY": "sk-ant-test",
        "RAVAGE_ANTHROPIC_LOW_MODEL": "claude-future-unknown",
    }
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name="hosted-anthropic",
        tier="low",
        env=env,
    )[0]

    assert not route.ready
    assert route.missing_env == ()
    assert route.missing_pricing


@pytest.mark.parametrize(("tier", "model", "prices"), ABLITERATION_STANDARD_ROUTES)
def test_hosted_abliteration_profile_has_accountable_pricing(
    tier: ModelTier,
    model: str,
    prices: tuple[float, float, float],
) -> None:
    env = {"ABLIT_KEY": "ak-test"}
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name="hosted-abliteration",
        tier=tier,
        env=env,
    )[0]

    assert route.ready
    assert route.provider == "abliteration"
    assert route.model == model
    assert route.base_url == "https://api.abliteration.ai/v1"
    assert route.api_key_env == "ABLIT_KEY"
    assert (
        route.input_cost_per_1m_tokens,
        route.cached_input_cost_per_1m_tokens,
        route.output_cost_per_1m_tokens,
    ) == prices


def test_hosted_abliteration_unknown_override_is_not_ready_for_paid_call() -> None:
    env = {
        "ABLIT_KEY": "ak-test",
        "RAVAGE_ABLITERATION_LOW_MODEL": "future-abliterated-model",
    }
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name="hosted-abliteration",
        tier="low",
        env=env,
    )[0]

    assert not route.ready
    assert route.missing_env == ()
    assert route.missing_pricing


def test_universal_litellm_requires_explicit_pricing_before_it_is_ready() -> None:
    registry = load_model_registry(env={})

    route = resolve_model_routes(
        registry,
        profile_name="universal-litellm",
        tier="mid",
        env={},
    )[0]

    assert route.base_url == "http://localhost:4000/v1"
    assert not route_is_nonbillable_local(route)
    assert not route.ready
    assert route.missing_pricing == (
        "input_cost_per_1m_tokens",
        "cached_input_cost_per_1m_tokens",
        "output_cost_per_1m_tokens",
    )
    lines = render_model_routes(
        registry,
        profile_name="universal-litellm",
        tier="mid",
        env={},
    )
    assert "ready=false" in lines[1]
    assert (
        "missing_pricing=input_cost_per_1m_tokens,"
        "cached_input_cost_per_1m_tokens,output_cost_per_1m_tokens"
    ) in lines[1]


def test_remote_custom_route_requires_all_explicit_prices(tmp_path: Path) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  remote:
    routes:
      mid:
        - provider: custom_openai
          model: custom-paid-model
          base_url: https://model.example/v1
          api_key_required: false
          input_cost_per_1m_tokens: 1.0
          output_cost_per_1m_tokens: 2.0
""".lstrip(),
        encoding="utf-8",
    )
    registry = load_model_registry(config_path, env={})

    route = resolve_model_routes(
        registry,
        profile_name="remote",
        tier="mid",
        env={},
    )[0]

    assert not route.ready
    assert not route_is_nonbillable_local(route)
    assert route.missing_pricing == ("cached_input_cost_per_1m_tokens",)


def test_remote_custom_route_is_ready_with_explicit_cache_aware_prices(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  remote:
    routes:
      mid:
        - provider: custom_openai
          model: custom-paid-model
          base_url: https://model.example/v1
          api_key_required: false
          input_cost_per_1m_tokens: 1.0
          cached_input_cost_per_1m_tokens: 1.0
          output_cost_per_1m_tokens: 2.0
""".lstrip(),
        encoding="utf-8",
    )
    registry = load_model_registry(config_path, env={})

    route = resolve_model_routes(
        registry,
        profile_name="remote",
        tier="mid",
        env={},
    )[0]

    assert route.ready
    assert route.missing_pricing == ()


@pytest.mark.parametrize("provider", UNSUPPORTED_DIRECT_PROVIDERS)
def test_schema_only_provider_kind_cannot_become_directly_ready(
    tmp_path: Path,
    provider: ProviderKind,
) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        f"""
profiles:
  unsupported:
    routes:
      mid:
        - provider: {provider}
          model: provider-model
          base_url: https://provider.example/v1
          api_key_required: false
          input_cost_per_1m_tokens: 1.0
          cached_input_cost_per_1m_tokens: 1.0
          output_cost_per_1m_tokens: 2.0
""".lstrip(),
        encoding="utf-8",
    )
    registry = load_model_registry(config_path, env={})

    route = resolve_model_routes(
        registry,
        profile_name="unsupported",
        tier="mid",
        env={},
    )[0]

    assert route.missing_env == ()
    assert route.missing_pricing == ()
    assert route.transport_issue == "unsupported_direct_provider"
    assert not route.ready
    lines = render_model_routes(
        registry,
        profile_name="unsupported",
        tier="mid",
        env={},
    )
    assert "transport_issue=unsupported_direct_provider" in lines[1]


@pytest.mark.parametrize(
    ("provider", "base_url", "issue"),
    [
        ("custom_openai", None, "custom_openai_base_url_required"),
        ("openai", "https://gateway.example/v1", "openai_native_base_url_required"),
        (
            "anthropic",
            "https://gateway.example",
            "anthropic_native_base_url_required",
        ),
        (
            "abliteration",
            "https://gateway.example/v1",
            "abliteration_native_base_url_required",
        ),
    ],
)
def test_direct_transport_rejects_ambiguous_gateway_configuration(
    tmp_path: Path,
    provider: ProviderKind,
    base_url: str | None,
    issue: str,
) -> None:
    base_url_line = f"          base_url: {base_url}\n" if base_url is not None else ""
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        (
            f"""
profiles:
  ambiguous:
    routes:
      mid:
        - provider: {provider}
          model: provider-model
{base_url_line}          api_key_required: false
          input_cost_per_1m_tokens: 1.0
          cached_input_cost_per_1m_tokens: 1.0
          output_cost_per_1m_tokens: 2.0
""".lstrip()
        ),
        encoding="utf-8",
    )
    registry = load_model_registry(config_path, env={})

    route = resolve_model_routes(
        registry,
        profile_name="ambiguous",
        tier="mid",
        env={},
    )[0]

    assert route.transport_issue == issue
    assert not route.ready


def test_env_templates_override_model_and_base_url(tmp_path: Path) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  local:
    default_tier: mid
    routes:
      mid:
        - provider: custom_openai
          model: ${CUSTOM_MODEL}
          base_url: ${CUSTOM_BASE_URL:http://127.0.0.1:9999/v1}
          api_key_required: false
          input_cost_per_1m_tokens: 0.0
          cached_input_cost_per_1m_tokens: 0.0
          output_cost_per_1m_tokens: 0.0
""".lstrip(),
        encoding="utf-8",
    )

    registry = load_model_registry(
        config_path,
        env={"CUSTOM_MODEL": "my-local-model"},
    )
    routes = resolve_model_routes(
        registry,
        profile_name="local",
        tier="mid",
        env={},
    )

    assert routes[0].model == "my-local-model"
    assert routes[0].base_url == "http://127.0.0.1:9999/v1"
    assert routes[0].ready


def test_loopback_custom_gateway_still_requires_explicit_pricing(tmp_path: Path) -> None:
    config_path = tmp_path / "models.yaml"
    config_path.write_text(
        """
profiles:
  local-gateway:
    routes:
      mid:
        - provider: custom_openai
          model: unknown-upstream
          base_url: http://127.0.0.1:9999/v1
          api_key_required: false
""".lstrip(),
        encoding="utf-8",
    )

    route = resolve_model_routes(
        load_model_registry(config_path, env={}),
        profile_name="local-gateway",
        tier="mid",
        env={},
    )[0]

    assert not route_is_nonbillable_local(route)
    assert not route.ready
    assert route.missing_pricing == (
        "input_cost_per_1m_tokens",
        "cached_input_cost_per_1m_tokens",
        "output_cost_per_1m_tokens",
    )


def test_fallback_order_preserves_missing_then_ready_route() -> None:
    registry = load_model_registry(env={})

    routes = resolve_model_routes(
        registry,
        profile_name="mixed-fallback",
        tier="high",
        env={},
    )

    assert [route.provider for route in routes] == ["openai", "ollama"]
    assert [route.ready for route in routes] == [False, True]
    assert [route.provider for route in ready_model_routes(routes)] == ["ollama"]


def test_render_model_routes_is_human_readable() -> None:
    registry = load_model_registry(env={})

    lines = render_model_routes(
        registry,
        profile_name="mixed-fallback",
        tier="high",
        env={},
    )

    assert lines[0] == (
        "[models] profile=mixed-fallback requested_tier=high selected_tier=high routes=2 ready=1"
    )
    assert "provider=openai" in lines[1]
    assert "missing_env=OPENAI_API_KEY" in lines[1]
    assert "provider=ollama" in lines[2]
    assert "ready=true" in lines[2]


def test_unknown_model_profile_lists_available_profiles() -> None:
    registry = load_model_registry(env={})

    with pytest.raises(ValueError, match="unknown model profile"):
        resolve_model_routes(
            registry,
            profile_name="missing",
            tier="mid",
            env={},
        )


@pytest.mark.parametrize(
    ("profile_name", "provider", "tier", "model", "base_url", "api_key_env", "prices"),
    NEW_DIRECT_PROVIDER_PROFILES,
)
def test_expanded_direct_provider_profiles_are_ready_with_pricing(  # noqa: PLR0913
    profile_name: str,
    provider: ProviderKind,
    tier: ModelTier,
    model: str,
    base_url: str,
    api_key_env: str,
    prices: tuple[float, float, float],
) -> None:
    env = {api_key_env: "test-provider-key"}
    registry = load_model_registry(env=env)

    route = resolve_model_routes(
        registry,
        profile_name=profile_name,
        tier=tier,
        env=env,
    )[0]

    assert route.ready
    assert route.transport_issue is None
    assert route.provider == provider
    assert route.model == model
    assert route.base_url == base_url
    assert route.api_key_env == api_key_env
    assert (
        route.input_cost_per_1m_tokens,
        route.cached_input_cost_per_1m_tokens,
        route.output_cost_per_1m_tokens,
    ) == prices


@pytest.mark.parametrize(
    ("profile_name", "api_key_env"),
    [(row[0], row[5]) for row in NEW_DIRECT_PROVIDER_PROFILES],
)
def test_expanded_direct_provider_reports_missing_api_key(
    profile_name: str,
    api_key_env: str,
) -> None:
    registry = load_model_registry(env={})

    route = resolve_model_routes(
        registry,
        profile_name=profile_name,
        tier="mid",
        env={},
    )[0]

    assert not route.ready
    assert route.missing_env == (api_key_env,)
    assert route.transport_issue is None


def test_gemini_direct_route_dispatches_to_google_openai_compat_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    from typing import Self
    from ravage.agent_core.ai_agent import ChatMessage, ProviderChatClient

    env = {"GOOGLE_API_KEY": "google-test-key"}
    monkeypatch.setenv("GOOGLE_API_KEY", "google-test-key")
    registry = load_model_registry(env=env)
    route = resolve_model_routes(
        registry,
        profile_name="hosted-gemini",
        tier="mid",
        env=env,
    )[0]
    seen_urls: list[str] = []

    class _StubResponse:
        def __init__(self, body: dict[str, object]) -> None:
            self._body = json.dumps(body).encode("utf-8")

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return self._body

    def fake_urlopen(request: object, *, timeout: float) -> _StubResponse:
        assert timeout > 0
        seen_urls.append(str(getattr(request, "full_url", "")))
        return _StubResponse(
            {
                "id": "resp-gemini-1",
                "model": "gemini-2.5-flash",
                "choices": [{"message": {"content": '{"action":"final"}'}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            }
        )

    monkeypatch.setattr("ravage.agent_core.ai_agent.urllib.request.urlopen", fake_urlopen)
    reply = ProviderChatClient().complete(
        messages=[ChatMessage(role="user", content="test")],
        route=route,
    )

    assert seen_urls == [
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    ]
    assert reply.cost_known is True
    assert json.loads(reply.content) == {"action": "final"}


def test_xai_provider_direct_chat_profile_and_standard_pricing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    from pathlib import Path
    from typing import Self
    from ravage.agent_core.ai_agent import ChatMessage, ProviderChatClient

    assert "xai" in DIRECT_CHAT_PROVIDERS

    expected_prices: dict[str, TokenPrices] = {
        "grok-4.3": TokenPrices(1.0, 0.25, 3.0),
        "grok-4": TokenPrices(3.0, 0.75, 15.0),
        "grok-4-fast": TokenPrices(0.20, 0.05, 0.50),
        "grok-3": TokenPrices(3.0, 0.75, 15.0),
        "grok-3-mini": TokenPrices(0.30, 0.075, 0.50),
    }
    for model_name, expected in expected_prices.items():
        assert provider_standard_token_prices("xai", model_name) == expected

    env = {"XAI_API_KEY": "xai-test-key"}
    monkeypatch.setenv("XAI_API_KEY", "xai-test-key")
    registry = load_model_registry(env=env)
    for tier in ("high", "mid", "low"):
        route = resolve_model_routes(
            registry,
            profile_name="hosted-xai",
            tier=tier,
            env=env,
        )[0]
        assert route.ready
        assert route.provider == "xai"
        assert route.model == "grok-4.3"
        assert route.base_url == "https://api.x.ai/v1"
        assert route.api_key_env == "XAI_API_KEY"
        assert (
            route.input_cost_per_1m_tokens,
            route.cached_input_cost_per_1m_tokens,
            route.output_cost_per_1m_tokens,
        ) == (1.0, 0.25, 3.0)

    examples_path = Path(__file__).resolve().parents[3] / "examples" / "model_profiles.yaml"
    examples_registry = load_model_registry(examples_path, env=env)
    examples_route = resolve_model_routes(
        examples_registry,
        profile_name="hosted-xai",
        tier="mid",
        env=env,
    )[0]
    assert examples_route.ready
    assert examples_route.provider == "xai"
    assert examples_route.model == "grok-4.3"
    assert examples_route.base_url == "https://api.x.ai/v1"
    assert examples_route.api_key_env == "XAI_API_KEY"

    seen_urls: list[str] = []

    class _StubResponse:
        def __init__(self, body: dict[str, object]) -> None:
            self._body = json.dumps(body).encode("utf-8")

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self) -> bytes:
            return self._body

    def fake_urlopen(request: object, *, timeout: float) -> _StubResponse:
        assert timeout > 0
        seen_urls.append(str(getattr(request, "full_url", "")))
        return _StubResponse(
            {
                "id": "resp-xai-1",
                "model": "grok-4.3",
                "choices": [{"message": {"content": '{"action":"final"}'}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            }
        )

    monkeypatch.setattr("ravage.agent_core.ai_agent.urllib.request.urlopen", fake_urlopen)
    reply = ProviderChatClient().complete(
        messages=[ChatMessage(role="user", content="test")],
        route=examples_route,
    )

    assert seen_urls == ["https://api.x.ai/v1/chat/completions"]
    assert reply.cost_known is True
    assert json.loads(reply.content) == {"action": "final"}
