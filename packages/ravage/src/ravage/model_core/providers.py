from __future__ import annotations

import os
import re
from dataclasses import dataclass, replace
from ipaddress import ip_address
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlparse

import yaml  # type: ignore[import-untyped]
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

type ModelTier = Literal["high", "mid", "low"]
type ProviderKind = Literal[
    "openai",
    "anthropic",
    "abliteration",
    "gemini",
    "openrouter",
    "litellm",
    "ollama",
    "lmstudio",
    "llamacpp",
    "vllm",
    "custom_openai",
    "azure",
    "bedrock",
    "vertex",
    "groq",
    "together",
    "fireworks",
    "mistral",
    "deepseek",
    "xai",
]
type ReasoningEffort = Literal["low", "medium", "high", "xhigh"]
type OutputTokenLimitParameter = Literal["max_completion_tokens", "max_tokens", "none"]
DEFAULT_OUTPUT_TOKEN_LIMIT_PARAMETER: OutputTokenLimitParameter = "max_tokens"  # noqa: S105

LOCAL_PROVIDERS: frozenset[ProviderKind] = frozenset({"ollama", "lmstudio", "llamacpp", "vllm"})
DEFAULT_API_KEY_ENV: dict[ProviderKind, str] = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "abliteration": "ABLIT_KEY",
    "gemini": "GOOGLE_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "azure": "AZURE_OPENAI_API_KEY",
    "groq": "GROQ_API_KEY",
    "together": "TOGETHER_API_KEY",
    "fireworks": "FIREWORKS_API_KEY",
    "mistral": "MISTRAL_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "xai": "XAI_API_KEY",
}
DEFAULT_BASE_URL: dict[ProviderKind, str] = {
    "anthropic": "https://api.anthropic.com",
    "abliteration": "https://api.abliteration.ai/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "openrouter": "https://openrouter.ai/api/v1",
    "groq": "https://api.groq.com/openai/v1",
    "together": "https://api.together.xyz/v1",
    "fireworks": "https://api.fireworks.ai/inference/v1",
    "mistral": "https://api.mistral.ai/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "xai": "https://api.x.ai/v1",
    "ollama": "http://localhost:11434/v1",
    "lmstudio": "http://localhost:1234/v1",
    "llamacpp": "http://localhost:8080/v1",
    "vllm": "http://localhost:8000/v1",
    "litellm": "http://localhost:4000/v1",
}
OPENAI_NATIVE_BASE_URL = "https://api.openai.com/v1"
ANTHROPIC_NATIVE_BASE_URL = "https://api.anthropic.com"
ABLITERATION_NATIVE_BASE_URL = "https://api.abliteration.ai/v1"
GEMINI_OPENAI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
OPENROUTER_NATIVE_BASE_URL = "https://openrouter.ai/api/v1"
GROQ_NATIVE_BASE_URL = "https://api.groq.com/openai/v1"
TOGETHER_NATIVE_BASE_URL = "https://api.together.xyz/v1"
FIREWORKS_NATIVE_BASE_URL = "https://api.fireworks.ai/inference/v1"
MISTRAL_NATIVE_BASE_URL = "https://api.mistral.ai/v1"
DEEPSEEK_NATIVE_BASE_URL = "https://api.deepseek.com/v1"
XAI_NATIVE_BASE_URL = "https://api.x.ai/v1"
DIRECT_CHAT_PROVIDERS: frozenset[ProviderKind] = frozenset(
    {
        "openai",
        "anthropic",
        "abliteration",
        "gemini",
        "openrouter",
        "groq",
        "together",
        "fireworks",
        "mistral",
        "deepseek",
        "xai",
        "litellm",
        "custom_openai",
        *LOCAL_PROVIDERS,
    }
)
TIER_ORDER: tuple[ModelTier, ...] = ("high", "mid", "low")
DEFAULT_ROLE_TIERS: dict[str, ModelTier] = {
    "reflection": "low",
    "memory_reflection": "low",
    "summary": "low",
    "recon": "mid",
    "discovery": "mid",
    "execution": "mid",
    "core": "mid",
    "critic": "mid",
    "validator": "mid",
    "specialist": "mid",
    "recovery": "high",
    "closure": "high",
    "counterfactual": "high",
    "synthesis": "high",
    "escalation": "high",
    "coordinator": "high",
    "exploitation": "high",
}
ENV_TEMPLATE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::([^}]*))?\}")
ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class TokenPrices:
    input_per_1m: float
    cached_input_per_1m: float
    output_per_1m: float
    cache_creation_input_per_1m: float | None = None


ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER = 1.25


# OpenAI Standard pricing per 1M tokens, verified 2026-08-15.
# https://developers.openai.com/api/docs/pricing
OPENAI_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "gpt-5.4": TokenPrices(2.5, 0.25, 15.0),
    "gpt-5.4-2026-03-05": TokenPrices(2.5, 0.25, 15.0),
    "gpt-5.4-mini": TokenPrices(0.75, 0.075, 4.5),
    "gpt-5.4-mini-2026-03-17": TokenPrices(0.75, 0.075, 4.5),
}
OPENAI_LONG_CONTEXT_THRESHOLD_TOKENS = 272_000
OPENAI_STANDARD_LONG_CONTEXT_TOKEN_PRICES: dict[str, TokenPrices] = {
    "gpt-5.4": TokenPrices(5.0, 0.5, 22.5),
    "gpt-5.4-2026-03-05": TokenPrices(5.0, 0.5, 22.5),
}


def openai_standard_token_prices(
    model: str,
    *,
    input_tokens: int = 0,
) -> TokenPrices | None:
    if input_tokens > OPENAI_LONG_CONTEXT_THRESHOLD_TOKENS:
        long_context = OPENAI_STANDARD_LONG_CONTEXT_TOKEN_PRICES.get(model)
        if long_context is not None:
            return long_context
    return OPENAI_STANDARD_TOKEN_PRICES.get(model)


# Claude API Standard pricing per 1M tokens, verified 2026-08-30.
# https://platform.claude.com/docs/en/about-claude/pricing
# https://platform.claude.com/docs/en/about-claude/model-deprecations
# https://platform.claude.com/docs/en/about-claude/models/model-ids-and-versions
ANTHROPIC_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "claude-opus-4-7": TokenPrices(
        5.0,
        0.5,
        25.0,
        cache_creation_input_per_1m=5.0 * ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER,
    ),
    "claude-sonnet-4-6": TokenPrices(
        3.0,
        0.3,
        15.0,
        cache_creation_input_per_1m=3.0 * ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER,
    ),
    "claude-haiku-4-5": TokenPrices(
        1.0,
        0.1,
        5.0,
        cache_creation_input_per_1m=1.0 * ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER,
    ),
    "claude-haiku-4-5-20251001": TokenPrices(
        1.0,
        0.1,
        5.0,
        cache_creation_input_per_1m=1.0 * ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER,
    ),
}


def anthropic_standard_token_prices(model: str) -> TokenPrices | None:
    return ANTHROPIC_STANDARD_TOKEN_PRICES.get(model)


# abliteration.ai list pricing per 1M tokens, verified 2026-09-02.
# https://abliteration.ai/pricing
ABLITERATION_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "abliterated-model": TokenPrices(3.0, 0.3, 3.0),
    "abliterated-model-large": TokenPrices(5.0, 0.5, 5.0),
    "abliterated-model-large-v2": TokenPrices(5.0, 0.5, 5.0),
}


def abliteration_standard_token_prices(model: str) -> TokenPrices | None:
    return ABLITERATION_STANDARD_TOKEN_PRICES.get(model)


# Google Gemini OpenAI-compatible list pricing per 1M tokens.
GEMINI_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "gemini-2.5-pro": TokenPrices(1.25, 0.3125, 10.0),
    "gemini-2.5-flash": TokenPrices(0.15, 0.0375, 0.60),
    "gemini-2.5-flash-lite": TokenPrices(0.10, 0.025, 0.40),
    "gemini-2.0-flash": TokenPrices(0.10, 0.025, 0.40),
    "gemini-2.0-flash-lite": TokenPrices(0.075, 0.01875, 0.30),
}


def gemini_standard_token_prices(model: str) -> TokenPrices | None:
    return GEMINI_STANDARD_TOKEN_PRICES.get(model)


# OpenRouter reference pricing per 1M tokens for common routed models.
OPENROUTER_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "openai/gpt-5.4": TokenPrices(2.5, 0.25, 15.0),
    "openai/gpt-5.4-mini": TokenPrices(0.75, 0.075, 4.5),
    "anthropic/claude-opus-4-7": TokenPrices(5.0, 0.5, 25.0),
    "anthropic/claude-sonnet-4-6": TokenPrices(3.0, 0.3, 15.0),
    "google/gemini-2.5-pro": TokenPrices(1.25, 0.3125, 10.0),
    "google/gemini-2.5-flash": TokenPrices(0.15, 0.0375, 0.60),
    "deepseek/deepseek-chat": TokenPrices(0.27, 0.07, 1.10),
    "deepseek/deepseek-r1": TokenPrices(0.55, 0.14, 2.19),
    "meta-llama/llama-3.3-70b-instruct": TokenPrices(0.40, 0.40, 0.40),
}


def openrouter_standard_token_prices(model: str) -> TokenPrices | None:
    return OPENROUTER_STANDARD_TOKEN_PRICES.get(model)


# Groq list pricing per 1M tokens.
GROQ_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "llama-3.3-70b-versatile": TokenPrices(0.59, 0.59, 0.79),
    "llama-3.1-8b-instant": TokenPrices(0.05, 0.05, 0.08),
    "deepseek-r1-distill-llama-70b": TokenPrices(0.75, 0.75, 0.99),
    "qwen-qwq-32b": TokenPrices(0.29, 0.29, 0.39),
    "meta-llama/llama-4-scout-17b-16e-instruct": TokenPrices(0.11, 0.11, 0.34),
    "meta-llama/llama-4-maverick-17b-128e-instruct": TokenPrices(0.20, 0.20, 0.60),
}


def groq_standard_token_prices(model: str) -> TokenPrices | None:
    return GROQ_STANDARD_TOKEN_PRICES.get(model)


# Together AI list pricing per 1M tokens.
TOGETHER_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "meta-llama/Llama-3.3-70B-Instruct-Turbo": TokenPrices(0.88, 0.88, 0.88),
    "meta-llama/Meta-Llama-3.1-8B-Instruct-Turbo": TokenPrices(0.18, 0.18, 0.18),
    "deepseek-ai/DeepSeek-V3": TokenPrices(1.25, 1.25, 1.25),
    "deepseek-ai/DeepSeek-R1": TokenPrices(3.0, 3.0, 7.0),
    "Qwen/Qwen2.5-Coder-32B-Instruct": TokenPrices(0.80, 0.80, 0.80),
}


def together_standard_token_prices(model: str) -> TokenPrices | None:
    return TOGETHER_STANDARD_TOKEN_PRICES.get(model)


# Fireworks AI list pricing per 1M tokens.
FIREWORKS_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "accounts/fireworks/models/llama-v3p3-70b-instruct": TokenPrices(0.90, 0.90, 0.90),
    "accounts/fireworks/models/deepseek-v3": TokenPrices(0.90, 0.90, 0.90),
    "accounts/fireworks/models/deepseek-r1": TokenPrices(3.0, 3.0, 8.0),
    "accounts/fireworks/models/qwen2p5-coder-32b-instruct": TokenPrices(0.90, 0.90, 0.90),
}


def fireworks_standard_token_prices(model: str) -> TokenPrices | None:
    return FIREWORKS_STANDARD_TOKEN_PRICES.get(model)


# Mistral API list pricing per 1M tokens.
MISTRAL_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "mistral-large-latest": TokenPrices(2.0, 2.0, 6.0),
    "mistral-medium-latest": TokenPrices(0.40, 0.40, 2.0),
    "mistral-small-latest": TokenPrices(0.10, 0.10, 0.30),
    "codestral-latest": TokenPrices(0.30, 0.30, 0.90),
    "ministral-8b-latest": TokenPrices(0.10, 0.10, 0.10),
}


def mistral_standard_token_prices(model: str) -> TokenPrices | None:
    return MISTRAL_STANDARD_TOKEN_PRICES.get(model)


# DeepSeek API list pricing per 1M tokens.
DEEPSEEK_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "deepseek-chat": TokenPrices(0.27, 0.07, 1.10),
    "deepseek-reasoner": TokenPrices(0.55, 0.14, 2.19),
}


def deepseek_standard_token_prices(model: str) -> TokenPrices | None:
    return DEEPSEEK_STANDARD_TOKEN_PRICES.get(model)


# xAI API list pricing per 1M tokens.
XAI_STANDARD_TOKEN_PRICES: dict[str, TokenPrices] = {
    "grok-4.3": TokenPrices(1.0, 0.25, 3.0),
    "grok-4": TokenPrices(3.0, 0.75, 15.0),
    "grok-4-fast": TokenPrices(0.20, 0.05, 0.50),
    "grok-3": TokenPrices(3.0, 0.75, 15.0),
    "grok-3-mini": TokenPrices(0.30, 0.075, 0.50),
}


def xai_standard_token_prices(model: str) -> TokenPrices | None:
    return XAI_STANDARD_TOKEN_PRICES.get(model)


_PROVIDER_STANDARD_PRICE_TABLES: dict[ProviderKind, dict[str, TokenPrices]] = {
    "anthropic": ANTHROPIC_STANDARD_TOKEN_PRICES,
    "abliteration": ABLITERATION_STANDARD_TOKEN_PRICES,
    "gemini": GEMINI_STANDARD_TOKEN_PRICES,
    "openrouter": OPENROUTER_STANDARD_TOKEN_PRICES,
    "groq": GROQ_STANDARD_TOKEN_PRICES,
    "together": TOGETHER_STANDARD_TOKEN_PRICES,
    "fireworks": FIREWORKS_STANDARD_TOKEN_PRICES,
    "mistral": MISTRAL_STANDARD_TOKEN_PRICES,
    "deepseek": DEEPSEEK_STANDARD_TOKEN_PRICES,
    "xai": XAI_STANDARD_TOKEN_PRICES,
}


def provider_standard_token_prices(
    provider: ProviderKind,
    model: str,
    *,
    input_tokens: int = 0,
) -> TokenPrices | None:
    if provider == "openai":
        return openai_standard_token_prices(model, input_tokens=input_tokens)
    table = _PROVIDER_STANDARD_PRICE_TABLES.get(provider)
    if table is None:
        return None
    return table.get(model)


DEFAULT_MODEL_CONFIG: dict[str, object] = {
    "profiles": {
        "local-ollama": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "ollama",
                        "model": "${RAVAGE_OLLAMA_MODEL:qwen2.5-coder:32b}",
                        "base_url": "${OLLAMA_BASE_URL:http://localhost:11434/v1}",
                        "api_key_required": False,
                    }
                ],
                "mid": [
                    {
                        "provider": "ollama",
                        "model": "${RAVAGE_OLLAMA_MODEL:qwen2.5-coder:14b}",
                        "base_url": "${OLLAMA_BASE_URL:http://localhost:11434/v1}",
                        "api_key_required": False,
                    }
                ],
                "low": [
                    {
                        "provider": "ollama",
                        "model": "${RAVAGE_OLLAMA_MODEL:qwen2.5-coder:7b}",
                        "base_url": "${OLLAMA_BASE_URL:http://localhost:11434/v1}",
                        "api_key_required": False,
                    }
                ],
            },
        },
        "local-lmstudio": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "lmstudio",
                        "model": "${RAVAGE_LMSTUDIO_MODEL:local-model}",
                        "base_url": "${LMSTUDIO_BASE_URL:http://localhost:1234/v1}",
                        "api_key_required": False,
                    }
                ],
                "mid": [
                    {
                        "provider": "lmstudio",
                        "model": "${RAVAGE_LMSTUDIO_MODEL:local-model}",
                        "base_url": "${LMSTUDIO_BASE_URL:http://localhost:1234/v1}",
                        "api_key_required": False,
                    }
                ],
                "low": [
                    {
                        "provider": "lmstudio",
                        "model": "${RAVAGE_LMSTUDIO_MODEL:local-model}",
                        "base_url": "${LMSTUDIO_BASE_URL:http://localhost:1234/v1}",
                        "api_key_required": False,
                    }
                ],
            },
        },
        "local-vllm": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "vllm",
                        "model": "${RAVAGE_VLLM_MODEL:local-model}",
                        "base_url": "${VLLM_BASE_URL:http://localhost:8000/v1}",
                        "api_key_required": False,
                    }
                ],
                "mid": [
                    {
                        "provider": "vllm",
                        "model": "${RAVAGE_VLLM_MODEL:local-model}",
                        "base_url": "${VLLM_BASE_URL:http://localhost:8000/v1}",
                        "api_key_required": False,
                    }
                ],
                "low": [
                    {
                        "provider": "vllm",
                        "model": "${RAVAGE_VLLM_MODEL:local-model}",
                        "base_url": "${VLLM_BASE_URL:http://localhost:8000/v1}",
                        "api_key_required": False,
                    }
                ],
            },
        },
        "universal-litellm": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "litellm",
                        "model": "${RAVAGE_LITELLM_HIGH_MODEL:openai/gpt-5.4}",
                        "base_url": "${LITELLM_BASE_URL:http://localhost:4000/v1}",
                        "api_key_required": False,
                    }
                ],
                "mid": [
                    {
                        "provider": "litellm",
                        "model": "${RAVAGE_LITELLM_MID_MODEL:openai/gpt-5.4}",
                        "base_url": "${LITELLM_BASE_URL:http://localhost:4000/v1}",
                        "api_key_required": False,
                    }
                ],
                "low": [
                    {
                        "provider": "litellm",
                        "model": "${RAVAGE_LITELLM_LOW_MODEL:openai/gpt-5.4-mini}",
                        "base_url": "${LITELLM_BASE_URL:http://localhost:4000/v1}",
                        "api_key_required": False,
                    }
                ],
            },
        },
        "hosted-openai": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "openai",
                        "model": "${RAVAGE_OPENAI_HIGH_MODEL:gpt-5.4-2026-03-05}",
                        "api_key_env": "OPENAI_API_KEY",
                        "max_output_tokens": 4096,
                        "output_token_limit_parameter": "max_completion_tokens",
                    }
                ],
                "mid": [
                    {
                        "provider": "openai",
                        "model": "${RAVAGE_OPENAI_MID_MODEL:gpt-5.4-2026-03-05}",
                        "api_key_env": "OPENAI_API_KEY",
                        "max_output_tokens": 4096,
                        "output_token_limit_parameter": "max_completion_tokens",
                    }
                ],
                "low": [
                    {
                        "provider": "openai",
                        "model": "${RAVAGE_OPENAI_LOW_MODEL:gpt-5.4-mini-2026-03-17}",
                        "api_key_env": "OPENAI_API_KEY",
                        "max_output_tokens": 4096,
                        "output_token_limit_parameter": "max_completion_tokens",
                    }
                ],
            },
        },
        "hosted-openai-gpt-5.4-high": {
            "default_tier": "high",
            "routes": {
                "high": [
                    {
                        "provider": "openai",
                        "model": "gpt-5.4-2026-03-05",
                        "api_key_env": "OPENAI_API_KEY",
                        "reasoning_effort": "high",
                        "max_output_tokens": 16384,
                        "output_token_limit_parameter": "max_completion_tokens",
                    }
                ],
            },
        },
        "hosted-anthropic": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "anthropic",
                        "model": "${RAVAGE_ANTHROPIC_HIGH_MODEL:claude-opus-4-7}",
                        "api_key_env": "ANTHROPIC_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "anthropic",
                        "model": "${RAVAGE_ANTHROPIC_MID_MODEL:claude-sonnet-4-6}",
                        "api_key_env": "ANTHROPIC_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "anthropic",
                        "model": (
                            "${RAVAGE_ANTHROPIC_LOW_MODEL:"
                            "claude-haiku-4-5-20251001}"
                        ),
                        "api_key_env": "ANTHROPIC_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-abliteration": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "abliteration",
                        "model": (
                            "${RAVAGE_ABLITERATION_HIGH_MODEL:"
                            "abliterated-model-large-v2}"
                        ),
                        "api_key_env": "ABLIT_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "abliteration",
                        "model": (
                            "${RAVAGE_ABLITERATION_MID_MODEL:"
                            "abliterated-model-large}"
                        ),
                        "api_key_env": "ABLIT_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "abliteration",
                        "model": (
                            "${RAVAGE_ABLITERATION_LOW_MODEL:"
                            "abliterated-model}"
                        ),
                        "api_key_env": "ABLIT_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-gemini": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "gemini",
                        "model": "${RAVAGE_GEMINI_HIGH_MODEL:gemini-2.5-pro}",
                        "api_key_env": "GOOGLE_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "gemini",
                        "model": "${RAVAGE_GEMINI_MID_MODEL:gemini-2.5-flash}",
                        "api_key_env": "GOOGLE_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "gemini",
                        "model": "${RAVAGE_GEMINI_LOW_MODEL:gemini-2.5-flash-lite}",
                        "api_key_env": "GOOGLE_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-openrouter": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "openrouter",
                        "model": "${RAVAGE_OPENROUTER_HIGH_MODEL:anthropic/claude-opus-4-7}",
                        "api_key_env": "OPENROUTER_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "openrouter",
                        "model": "${RAVAGE_OPENROUTER_MID_MODEL:anthropic/claude-sonnet-4-6}",
                        "api_key_env": "OPENROUTER_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "openrouter",
                        "model": "${RAVAGE_OPENROUTER_LOW_MODEL:google/gemini-2.5-flash}",
                        "api_key_env": "OPENROUTER_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-groq": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "groq",
                        "model": "${RAVAGE_GROQ_HIGH_MODEL:llama-3.3-70b-versatile}",
                        "api_key_env": "GROQ_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "groq",
                        "model": "${RAVAGE_GROQ_MID_MODEL:llama-3.3-70b-versatile}",
                        "api_key_env": "GROQ_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "groq",
                        "model": "${RAVAGE_GROQ_LOW_MODEL:llama-3.1-8b-instant}",
                        "api_key_env": "GROQ_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-together": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "together",
                        "model": "${RAVAGE_TOGETHER_HIGH_MODEL:deepseek-ai/DeepSeek-R1}",
                        "api_key_env": "TOGETHER_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "together",
                        "model": (
                            "${RAVAGE_TOGETHER_MID_MODEL:"
                            "meta-llama/Llama-3.3-70B-Instruct-Turbo}"
                        ),
                        "api_key_env": "TOGETHER_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "together",
                        "model": (
                            "${RAVAGE_TOGETHER_LOW_MODEL:"
                            "meta-llama/Meta-Llama-3.1-8B-Instruct-Turbo}"
                        ),
                        "api_key_env": "TOGETHER_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-fireworks": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "fireworks",
                        "model": (
                            "${RAVAGE_FIREWORKS_HIGH_MODEL:"
                            "accounts/fireworks/models/deepseek-r1}"
                        ),
                        "api_key_env": "FIREWORKS_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "fireworks",
                        "model": (
                            "${RAVAGE_FIREWORKS_MID_MODEL:"
                            "accounts/fireworks/models/deepseek-v3}"
                        ),
                        "api_key_env": "FIREWORKS_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "fireworks",
                        "model": (
                            "${RAVAGE_FIREWORKS_LOW_MODEL:"
                            "accounts/fireworks/models/llama-v3p3-70b-instruct}"
                        ),
                        "api_key_env": "FIREWORKS_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-mistral": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "mistral",
                        "model": "${RAVAGE_MISTRAL_HIGH_MODEL:mistral-large-latest}",
                        "api_key_env": "MISTRAL_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "mistral",
                        "model": "${RAVAGE_MISTRAL_MID_MODEL:mistral-medium-latest}",
                        "api_key_env": "MISTRAL_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "mistral",
                        "model": "${RAVAGE_MISTRAL_LOW_MODEL:mistral-small-latest}",
                        "api_key_env": "MISTRAL_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-deepseek": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "deepseek",
                        "model": "${RAVAGE_DEEPSEEK_HIGH_MODEL:deepseek-reasoner}",
                        "api_key_env": "DEEPSEEK_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "deepseek",
                        "model": "${RAVAGE_DEEPSEEK_MID_MODEL:deepseek-chat}",
                        "api_key_env": "DEEPSEEK_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "deepseek",
                        "model": "${RAVAGE_DEEPSEEK_LOW_MODEL:deepseek-chat}",
                        "api_key_env": "DEEPSEEK_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "hosted-xai": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "xai",
                        "model": "${RAVAGE_XAI_HIGH_MODEL:grok-4.3}",
                        "api_key_env": "XAI_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "mid": [
                    {
                        "provider": "xai",
                        "model": "${RAVAGE_XAI_MID_MODEL:grok-4.3}",
                        "api_key_env": "XAI_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
                "low": [
                    {
                        "provider": "xai",
                        "model": "${RAVAGE_XAI_LOW_MODEL:grok-4.3}",
                        "api_key_env": "XAI_API_KEY",
                        "max_output_tokens": 4096,
                    }
                ],
            },
        },
        "mixed-fallback": {
            "default_tier": "mid",
            "routes": {
                "high": [
                    {
                        "provider": "openai",
                        "model": "${RAVAGE_OPENAI_HIGH_MODEL:gpt-5.4}",
                        "api_key_env": "OPENAI_API_KEY",
                        "max_output_tokens": 4096,
                        "output_token_limit_parameter": "max_completion_tokens",
                    },
                    {
                        "provider": "ollama",
                        "model": "${RAVAGE_OLLAMA_MODEL:qwen2.5-coder:32b}",
                        "base_url": "${OLLAMA_BASE_URL:http://localhost:11434/v1}",
                        "api_key_required": False,
                    },
                ],
                "mid": [
                    {
                        "provider": "litellm",
                        "model": "${RAVAGE_LITELLM_MID_MODEL:openai/gpt-5.4}",
                        "base_url": "${LITELLM_BASE_URL:http://localhost:4000/v1}",
                        "api_key_required": False,
                    },
                    {
                        "provider": "ollama",
                        "model": "${RAVAGE_OLLAMA_MODEL:qwen2.5-coder:14b}",
                        "base_url": "${OLLAMA_BASE_URL:http://localhost:11434/v1}",
                        "api_key_required": False,
                    },
                ],
                "low": [
                    {
                        "provider": "ollama",
                        "model": "${RAVAGE_OLLAMA_MODEL:qwen2.5-coder:7b}",
                        "base_url": "${OLLAMA_BASE_URL:http://localhost:11434/v1}",
                        "api_key_required": False,
                    }
                ],
            },
        },
    }
}


class ModelRoute(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True)

    provider: ProviderKind
    model: str = Field(min_length=1)
    base_url: str | None = None
    api_key_env: str | None = None
    required_env: list[str] = Field(default_factory=list)
    api_key_required: bool | None = None
    reasoning_effort: ReasoningEffort | None = None
    max_output_tokens: int = Field(default=1024, gt=0)
    output_token_limit_parameter: OutputTokenLimitParameter = DEFAULT_OUTPUT_TOKEN_LIMIT_PARAMETER
    input_cost_per_1m_tokens: float | None = Field(default=None, ge=0)
    cached_input_cost_per_1m_tokens: float | None = Field(default=None, ge=0)
    cache_creation_input_cost_per_1m_tokens: float | None = Field(default=None, ge=0)
    output_cost_per_1m_tokens: float | None = Field(default=None, ge=0)
    timeout_seconds: float = Field(default=120.0, gt=0)
    max_retries: int = Field(default=2, ge=0)
    notes: str | None = None

    @field_validator("model", "base_url", "api_key_env", "notes")
    @classmethod
    def _strip_non_empty(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            message = "value must not be empty"
            raise ValueError(message)
        return stripped

    @field_validator("api_key_env")
    @classmethod
    def _validate_api_key_env(cls, value: str | None) -> str | None:
        if value is not None and ENV_NAME.fullmatch(value) is None:
            message = f"invalid environment variable name: {value}"
            raise ValueError(message)
        return value

    @field_validator("required_env")
    @classmethod
    def _validate_required_env(cls, value: list[str]) -> list[str]:
        for env_name in value:
            if ENV_NAME.fullmatch(env_name) is None:
                message = f"invalid environment variable name: {env_name}"
                raise ValueError(message)
        return value

    @model_validator(mode="after")
    def _required_api_key_has_environment_variable(self) -> ModelRoute:
        if self._default_api_key_required() and self.effective_api_key_env() is None:
            message = "api_key_env is required when api_key_required is true"
            raise ValueError(message)
        return self

    def effective_base_url(self) -> str | None:
        return self.base_url or DEFAULT_BASE_URL.get(self.provider)

    def required_env_names(self) -> tuple[str, ...]:
        names: list[str] = []
        for env_name in self.required_env:
            if env_name not in names:
                names.append(env_name)

        api_key_env = self.effective_api_key_env()
        if api_key_env is not None and api_key_env not in names:
            names.append(api_key_env)
        return tuple(names)

    def effective_api_key_env(self) -> str | None:
        if self.api_key_env is not None:
            return self.api_key_env
        if self._default_api_key_required():
            return DEFAULT_API_KEY_ENV.get(self.provider)
        return None

    def _default_api_key_required(self) -> bool:
        if self.api_key_required is not None:
            return self.api_key_required
        if self.provider in LOCAL_PROVIDERS:
            return False
        if self.provider in {"litellm", "custom_openai"}:
            return False
        return self.provider in DEFAULT_API_KEY_ENV


class ModelProfile(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True)

    default_tier: ModelTier = "mid"
    routes: dict[ModelTier, list[ModelRoute]] = Field(min_length=1)
    role_tiers: dict[str, ModelTier] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _has_usable_routes(self) -> ModelProfile:
        if not any(self.routes.values()):
            message = "profile must define at least one route"
            raise ValueError(message)
        return self


class ModelRegistry(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True)

    profiles: dict[str, ModelProfile] = Field(min_length=1)

    @field_validator("profiles")
    @classmethod
    def _validate_profile_names(cls, value: dict[str, ModelProfile]) -> dict[str, ModelProfile]:
        for name in value:
            if not name.strip():
                message = "profile names must not be empty"
                raise ValueError(message)
        return value


@dataclass(frozen=True)
class ResolvedModelRoute:
    requested_tier: ModelTier
    selected_tier: ModelTier
    ordinal: int
    provider: ProviderKind
    model: str
    base_url: str | None
    api_key_env: str | None
    missing_env: tuple[str, ...]
    reasoning_effort: ReasoningEffort | None
    max_output_tokens: int
    output_token_limit_parameter: OutputTokenLimitParameter
    input_cost_per_1m_tokens: float | None
    output_cost_per_1m_tokens: float | None
    timeout_seconds: float
    max_retries: int
    cached_input_cost_per_1m_tokens: float | None = None
    api_key_required: bool = False
    cache_creation_input_cost_per_1m_tokens: float | None = None

    @property
    def ready(self) -> bool:
        return not self.missing_env and not self.missing_pricing and self.transport_issue is None

    @property
    def missing_pricing(self) -> tuple[str, ...]:
        if not _route_requires_accountable_pricing(self):
            return ()
        prices = (
            ("input_cost_per_1m_tokens", self.input_cost_per_1m_tokens),
            ("cached_input_cost_per_1m_tokens", self.cached_input_cost_per_1m_tokens),
            ("output_cost_per_1m_tokens", self.output_cost_per_1m_tokens),
        )
        return tuple(name for name, value in prices if value is None)

    @property
    def transport_issue(self) -> str | None:
        return model_route_transport_issue(self)


def load_model_registry(
    path: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> ModelRegistry:
    raw = _read_raw_registry(path)
    active_env = _active_env(env)
    expanded = _expand_env_templates(raw, active_env)
    if not isinstance(expanded, dict):
        message = "model registry must be a YAML mapping"
        raise TypeError(message)
    return ModelRegistry.model_validate(expanded)


def resolve_model_routes(
    registry: ModelRegistry,
    *,
    profile_name: str,
    tier: ModelTier,
    env: Mapping[str, str] | None = None,
) -> tuple[ResolvedModelRoute, ...]:
    profile = _profile_by_name(registry, profile_name)
    selected_tier, routes = _select_routes(profile, tier)
    active_env = _active_env(env)

    resolved_routes: list[ResolvedModelRoute] = []
    for index, route in enumerate(routes, start=1):
        resolved_route = _resolve_model_route(
            route=route,
            ordinal=index,
            requested_tier=tier,
            selected_tier=selected_tier,
            env=active_env,
        )
        resolved_routes.append(resolved_route)
    return tuple(resolved_routes)


def resolve_role_tier(
    profile: ModelProfile,
    role: str | None,
    *,
    default_tier: ModelTier | None = None,
) -> ModelTier:
    if role is not None:
        normalized = role.strip().lower()
        if normalized:
            if role in profile.role_tiers:
                return profile.role_tiers[role]
            if normalized in profile.role_tiers:
                return profile.role_tiers[normalized]
            for configured_role, configured_tier in profile.role_tiers.items():
                if configured_role.strip().lower() == normalized:
                    return configured_tier
            if normalized in DEFAULT_ROLE_TIERS:
                return DEFAULT_ROLE_TIERS[normalized]
    return default_tier if default_tier is not None else profile.default_tier


def ready_model_routes(routes: Sequence[ResolvedModelRoute]) -> tuple[ResolvedModelRoute, ...]:
    ready_routes: list[ResolvedModelRoute] = []
    for route in routes:
        if route.ready:
            ready_routes.append(route)
    return tuple(ready_routes)


def resolve_ready_routes_for_tier(
    registry: ModelRegistry,
    *,
    profile_name: str,
    tier: ModelTier,
    fallback_tier: ModelTier | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[ResolvedModelRoute, ...]:
    profile = _profile_by_name(registry, profile_name)
    candidate_tiers: list[ModelTier] = []
    for candidate in (tier, fallback_tier, profile.default_tier, *TIER_ORDER):
        if candidate is not None and candidate not in candidate_tiers:
            candidate_tiers.append(candidate)

    tried_selected_tiers: set[ModelTier] = set()
    for candidate_tier in candidate_tiers:
        routes = resolve_model_routes(
            registry,
            profile_name=profile_name,
            tier=candidate_tier,
            env=env,
        )
        if not routes:
            continue
        selected_tier = routes[0].selected_tier
        if selected_tier in tried_selected_tiers:
            continue
        tried_selected_tiers.add(selected_tier)
        ready = ready_model_routes(routes)
        if ready:
            if candidate_tier == tier:
                return ready
            return tuple(replace(route, requested_tier=tier) for route in ready)
    return ()


def render_model_routes(
    registry: ModelRegistry,
    *,
    profile_name: str,
    tier: ModelTier,
    env: Mapping[str, str] | None = None,
) -> tuple[str, ...]:
    routes = resolve_model_routes(registry, profile_name=profile_name, tier=tier, env=env)
    lines = [_model_routes_summary_line(profile_name=profile_name, tier=tier, routes=routes)]
    for route in routes:
        lines.append(_model_route_detail_line(route))
    return tuple(lines)


def _active_env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    if env is None:
        return os.environ
    return env


def _profile_by_name(registry: ModelRegistry, profile_name: str) -> ModelProfile:
    profile = registry.profiles.get(profile_name)
    if profile is not None:
        return profile

    available = ", ".join(sorted(registry.profiles))
    message = f"unknown model profile {profile_name!r}; available: {available}"
    raise ValueError(message)


def _resolve_model_route(
    *,
    route: ModelRoute,
    ordinal: int,
    requested_tier: ModelTier,
    selected_tier: ModelTier,
    env: Mapping[str, str],
) -> ResolvedModelRoute:
    input_cost, cached_input_cost, output_cost, cache_creation_input_cost = (
        _effective_token_prices(route)
    )
    return ResolvedModelRoute(
        requested_tier=requested_tier,
        selected_tier=selected_tier,
        ordinal=ordinal,
        provider=route.provider,
        model=route.model,
        base_url=route.effective_base_url(),
        api_key_env=route.effective_api_key_env(),
        missing_env=_missing_env_names(route, env),
        reasoning_effort=route.reasoning_effort,
        max_output_tokens=route.max_output_tokens,
        output_token_limit_parameter=route.output_token_limit_parameter,
        input_cost_per_1m_tokens=input_cost,
        output_cost_per_1m_tokens=output_cost,
        timeout_seconds=route.timeout_seconds,
        max_retries=route.max_retries,
        cached_input_cost_per_1m_tokens=cached_input_cost,
        api_key_required=route._default_api_key_required(),
        cache_creation_input_cost_per_1m_tokens=cache_creation_input_cost,
    )


def _effective_token_prices(
    route: ModelRoute,
) -> tuple[float | None, float | None, float | None, float | None]:
    configured = (
        route.input_cost_per_1m_tokens,
        route.cached_input_cost_per_1m_tokens,
        route.output_cost_per_1m_tokens,
        route.cache_creation_input_cost_per_1m_tokens,
    )
    if any(value is not None for value in configured):
        return configured
    if route.base_url is not None:
        return configured
    known = provider_standard_token_prices(route.provider, route.model)
    if known is None:
        return configured
    cache_creation_cost = known.cache_creation_input_per_1m
    if cache_creation_cost is None and route.provider == "anthropic":
        cache_creation_cost = known.input_per_1m * ANTHROPIC_EPHEMERAL_CACHE_WRITE_MULTIPLIER
    return (
        known.input_per_1m,
        known.cached_input_per_1m,
        known.output_per_1m,
        cache_creation_cost,
    )


def _route_requires_accountable_pricing(route: ResolvedModelRoute) -> bool:
    return not route_is_nonbillable_local(route)


def route_is_nonbillable_local(route: ResolvedModelRoute) -> bool:
    """Return whether a built-in local provider is credentialless and loopback-only."""
    if route.provider not in LOCAL_PROVIDERS:
        return False
    if route.api_key_env is not None or route.api_key_required:
        return False
    hostname = (urlparse(route.base_url or "").hostname or "").lower().rstrip(".")
    if hostname == "localhost":
        return True
    try:
        return ip_address(hostname).is_loopback
    except ValueError:
        return False


def model_route_transport_issue(route: ResolvedModelRoute) -> str | None:
    if route.provider not in DIRECT_CHAT_PROVIDERS:
        return "unsupported_direct_provider"
    base_url = (route.base_url or "").rstrip("/")
    if route.provider == "custom_openai" and not base_url:
        return "custom_openai_base_url_required"
    if route.provider == "openai" and base_url and base_url != OPENAI_NATIVE_BASE_URL:
        return "openai_native_base_url_required"
    if route.provider == "anthropic" and base_url != ANTHROPIC_NATIVE_BASE_URL:
        return "anthropic_native_base_url_required"
    if route.provider == "abliteration" and base_url != ABLITERATION_NATIVE_BASE_URL:
        return "abliteration_native_base_url_required"
    if route.provider == "gemini" and base_url and base_url != GEMINI_OPENAI_BASE_URL:
        return "gemini_openai_base_url_required"
    return None


def model_route_transport_error(route: ResolvedModelRoute) -> str | None:
    issue = model_route_transport_issue(route)
    if issue == "unsupported_direct_provider":
        return (
            f"provider={route.provider} has no direct chat transport; "
            "use provider=custom_openai or provider=litellm with a configured gateway"
        )
    if issue == "custom_openai_base_url_required":
        return "provider=custom_openai requires an explicit base_url"
    if issue == "openai_native_base_url_required":
        return (
            f"provider=openai only supports {OPENAI_NATIVE_BASE_URL}; "
            "use provider=custom_openai for a gateway"
        )
    if issue == "anthropic_native_base_url_required":
        return (
            f"provider=anthropic only supports {ANTHROPIC_NATIVE_BASE_URL}; "
            "use provider=litellm for a gateway"
        )
    if issue == "abliteration_native_base_url_required":
        return (
            f"provider=abliteration only supports {ABLITERATION_NATIVE_BASE_URL}; "
            "use provider=custom_openai for a gateway"
        )
    if issue == "gemini_openai_base_url_required":
        return (
            f"provider=gemini only supports {GEMINI_OPENAI_BASE_URL}; "
            "use provider=custom_openai for a gateway"
        )
    return None


def _missing_env_names(route: ModelRoute, env: Mapping[str, str]) -> tuple[str, ...]:
    missing_names: list[str] = []
    for env_name in route.required_env_names():
        if not env.get(env_name):
            missing_names.append(env_name)
    return tuple(missing_names)


def _model_routes_summary_line(
    *,
    profile_name: str,
    tier: ModelTier,
    routes: Sequence[ResolvedModelRoute],
) -> str:
    selected_tier = _selected_tier_for_summary(routes, tier)
    ready_count = _ready_route_count(routes)
    return (
        f"[models] profile={profile_name} requested_tier={tier} "
        f"selected_tier={selected_tier} "
        f"routes={len(routes)} ready={ready_count}"
    )


def _selected_tier_for_summary(
    routes: Sequence[ResolvedModelRoute],
    requested_tier: ModelTier,
) -> ModelTier:
    if routes:
        return routes[0].selected_tier
    return requested_tier


def _ready_route_count(routes: Sequence[ResolvedModelRoute]) -> int:
    count = 0
    for route in routes:
        if route.ready:
            count += 1
    return count


def _model_route_detail_line(route: ResolvedModelRoute) -> str:
    parts = [
        f"[models:route] #{route.ordinal}",
        f"provider={route.provider}",
        f"model={route.model}",
        f"ready={str(route.ready).lower()}",
    ]
    if route.base_url is not None:
        parts.append(f"base_url={route.base_url}")
    if route.reasoning_effort is not None:
        parts.append(f"reasoning_effort={route.reasoning_effort}")
    if route.missing_env:
        missing_env = ",".join(route.missing_env)
        parts.append(f"missing_env={missing_env}")
    if route.missing_pricing:
        missing_pricing = ",".join(route.missing_pricing)
        parts.append(f"missing_pricing={missing_pricing}")
    if route.transport_issue is not None:
        parts.append(f"transport_issue={route.transport_issue}")
    return " ".join(parts)


def _read_raw_registry(path: Path | None) -> object:
    if path is None:
        return DEFAULT_MODEL_CONFIG
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _select_routes(
    profile: ModelProfile,
    tier: ModelTier,
) -> tuple[ModelTier, list[ModelRoute]]:
    direct_routes = profile.routes.get(tier)
    if direct_routes:
        return tier, direct_routes

    default_routes = profile.routes.get(profile.default_tier)
    if default_routes:
        return profile.default_tier, default_routes

    for fallback_tier in TIER_ORDER:
        fallback_routes = profile.routes.get(fallback_tier)
        if fallback_routes:
            return fallback_tier, fallback_routes

    message = "profile must define at least one route"
    raise ValueError(message)


def _expand_env_templates(value: object, env: Mapping[str, str]) -> object:
    if isinstance(value, str):
        return _expand_env_string(value, env)
    if isinstance(value, list):
        return _expand_env_list(value, env)
    if isinstance(value, dict):
        return _expand_env_mapping(value, env)
    return value


def _expand_env_string(value: str, env: Mapping[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        return _replace_env_template(match, env)

    return ENV_TEMPLATE.sub(replace, value)


def _expand_env_list(values: list[object], env: Mapping[str, str]) -> list[object]:
    expanded_values: list[object] = []
    for item in values:
        expanded_values.append(_expand_env_templates(item, env))
    return expanded_values


def _expand_env_mapping(
    values: dict[object, object],
    env: Mapping[str, str],
) -> dict[object, object]:
    expanded_values: dict[object, object] = {}
    for key, item in values.items():
        expanded_values[key] = _expand_env_templates(item, env)
    return expanded_values


def _replace_env_template(match: re.Match[str], env: Mapping[str, str]) -> str:
    name = match.group(1)
    default = match.group(2)
    if name in env:
        return env[name]
    if default is not None:
        return default
    return ""
