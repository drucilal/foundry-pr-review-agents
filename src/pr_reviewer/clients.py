"""Dual-cloud MAF BaseChatClient adapters: Anthropic direct API and Azure AI Foundry (Entra IAM)."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import httpx
from agent_framework import BaseChatClient, ChatResponse, Message, UsageDetails
from pydantic import BaseModel

from pr_reviewer.middleware import SpendLedger

DEFAULT_MODEL = "claude-haiku-5-5"


@dataclass(frozen=True)
class ModelPrice:
    """US dollars per million tokens."""

    input: float
    output: float
    cache_read: float

    @property
    def cache_write(self) -> float:
        return self.input * 1.25


PRICES: dict[str, ModelPrice] = {
    "claude-haiku-5-5": ModelPrice(input=0.10, output=0.50, cache_read=0.01),
    "claude-sonnet-5-5": ModelPrice(input=2.00, output=10.00, cache_read=0.10),
    "gpt-4o-mini": ModelPrice(input=0.15, output=0.60, cache_read=0.075),
    "gpt-4o": ModelPrice(input=2.50, output=10.00, cache_read=1.25),
}


def estimate_cost_usd(
    model: str,
    *,
    input_tokens: int,
    output_tokens: int,
    cache_write_tokens: int = 0,
    cache_read_tokens: int = 0,
) -> float:
    price = PRICES.get(model, ModelPrice(input=0.15, output=0.60, cache_read=0.075))
    return (
        input_tokens * price.input
        + cache_write_tokens * price.cache_write
        + cache_read_tokens * price.cache_read
        + output_tokens * price.output
    ) / 1_000_000


def _split_instructions_and_user(
    messages: Sequence[Message], options: Mapping[str, Any]
) -> tuple[str, list[dict[str, str]]]:
    instructions = str(options.get("instructions") or "").strip()
    sys_parts: list[str] = [instructions] if instructions else []
    turns: list[dict[str, str]] = []
    for msg in messages:
        role = str(msg.role)
        text = msg.text or ""
        if role == "system":
            if text:
                sys_parts.append(text)
        else:
            turns.append(
                {"role": role if role in ("user", "assistant") else "user", "content": text}
            )
    if not turns:
        turns.append({"role": "user", "content": "Review the provided diff."})
    return "\n\n".join(p for p in sys_parts if p), turns


class AnthropicChatClient(BaseChatClient):
    """MAF BaseChatClient backed by Anthropic messages.parse with ephemeral prompt caching."""

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        *,
        ledger: SpendLedger | None = None,
        client: Any = None,
        max_tokens: int = 2048,
    ) -> None:
        super().__init__()
        self.model = model
        self._ledger = ledger
        self._max_tokens = max_tokens
        if client is None:
            import anthropic

            client = anthropic.AsyncAnthropic(max_retries=5)
        self._client = client

    async def _inner_get_response(
        self,
        *,
        messages: Sequence[Message],
        stream: bool,
        options: Mapping[str, Any],
        **kwargs: Any,
    ) -> ChatResponse:
        system_text, turns = _split_instructions_and_user(messages, options)
        response_format = options.get("response_format")
        max_tokens = int(options.get("max_tokens") or self._max_tokens)
        started = time.perf_counter()

        system_blocks = (
            [{"type": "text", "text": system_text, "cache_control": {"type": "ephemeral"}}]
            if system_text
            else []
        )

        if isinstance(response_format, type) and issubclass(response_format, BaseModel):
            resp = await self._client.messages.parse(
                model=self.model,
                max_tokens=max_tokens,
                system=system_blocks,
                messages=turns,
                output_format=response_format,
            )
            parsed = resp.parsed_output
            text_out = parsed.model_dump_json() if parsed is not None else "{}"
        else:
            resp = await self._client.messages.create(
                model=self.model,
                max_tokens=max_tokens,
                system=system_blocks,
                messages=turns,
            )
            parsed = None
            text_out = "".join(getattr(b, "text", "") for b in resp.content)

        latency_ms = round((time.perf_counter() - started) * 1000)
        usage = resp.usage
        in_tok = int(usage.input_tokens or 0)
        out_tok = int(usage.output_tokens or 0)
        cache_write = int(getattr(usage, "cache_creation_input_tokens", 0) or 0)
        cache_read = int(getattr(usage, "cache_read_input_tokens", 0) or 0)
        cost = estimate_cost_usd(
            self.model,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cache_write_tokens=cache_write,
            cache_read_tokens=cache_read,
        )
        if self._ledger is not None:
            self._ledger.record(
                agent_name=str(options.get("metadata", {}).get("agent_name", "agent")),
                model=self.model,
                input_tokens=in_tok,
                output_tokens=out_tok,
                cost_usd=cost,
                latency_ms=latency_ms,
            )

        return ChatResponse(
            messages=[Message(role="assistant", contents=[text_out])],
            model=self.model,
            value=parsed,
            usage_details=UsageDetails(
                input_token_count=in_tok,
                output_token_count=out_tok,
                total_token_count=in_tok + out_tok,
                cache_creation_input_token_count=cache_write,
                cache_read_input_token_count=cache_read,
            ),
            additional_properties={"cost_usd": cost, "latency_ms": latency_ms},
        )


class AzureFoundryChatClient(BaseChatClient):
    """MAF BaseChatClient targeting Azure AI Foundry via Entra DefaultAzureCredential."""

    COGNITIVE_SCOPE = "https://cognitiveservices.azure.com/.default"

    def __init__(
        self,
        *,
        endpoint: str | None = None,
        deployment: str | None = None,
        api_version: str = "2024-10-21",
        credential: Any = None,
        http_client: httpx.AsyncClient | None = None,
        ledger: SpendLedger | None = None,
        timeout_seconds: float = 45.0,
    ) -> None:
        super().__init__()
        self.endpoint = (endpoint or os.environ.get("AZURE_AI_PROJECT_ENDPOINT", "")).rstrip("/")
        self.deployment = deployment or os.environ.get("AZURE_AI_MODEL_DEPLOYMENT", "gpt-4o-mini")
        if not self.endpoint:
            raise ValueError("AZURE_AI_PROJECT_ENDPOINT must be set for AzureFoundryChatClient")
        self.api_version = api_version
        self._ledger = ledger
        self._timeout = timeout_seconds
        self._http = http_client
        if credential is None:
            from azure.identity.aio import DefaultAzureCredential

            credential = DefaultAzureCredential()
        self._credential = credential

    async def _inner_get_response(
        self,
        *,
        messages: Sequence[Message],
        stream: bool,
        options: Mapping[str, Any],
        **kwargs: Any,
    ) -> ChatResponse:
        system_text, turns = _split_instructions_and_user(messages, options)
        api_messages: list[dict[str, str]] = []
        if system_text:
            api_messages.append({"role": "system", "content": system_text})
        api_messages.extend(turns)

        payload: dict[str, Any] = {
            "messages": api_messages,
            "max_tokens": int(options.get("max_tokens") or 2048),
        }
        response_format = options.get("response_format")
        is_pydantic = isinstance(response_format, type) and issubclass(response_format, BaseModel)
        if is_pydantic:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": response_format.__name__,
                    "schema": response_format.model_json_schema(),
                },
            }

        token = await self._credential.get_token(self.COGNITIVE_SCOPE)
        url = (
            f"{self.endpoint}/openai/deployments/{self.deployment}/chat/completions"
            f"?api-version={self.api_version}"
        )
        headers = {"Authorization": f"Bearer {token.token}", "Content-Type": "application/json"}

        started = time.perf_counter()
        if self._http is not None:
            resp = await self._http.post(url, json=payload, headers=headers, timeout=self._timeout)
        else:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(url, json=payload, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        latency_ms = round((time.perf_counter() - started) * 1000)

        text_out = data["choices"][0]["message"]["content"] or ""
        parsed = response_format.model_validate(json.loads(text_out)) if is_pydantic else None
        usage = data.get("usage") or {}
        in_tok = int(usage.get("prompt_tokens", 0))
        out_tok = int(usage.get("completion_tokens", 0))
        cost = estimate_cost_usd(self.deployment, input_tokens=in_tok, output_tokens=out_tok)
        if self._ledger is not None:
            self._ledger.record(
                agent_name=str(options.get("metadata", {}).get("agent_name", "agent")),
                model=self.deployment,
                input_tokens=in_tok,
                output_tokens=out_tok,
                cost_usd=cost,
                latency_ms=latency_ms,
            )
        return ChatResponse(
            messages=[Message(role="assistant", contents=[text_out])],
            model=self.deployment,
            value=parsed,
            usage_details=UsageDetails(
                input_token_count=in_tok,
                output_token_count=out_tok,
                total_token_count=in_tok + out_tok,
            ),
            additional_properties={"cost_usd": cost, "latency_ms": latency_ms},
        )


def build_chat_client(
    *,
    provider: str = "anthropic",
    model: str = DEFAULT_MODEL,
    ledger: SpendLedger | None = None,
) -> BaseChatClient:
    if provider == "anthropic":
        return AnthropicChatClient(model=model, ledger=ledger)
    if provider == "azure-foundry":
        return AzureFoundryChatClient(deployment=model, ledger=ledger)
    raise ValueError(f"unknown provider {provider!r} (expected 'anthropic' or 'azure-foundry')")
