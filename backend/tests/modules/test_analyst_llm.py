"""The Anthropic provider against a mocked HTTP transport (real SDK, no network)."""

import json

import anthropic
import httpx2
import pytest

from koopa.modules.analyst.agent import SYSTEM_PROMPT
from koopa.modules.analyst.llm import (
    FALLBACK_BETA,
    AnthropicProvider,
    FakeProvider,
    LLMError,
    LLMRefusal,
    LLMRequest,
    build_provider,
)
from koopa.modules.analyst.settings import AnalystSettings
from koopa.modules.analyst.tools import TOOLS


def message(content, stop_reason="end_turn", **extra):
    return {
        "id": "msg_01",
        "type": "message",
        "role": "assistant",
        "model": "test-model",
        "content": content,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {
            "input_tokens": 120,
            "output_tokens": 30,
            "cache_read_input_tokens": 900,
            "cache_creation_input_tokens": 0,
        },
        **extra,
    }


class Transport:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests: list[dict] = []
        self.headers: list[dict] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(json.loads(request.content))
        self.headers.append(dict(request.headers))
        status, body = self.responses.pop(0)
        return httpx2.Response(status, json=body, request=request)


def provider(transport: Transport, **settings) -> AnthropicProvider:
    s = AnalystSettings(anthropic_api_key="sk-test", max_retries=0, **settings)
    client = anthropic.AsyncAnthropic(
        api_key="sk-test",
        max_retries=0,
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(transport)),
    )
    return AnthropicProvider(s, client=client)


async def test_tool_turn_params_caching_and_round_trip():
    transport = Transport(
        (
            200,
            message(
                [
                    {"type": "thinking", "thinking": "", "signature": "sig-abc"},
                    {"type": "text", "text": "Looking."},
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "search_findings",
                        "input": {"status": "open", "limit": 5},
                    },
                ],
                stop_reason="tool_use",
            ),
        ),
        (200, message([{"type": "text", "text": "Done [finding:x]"}])),
    )
    p = provider(transport)
    messages = [{"role": "user", "content": "what is open?"}]
    first = await p.complete(LLMRequest(system=SYSTEM_PROMPT, messages=messages, tools=TOOLS))
    assert first.stop_reason == "tool_use"
    assert first.text == "Looking."
    assert [(c.id, c.name, c.input) for c in first.tool_calls] == [
        ("toolu_1", "search_findings", {"status": "open", "limit": 5})
    ]
    assert first.usage.cache_read_input_tokens == 900 and first.usage.total == 1050

    body = transport.requests[0]
    assert body["model"] == "claude-opus-5-5"
    assert body["thinking"] == {"type": "adaptive"}
    assert body["output_config"] == {"effort": "medium"}
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert [t["name"] for t in body["tools"]] == [t.name for t in TOOLS]
    assert body["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert all(t["strict"] for t in body["tools"])
    assert "tool_choice" not in body
    assert body["fallbacks"] == "default"
    assert FALLBACK_BETA in transport.headers[0]["anthropic-beta"]

    # the assistant turn goes back unchanged (thinking block with its signature included)
    messages.append({"role": "assistant", "content": first.raw_content})
    messages.append(
        {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "{}"}],
        }
    )
    second = await p.complete(
        LLMRequest(system=SYSTEM_PROMPT, messages=messages, tools=TOOLS, allow_tools=False)
    )
    assert second.text == "Done [finding:x]"
    body2 = transport.requests[1]
    assert body2["tool_choice"] == {"type": "none"}
    sent = body2["messages"][1]["content"]
    assert sent[0]["type"] == "thinking" and sent[0]["signature"] == "sig-abc"
    assert sent[2]["type"] == "tool_use" and sent[2]["id"] == "toolu_1"
    # identical prefix: system and tools are byte-identical between turns (cache hits)
    assert body2["system"] == body["system"] and body2["tools"] == body["tools"]


async def test_structured_output_and_settings():
    transport = Transport((200, message([{"type": "text", "text": '{"a": 1}'}])))
    p = provider(transport, model="claude-sonnet-5-5", effort="high", fallbacks="")
    schema = {
        "type": "object",
        "properties": {"a": {"type": "integer"}},
        "required": ["a"],
        "additionalProperties": False,
    }
    resp = await p.complete(
        LLMRequest(system="s", messages=[{"role": "user", "content": "x"}], output_schema=schema)
    )
    assert resp.json() == {"a": 1}
    body = transport.requests[0]
    assert body["model"] == "claude-sonnet-5-5"
    assert body["output_config"] == {
        "effort": "high",
        "format": {"type": "json_schema", "schema": schema},
    }
    assert "fallbacks" not in body and "tools" not in body
    assert FALLBACK_BETA not in transport.headers[0].get("anthropic-beta", "")


async def test_refusal_and_errors():
    refusal = message(
        [], stop_reason="refusal", stop_details={"type": "refusal", "category": "cyber"}
    )
    p = provider(Transport((200, refusal)))
    with pytest.raises(LLMRefusal, match="cyber"):
        await p.complete(LLMRequest(system="s", messages=[{"role": "user", "content": "x"}]))

    err = {"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}
    p = provider(Transport((429, err)))
    with pytest.raises(LLMError) as exc:
        await p.complete(LLMRequest(system="s", messages=[{"role": "user", "content": "x"}]))
    assert exc.value.retryable

    err = {"type": "error", "error": {"type": "authentication_error", "message": "bad key"}}
    p = provider(Transport((401, err)))
    with pytest.raises(LLMError, match="API key") as exc:
        await p.complete(LLMRequest(system="s", messages=[{"role": "user", "content": "x"}]))
    assert not exc.value.retryable


def test_build_provider_needs_a_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("KOOPA_ANTHROPIC_API_KEY", raising=False)
    assert build_provider(AnalystSettings()) is None
    monkeypatch.setenv("KOOPA_ANTHROPIC_API_KEY", "sk-from-env")
    s = AnalystSettings()
    assert s.api_key() == "sk-from-env"
    assert isinstance(build_provider(s), AnthropicProvider)
    monkeypatch.setenv("KOOPA_ANALYST_PROVIDER", "none")
    assert build_provider(AnalystSettings()) is None
    assert "sk-from-env" not in repr(s)  # the key is a secret


async def test_fake_provider_records_and_exhausts():
    fake = FakeProvider([FakeProvider.text("hi")])
    r = await fake.complete(LLMRequest(system="s", messages=[{"role": "user", "content": "q"}]))
    assert r.text == "hi" and r.raw_content == [{"type": "text", "text": "hi"}]
    assert fake.requests[0].messages == [{"role": "user", "content": "q"}]
    with pytest.raises(LLMError, match="exhausted"):
        await fake.complete(LLMRequest(system="s", messages=[]))


async def test_litellm_provider_translates_messages_tools_and_response(monkeypatch):
    import sys
    import types
    from types import SimpleNamespace

    from koopa.modules.analyst.llm import LiteLLMProvider

    captured: dict = {}

    class FakeLitellm(types.ModuleType):
        async def acompletion(self, **params):
            captured.update(params)
            return SimpleNamespace(
                model="openai/gpt-4o-mini",
                choices=[
                    SimpleNamespace(
                        finish_reason="tool_calls",
                        message=SimpleNamespace(
                            content="Looking.",
                            tool_calls=[
                                SimpleNamespace(
                                    id="call_1",
                                    function=SimpleNamespace(
                                        name="search_findings",
                                        arguments=json.dumps({"status": "open", "limit": 5}),
                                    ),
                                )
                            ],
                        ),
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=120, completion_tokens=30),
            )

    monkeypatch.setitem(sys.modules, "litellm", FakeLitellm("litellm"))
    s = AnalystSettings(
        provider="litellm",
        model="openai/gpt-4o-mini",
        litellm_api_key="k-test",
        litellm_base_url="http://localhost:9999/v1",
    )
    assert s.llm_enabled
    p = build_provider(s)
    assert isinstance(p, LiteLLMProvider)
    messages = [
        {"role": "user", "content": "what is open?"},
        {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "Looking."},
                {
                    "type": "tool_use",
                    "id": "call_1",
                    "name": "search_findings",
                    "input": {"status": "open", "limit": 5},
                },
            ],
        },
        {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "call_1", "content": "{}"}],
        },
    ]
    resp = await p.complete(LLMRequest(system="sys", messages=messages, tools=TOOLS))
    assert resp.text == "Looking."
    assert [(c.id, c.name, c.input) for c in resp.tool_calls] == [
        ("call_1", "search_findings", {"status": "open", "limit": 5})
    ]
    assert resp.stop_reason == "tool_use"
    assert resp.usage.input_tokens == 120 and resp.usage.output_tokens == 30
    assert resp.model == "openai/gpt-4o-mini"
    assert captured["api_key"] == "k-test"
    assert captured["api_base"] == "http://localhost:9999/v1"
    assert captured["messages"][0] == {"role": "system", "content": "sys"}
    assert captured["messages"][1] == {"role": "user", "content": "what is open?"}
    assert captured["messages"][2]["tool_calls"][0]["function"]["name"] == "search_findings"
    assert captured["messages"][3] == {"role": "tool", "tool_call_id": "call_1", "content": "{}"}
    assert captured["tools"][0]["function"]["name"] == "search_findings"
    assert resp.raw_content[0] == {"type": "text", "text": "Looking."}
    assert resp.raw_content[1]["type"] == "tool_use"


async def test_openai_compat_provider_payload_and_response():
    from koopa.modules.analyst.llm import OpenAICompatProvider

    captured: dict = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content)
        return httpx2.Response(
            200,
            json={
                "model": "gemini-4-neon-low",
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "role": "assistant",
                            "content": "Looking.",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "search_findings",
                                        "arguments": json.dumps({"status": "open", "limit": 5}),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 120, "completion_tokens": 30},
            },
        )

    s = AnalystSettings(
        provider="openai",
        model="gemini-4-neon-low",
        openai_base_url="https://api.appliedaicreative.shop/v1",
        openai_api_key="k-test",
    )
    assert s.llm_enabled
    p = build_provider(s)
    assert isinstance(p, OpenAICompatProvider)
    client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    p._client = client
    messages = [
        {"role": "user", "content": "what is open?"},
        {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "Looking."},
                {
                    "type": "tool_use",
                    "id": "call_1",
                    "name": "search_findings",
                    "input": {"status": "open", "limit": 5},
                },
            ],
        },
        {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "call_1", "content": "{}"}],
        },
    ]
    resp = await p.complete(LLMRequest(system="sys", messages=messages, tools=TOOLS))
    assert resp.text == "Looking."
    assert [(c.id, c.name, c.input) for c in resp.tool_calls] == [
        ("call_1", "search_findings", {"status": "open", "limit": 5})
    ]
    assert resp.stop_reason == "tool_use"
    assert resp.usage.input_tokens == 120 and resp.usage.output_tokens == 30
    assert captured["url"] == "https://api.appliedaicreative.shop/v1/chat/completions"
    assert captured["auth"] == "Bearer k-test"
    body = captured["body"]
    assert body["model"] == "gemini-4-neon-low"
    assert body["messages"][0] == {"role": "system", "content": "sys"}
    assert body["messages"][1] == {"role": "user", "content": "what is open?"}
    assert body["messages"][2]["tool_calls"][0]["function"]["name"] == "search_findings"
    assert body["messages"][3] == {"role": "tool", "tool_call_id": "call_1", "content": "{}"}
    assert body["tools"][0]["function"]["name"] == "search_findings"
    assert resp.raw_content[1]["type"] == "tool_use"
    await client.aclose()


def test_litellm_settings_and_params(monkeypatch):
    from koopa.modules.analyst.llm import LiteLLMProvider

    s = AnalystSettings(
        provider="litellm", model="ollama/llama3.1", litellm_base_url="http://ollama:11434"
    )
    assert s.llm_enabled
    assert not AnalystSettings(provider="litellm", model="openai/gpt-4o-mini").llm_enabled
    p = LiteLLMProvider(s)
    schema = {"type": "object", "properties": {"a": {"type": "integer"}}}
    params = p.build_params(
        LLMRequest(
            system="s",
            messages=[{"role": "user", "content": "x"}],
            tools=TOOLS,
            allow_tools=False,
            output_schema=schema,
        )
    )
    assert params["tool_choice"] == "none"
    assert params["response_format"]["json_schema"]["schema"] == schema
    assert "api_key" not in params
    assert params["api_base"] == "http://ollama:11434"
