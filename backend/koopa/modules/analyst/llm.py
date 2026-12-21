"""LLM provider interface, the Anthropic (Claude) implementation and a scripted fake.

Messages use the Anthropic Messages API shape (``role`` + content blocks) as the common
format; a provider for another model (for example a local model behind an
OpenAI-compatible server) translates from it. Assistant turns are appended back to the
conversation exactly as the provider returned them (``LLMResponse.raw_content``), which keeps
thinking blocks and tool-use IDs intact.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

import httpx

from koopa.modules.analyst.settings import AnalystSettings

log = logging.getLogger("koopa.analyst.llm")

FALLBACK_BETA = "server-side-fallback-2026-07-01"


class LLMError(RuntimeError):
    """The provider failed (network, authentication, rate limit, server error)."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


class LLMRefusal(LLMError):
    """The model declined the request (``stop_reason == "refusal"``)."""


class LLMUnavailable(LLMError):
    """No provider is configured."""


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
            "strict": True,
        }


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0

    @property
    def total(self) -> int:
        return (
            self.input_tokens
            + self.output_tokens
            + self.cache_read_input_tokens
            + self.cache_creation_input_tokens
        )

    def add(self, other: Usage) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_input_tokens += other.cache_read_input_tokens
        self.cache_creation_input_tokens += other.cache_creation_input_tokens

    def as_dict(self) -> dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_input_tokens": self.cache_read_input_tokens,
            "cache_creation_input_tokens": self.cache_creation_input_tokens,
        }


@dataclass
class LLMRequest:
    system: str
    messages: list[dict[str, Any]]
    tools: Sequence[ToolSpec] = ()
    allow_tools: bool = True  # False: tools stay declared (cache) but cannot be called
    output_schema: dict[str, Any] | None = None  # JSON schema for structured output
    max_tokens: int | None = None


@dataclass
class LLMResponse:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "end_turn"
    usage: Usage = field(default_factory=Usage)
    model: str = ""
    raw_content: list[Any] = field(default_factory=list)

    def json(self) -> Any:
        """The text parsed as JSON (structured output)."""
        try:
            return json.loads(self.text)
        except json.JSONDecodeError as exc:
            raise LLMError(f"model returned invalid JSON: {exc}") from exc


@runtime_checkable
class LLMProvider(Protocol):
    name: str
    model: str

    async def complete(self, request: LLMRequest) -> LLMResponse: ...


# ---------------------------------------------------------------- Anthropic (Claude)


class AnthropicProvider:
    """Claude through the Anthropic Messages API.

    * prompt caching: the tool definitions and the system prompt carry ``cache_control``
      breakpoints, so repeated turns of the tool loop read them from the cache;
    * adaptive thinking and a configurable effort level;
    * the server-side refusal fallback (``fallbacks``) unless disabled in settings.
    """

    name = "anthropic"

    def __init__(self, settings: AnalystSettings, client: Any | None = None) -> None:
        self.settings = settings
        self.model = settings.model
        if client is None:
            try:
                import anthropic
            except ImportError as exc:  # pragma: no cover - depends on installed extras
                raise LLMUnavailable(
                    "the 'anthropic' package is not installed (pip install 'koopa[analyst]')"
                ) from exc
            client = anthropic.AsyncAnthropic(
                api_key=settings.api_key(),
                base_url=settings.anthropic_base_url,
                timeout=settings.timeout,
                max_retries=settings.max_retries,
            )
        self._client = client

    def build_params(self, request: LLMRequest) -> dict[str, Any]:
        output_config: dict[str, Any] = {"effort": self.settings.effort}
        if request.output_schema is not None:
            output_config["format"] = {"type": "json_schema", "schema": request.output_schema}
        params: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_tokens or self.settings.max_tokens,
            "system": [
                {"type": "text", "text": request.system, "cache_control": {"type": "ephemeral"}}
            ],
            "messages": request.messages,
            "thinking": {"type": "adaptive"},
            "output_config": output_config,
        }
        if request.tools:
            tools = [t.as_dict() for t in request.tools]
            tools[-1]["cache_control"] = {"type": "ephemeral"}
            params["tools"] = tools
            if not request.allow_tools:
                params["tool_choice"] = {"type": "none"}
        if self.settings.fallbacks:
            params["betas"] = [FALLBACK_BETA]
            params["fallbacks"] = self.settings.fallbacks
        return params

    async def complete(self, request: LLMRequest) -> LLMResponse:
        import anthropic

        params = self.build_params(request)
        try:
            resp = await self._client.beta.messages.create(**params)
        except anthropic.AuthenticationError as exc:
            raise LLMError("LLM provider rejected the API key") from exc
        except anthropic.PermissionDeniedError as exc:
            raise LLMError("LLM provider denied the request (permissions)") from exc
        except anthropic.NotFoundError as exc:
            raise LLMError(f"LLM model or endpoint not found ({self.model})") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("LLM provider rate limit reached", retryable=True) from exc
        except anthropic.BadRequestError as exc:
            raise LLMError(f"LLM request rejected: {exc.message}") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(
                f"LLM provider error ({exc.status_code})", retryable=exc.status_code >= 500
            ) from exc
        except anthropic.APIConnectionError as exc:  # includes timeouts
            raise LLMError("could not reach the LLM provider", retryable=True) from exc
        return _from_anthropic(resp)


def _from_anthropic(resp: Any) -> LLMResponse:
    usage = Usage(
        input_tokens=getattr(resp.usage, "input_tokens", 0) or 0,
        output_tokens=getattr(resp.usage, "output_tokens", 0) or 0,
        cache_read_input_tokens=getattr(resp.usage, "cache_read_input_tokens", 0) or 0,
        cache_creation_input_tokens=getattr(resp.usage, "cache_creation_input_tokens", 0) or 0,
    )
    if resp.stop_reason == "refusal":
        details = getattr(resp, "stop_details", None)
        category = getattr(details, "category", None) if details else None
        raise LLMRefusal(f"the model declined the request (category: {category or 'unknown'})")
    texts, calls = [], []
    for block in resp.content:
        if block.type == "text":
            texts.append(block.text)
        elif block.type == "tool_use":
            calls.append(ToolCall(block.id, block.name, dict(block.input or {})))
    return LLMResponse(
        text="".join(texts),
        tool_calls=calls,
        stop_reason=resp.stop_reason or "end_turn",
        usage=usage,
        model=getattr(resp, "model", "") or "",
        raw_content=list(resp.content),
    )


# ---------------------------------------------------------------- OpenAI-compatible helpers


def openai_messages(request: LLMRequest) -> list[dict[str, Any]]:
    """Translate Anthropic-style messages to OpenAI chat-completions messages."""
    out: list[dict[str, Any]] = [{"role": "system", "content": request.system}]
    for msg in request.messages:
        role = msg.get("role", "user")
        content = msg.get("content")
        if isinstance(content, str):
            out.append({"role": role, "content": content})
            continue
        blocks = content if isinstance(content, list) else []
        if role == "assistant":
            texts = [
                b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"
            ]
            calls = []
            for b in blocks:
                if isinstance(b, dict) and b.get("type") == "tool_use":
                    calls.append(
                        {
                            "id": b.get("id", ""),
                            "type": "function",
                            "function": {
                                "name": b.get("name", ""),
                                "arguments": json.dumps(b.get("input") or {}),
                            },
                        }
                    )
            entry: dict[str, Any] = {"role": "assistant", "content": "".join(texts) or None}
            if calls:
                entry["tool_calls"] = calls
            out.append(entry)
            continue
        texts = []
        images = []
        for b in blocks:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "image":
                src = b.get("source") or {}
                url = f"data:{src.get('media_type', 'image/png')};base64,{src.get('data', '')}"
                images.append({"type": "image_url", "image_url": {"url": url}})
            elif b.get("type") == "tool_result":
                raw = b.get("content")
                text = raw if isinstance(raw, str) else json.dumps(raw)
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": b.get("tool_use_id", ""),
                        "content": text,
                    }
                )
            elif b.get("type") == "text":
                texts.append(str(b.get("text") or ""))
        if images:
            parts = [{"type": "text", "text": "\n".join(texts)}] if texts else []
            out.append({"role": "user", "content": parts + images})
        elif texts:
            out.append({"role": "user", "content": "\n".join(texts)})
    return out


def openai_tools(request: LLMRequest) -> dict[str, Any]:
    if not request.tools:
        return {}
    payload: dict[str, Any] = {
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                },
            }
            for t in request.tools
        ]
    }
    if not request.allow_tools:
        payload["tool_choice"] = "none"
    return payload


def _from_openai_json(body: Any) -> LLMResponse:
    if not isinstance(body, dict):
        raise LLMError("LLM provider returned invalid JSON")
    choices = body.get("choices") or []
    choice = choices[0] if choices else {}
    message = choice.get("message") or {}
    text = message.get("content") or ""
    if isinstance(text, list):
        text = "".join(str(b.get("text") or "") for b in text if isinstance(b, dict))
    calls: list[ToolCall] = []
    blocks: list[dict[str, Any]] = []
    if text:
        blocks.append({"type": "text", "text": text})
    for i, tc in enumerate(message.get("tool_calls") or []):
        fn = tc.get("function") or {}
        name = str(fn.get("name") or "")
        raw_args = fn.get("arguments")
        try:
            args = (
                json.loads(raw_args) if isinstance(raw_args, str) and raw_args else (raw_args or {})
            )
        except json.JSONDecodeError:
            args = {}
        if not isinstance(args, dict):
            args = {}
        cid = str(tc.get("id") or f"call_{i}")
        calls.append(ToolCall(cid, name, args))
        blocks.append({"type": "tool_use", "id": cid, "name": name, "input": args})
    usage_raw = body.get("usage") or {}
    usage = Usage(
        input_tokens=int(usage_raw.get("prompt_tokens") or 0),
        output_tokens=int(usage_raw.get("completion_tokens") or 0),
    )
    finish = str(choice.get("finish_reason") or "stop")
    stop_reason = "tool_use" if calls else ("max_tokens" if finish == "length" else "end_turn")
    return LLMResponse(
        text=text or "",
        tool_calls=calls,
        stop_reason=stop_reason,
        usage=usage,
        model=str(body.get("model") or ""),
        raw_content=blocks,
    )


class OpenAICompatProvider:
    """Any OpenAI-compatible ``/chat/completions`` endpoint (Gemini proxies, vLLM, Groq, ...)."""

    name = "openai"

    def __init__(self, settings: AnalystSettings, client: Any | None = None) -> None:
        self.settings = settings
        self.model = settings.model
        self.base_url = (settings.openai_base_url or "https://api.openai.com/v1").rstrip("/")
        self._client = client

    def build_payload(self, request: LLMRequest) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": openai_messages(request),
            "max_tokens": request.max_tokens or self.settings.max_tokens,
        }
        payload.update(openai_tools(request))
        if request.output_schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "output",
                    "schema": request.output_schema,
                    "strict": True,
                },
            }
        return payload

    async def complete(self, request: LLMRequest) -> LLMResponse:
        key = self.settings.openai_key()
        if not key:
            raise LLMUnavailable(
                "OpenAI-compatible provider has no API key (set KOOPA_OPENAI_API_KEY)"
            )
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        url = f"{self.base_url}/chat/completions"
        payload = self.build_payload(request)
        attempts = self.settings.max_retries + 1
        for attempt in range(attempts):
            try:
                if self._client is not None:
                    resp = await self._client.post(url, headers=headers, json=payload)
                else:
                    async with httpx.AsyncClient(timeout=self.settings.timeout) as client:
                        resp = await client.post(url, headers=headers, json=payload)
                if resp.status_code in (401, 403):
                    raise LLMError("LLM provider rejected the API key")
                if resp.status_code == 404:
                    raise LLMError(f"LLM model or endpoint not found ({self.model})")
                if resp.status_code == 429:
                    raise LLMError("LLM provider rate limit reached", retryable=True)
                if resp.status_code >= 500:
                    raise LLMError(f"LLM provider error ({resp.status_code})", retryable=True)
                if resp.status_code >= 400:
                    raise LLMError(f"LLM request rejected ({resp.status_code}): {resp.text[:300]}")
                try:
                    body = resp.json()
                except ValueError as exc:
                    raise LLMError("LLM provider returned non-JSON response") from exc
                return _from_openai_json(body)
            except LLMError as exc:
                if not exc.retryable or attempt == attempts - 1:
                    raise
                await asyncio.sleep(min(2**attempt, 10))
            except httpx.HTTPError as exc:
                if attempt == attempts - 1:
                    raise LLMError(
                        f"could not reach the LLM provider: {type(exc).__name__}: {exc}",
                        retryable=True,
                    ) from exc
                await asyncio.sleep(min(2**attempt, 10))
        raise LLMError("LLM provider failed")


# ---------------------------------------------------------------- LiteLLM (multi-provider)


class LiteLLMProvider:
    """Any LiteLLM-supported model (OpenAI, Gemini, Groq, Ollama, ...) via chat completions."""

    name = "litellm"

    def __init__(self, settings: AnalystSettings) -> None:
        self.settings = settings
        self.model = settings.model

    def _messages(self, request: LLMRequest) -> list[dict[str, Any]]:
        return openai_messages(request)

    def build_params(self, request: LLMRequest) -> dict[str, Any]:
        params: dict[str, Any] = {
            "model": self.model,
            "messages": self._messages(request),
            "max_tokens": request.max_tokens or self.settings.max_tokens,
        }
        if request.tools:
            params["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.input_schema,
                    },
                }
                for t in request.tools
            ]
            if not request.allow_tools:
                params["tool_choice"] = "none"
        if request.output_schema is not None:
            params["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "output",
                    "schema": request.output_schema,
                    "strict": True,
                },
            }
        key = self.settings.litellm_key()
        if key:
            params["api_key"] = key
        if self.settings.litellm_base_url:
            params["api_base"] = self.settings.litellm_base_url
        return params

    async def complete(self, request: LLMRequest) -> LLMResponse:
        try:
            import litellm
        except ImportError as exc:  # pragma: no cover - depends on installed extras
            raise LLMUnavailable(
                "the 'litellm' package is not installed (pip install 'koopa[analyst]')"
            ) from exc
        params = self.build_params(request)
        try:
            resp = await litellm.acompletion(**params)
        except Exception as exc:  # litellm surfaces many provider-specific errors
            low = str(exc).lower()
            retryable = any(w in low for w in ("rate limit", "timeout", "connection", "temporar"))
            raise LLMError(
                f"LLM provider error: {type(exc).__name__}: {exc}", retryable=retryable
            ) from exc
        return _from_litellm(resp)


def _from_litellm(resp: Any) -> LLMResponse:
    choice = resp.choices[0] if getattr(resp, "choices", None) else None
    message = getattr(choice, "message", None)
    text = getattr(message, "content", None) or ""
    raw_calls = getattr(message, "tool_calls", None) or []
    calls: list[ToolCall] = []
    blocks: list[dict[str, Any]] = []
    if text:
        blocks.append({"type": "text", "text": text})
    for tc in raw_calls:
        fn = getattr(tc, "function", None)
        name = getattr(fn, "name", "") if fn is not None else ""
        raw_args = getattr(fn, "arguments", None) if fn is not None else None
        try:
            args = (
                json.loads(raw_args) if isinstance(raw_args, str) and raw_args else (raw_args or {})
            )
        except json.JSONDecodeError:
            args = {}
        if not isinstance(args, dict):
            args = {}
        call_id = getattr(tc, "id", "") or f"call_{len(calls)}"
        calls.append(ToolCall(call_id, name, args))
        blocks.append({"type": "tool_use", "id": call_id, "name": name, "input": args})
    usage_raw = getattr(resp, "usage", None)
    usage = Usage(
        input_tokens=int(getattr(usage_raw, "prompt_tokens", 0) or 0),
        output_tokens=int(getattr(usage_raw, "completion_tokens", 0) or 0),
    )
    finish = getattr(choice, "finish_reason", None) or "stop"
    stop_reason = "tool_use" if calls else ("max_tokens" if finish == "length" else "end_turn")
    return LLMResponse(
        text=text or "",
        tool_calls=calls,
        stop_reason=stop_reason,
        usage=usage,
        model=str(getattr(resp, "model", "") or ""),
        raw_content=blocks,
    )


# ---------------------------------------------------------------- scripted fake (tests)

ScriptStep = LLMResponse | Callable[[LLMRequest], LLMResponse]


class FakeProvider:
    """Replays a script of responses; each step is a response or a function of the request.

    Every request is recorded in ``requests`` so tests can check what the model was sent.
    """

    name = "fake"

    def __init__(self, script: Sequence[ScriptStep] = (), model: str = "fake-model") -> None:
        self.script = list(script)
        self.model = model
        self.requests: list[LLMRequest] = []

    async def complete(self, request: LLMRequest) -> LLMResponse:
        # snapshot the messages: the caller keeps appending to the same list
        self.requests.append(
            LLMRequest(
                system=request.system,
                messages=json.loads(json.dumps(request.messages, default=str)),
                tools=request.tools,
                allow_tools=request.allow_tools,
                output_schema=request.output_schema,
                max_tokens=request.max_tokens,
            )
        )
        if not self.script:
            raise LLMError("fake provider: script exhausted")
        step = self.script.pop(0)
        resp = step(request) if callable(step) else step
        if isinstance(resp, Exception):
            raise resp
        if not resp.raw_content:
            resp.raw_content = _fake_blocks(resp)
        resp.model = resp.model or self.model
        return resp

    # helpers to build script steps
    @staticmethod
    def text(text: str, **usage: int) -> LLMResponse:
        return LLMResponse(text=text, usage=Usage(**usage) if usage else Usage(10, 10))

    @staticmethod
    def tools(*calls: tuple[str, dict[str, Any]], text: str = "") -> LLMResponse:
        return LLMResponse(
            text=text,
            tool_calls=[ToolCall(f"toolu_{i:02d}_{n}", n, a) for i, (n, a) in enumerate(calls)],
            stop_reason="tool_use",
            usage=Usage(10, 10),
        )

    @staticmethod
    def json(data: Any) -> LLMResponse:
        return LLMResponse(text=json.dumps(data), usage=Usage(10, 10))


def _fake_blocks(resp: LLMResponse) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    if resp.text:
        blocks.append({"type": "text", "text": resp.text})
    for c in resp.tool_calls:
        blocks.append({"type": "tool_use", "id": c.id, "name": c.name, "input": c.input})
    return blocks


def tool_results(request: LLMRequest) -> list[dict[str, Any]]:
    """The tool results of the last user turn of ``request`` (parsed when JSON)."""
    out: list[dict[str, Any]] = []
    if not request.messages or request.messages[-1]["role"] != "user":
        return out
    content = request.messages[-1]["content"]
    if isinstance(content, str):
        return out
    for block in content:
        if isinstance(block, dict) and block.get("type") == "tool_result":
            raw = block.get("content")
            text = raw if isinstance(raw, str) else json.dumps(raw)
            try:
                parsed: Any = json.loads(text)
            except json.JSONDecodeError:
                parsed = text
            out.append(
                {
                    "tool_use_id": block["tool_use_id"],
                    "result": parsed,
                    "error": block.get("is_error"),
                }
            )
    return out


def build_provider(settings: AnalystSettings) -> LLMProvider | None:
    """The configured provider, or ``None`` when no LLM is configured."""
    if not settings.llm_enabled:
        return None
    if settings.provider == "anthropic":
        return AnthropicProvider(settings)
    if settings.provider == "litellm":
        return LiteLLMProvider(settings)
    if settings.provider == "openai":
        return OpenAICompatProvider(settings)
    return None  # pragma: no cover
