"""Collector plugin interface. Every intelligence module ships collectors that emit RawEvents."""

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol, runtime_checkable

from koopa.core.models.enums import Module
from koopa.core.pipeline.events import RawEvent


class NotConfigured(Exception):
    """Raised when a collector is missing required config (path, credentials, …).

    The scheduler records these runs as ``skipped``, not ``error``.
    """


class SourceFailed(Exception):
    """Collector completed partial work but an upstream source failed.

    Events already emitted should still be published; the scheduler records ``error``.
    """


@dataclass
class CollectorContext:
    tenant_id: uuid.UUID
    assets: list[dict[str, Any]] = field(default_factory=list)  # Asset Registry snapshot
    config: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class Collector(Protocol):
    name: ClassVar[str]
    module: ClassVar[Module]
    schedule: ClassVar[str | None]  # cron expression, or None for streaming collectors

    def run(self, ctx: CollectorContext) -> AsyncIterator[RawEvent]: ...


_REGISTRY: dict[str, type[Collector]] = {}


def register(cls: type[Collector]) -> type[Collector]:
    """Class decorator: make a collector discoverable by name."""
    if cls.name in _REGISTRY:
        raise ValueError(f"collector already registered: {cls.name}")
    _REGISTRY[cls.name] = cls
    return cls


def registry() -> dict[str, type[Collector]]:
    return dict(_REGISTRY)


def unregister(name: str) -> None:
    """Remove a collector from the registry (tests)."""
    _REGISTRY.pop(name, None)
