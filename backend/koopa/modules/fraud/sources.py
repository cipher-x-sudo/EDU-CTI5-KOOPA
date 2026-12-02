"""Message sources for the Telegram collector.

``MessageSource`` is the seam between the collector and the network. ``TelethonSource``
reads public channels and groups through the Telegram MTProto API (Telethon, optional
dependency ``koopa[fraud]``, imported lazily). ``StaticMessageSource`` serves fixed
messages (tests, demos) and ``JsonlMessageSource`` replays an export file offline.
"""

import json
import os
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class Message:
    id: str
    chat: str  # channel / group username or id
    text: str
    date: datetime = field(default_factory=lambda: datetime.now(UTC))
    sender: str | None = None
    url: str | None = None  # permalink, e.g. https://t.me/<chat>/<id>


@runtime_checkable
class MessageSource(Protocol):
    def messages(
        self, chats: list[str], since: datetime | None, limit: int
    ) -> AsyncIterator[Message]: ...


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=UTC)


class StaticMessageSource:
    """In-memory source (offline fake used by tests)."""

    def __init__(self, messages: list[Message]):
        self._messages = list(messages)

    async def messages(
        self, chats: list[str], since: datetime | None, limit: int
    ) -> AsyncIterator[Message]:
        wanted = {c.lower().lstrip("@") for c in chats}
        sent = 0
        for m in self._messages:
            if wanted and m.chat.lower().lstrip("@") not in wanted:
                continue
            if since and _aware(m.date) < _aware(since):
                continue
            if sent >= limit:
                return
            sent += 1
            yield m


class JsonlMessageSource(StaticMessageSource):
    """Replay messages from a JSON-lines export: ``{"id", "chat", "text", "date", ...}``."""

    def __init__(self, path: str | Path):
        msgs = []
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, start=1):
                if not line.strip():
                    continue
                d: dict[str, Any] = json.loads(line)
                date = d.get("date")
                msgs.append(
                    Message(
                        id=str(d.get("id", n)),
                        chat=str(d.get("chat", "")),
                        text=str(d.get("text", "")),
                        date=_aware(datetime.fromisoformat(date)) if date else datetime.now(UTC),
                        sender=d.get("sender"),
                        url=d.get("url"),
                    )
                )
        super().__init__(msgs)


class TelethonSource:
    """Reads public Telegram channels/groups with a user or bot session (Telethon).

    Credentials come from the collector config or the environment:
    ``KOOPA_TELEGRAM_API_ID``, ``KOOPA_TELEGRAM_API_HASH`` and ``KOOPA_TELEGRAM_SESSION``
    (a Telethon ``StringSession``).
    """

    def __init__(
        self, api_id: int | None = None, api_hash: str | None = None, session: str | None = None
    ):
        self.api_id = int(api_id or os.environ.get("KOOPA_TELEGRAM_API_ID") or 0)
        self.api_hash = api_hash or os.environ.get("KOOPA_TELEGRAM_API_HASH", "")
        self.session = session if session is not None else os.environ.get("KOOPA_TELEGRAM_SESSION")
        if not self.api_id or not self.api_hash:
            raise ValueError("Telegram api_id and api_hash are required")

    async def messages(
        self, chats: list[str], since: datetime | None, limit: int
    ) -> AsyncIterator[Message]:
        try:
            from telethon import TelegramClient  # type: ignore[import-not-found]
            from telethon.sessions import StringSession  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise RuntimeError("Telethon is not installed: pip install 'koopa[fraud]'") from exc

        client = TelegramClient(StringSession(self.session or ""), self.api_id, self.api_hash)
        await client.connect()
        try:
            if not await client.is_user_authorized():
                raise RuntimeError("Telegram session is not authorised")
            sent = 0
            for chat in chats:
                async for msg in client.iter_messages(chat, limit=limit):
                    date = _aware(msg.date)
                    if since and date < _aware(since):
                        break  # newest first
                    text = msg.message or ""
                    if not text.strip():
                        continue
                    username = chat.lstrip("@")
                    yield Message(
                        id=str(msg.id),
                        chat=username,
                        text=text,
                        date=date,
                        sender=str(msg.sender_id) if msg.sender_id else None,
                        url=f"https://t.me/{username}/{msg.id}",
                    )
                    sent += 1
                    if sent >= limit:
                        return
        finally:
            await client.disconnect()
