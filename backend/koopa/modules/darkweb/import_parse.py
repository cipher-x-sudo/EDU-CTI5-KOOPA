"""Parse analyst-supplied JSON/CSV dark-web mention imports."""

from __future__ import annotations

import csv
import io
import json

from koopa.modules.darkweb.feed import VictimRecord, truncate_snippet


def parse_import_bytes(
    data: bytes,
    *,
    filename: str = "",
    snippet_max: int = 500,
) -> list[VictimRecord]:
    name = filename.lower()
    text = data.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    # Prefer JSON when the payload starts with object/array markers (JSON often has commas).
    if name.endswith(".json") or stripped.startswith(("{", "[")):
        return _parse_json(text, snippet_max=snippet_max)
    if name.endswith(".csv"):
        return _parse_csv(text, snippet_max=snippet_max)
    # Ambiguous extension: try JSON first, then CSV.
    try:
        return _parse_json(text, snippet_max=snippet_max)
    except json.JSONDecodeError:
        return _parse_csv(text, snippet_max=snippet_max)


def _parse_json(text: str, *, snippet_max: int) -> list[VictimRecord]:
    raw = json.loads(text)
    items = raw if isinstance(raw, list) else raw.get("mentions") or raw.get("items") or []
    out: list[VictimRecord] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        out.append(
            VictimRecord(
                victim=str(item.get("victim") or item.get("name") or "").strip(),
                group=str(item.get("group") or item.get("channel") or "import").strip(),
                domain=(str(item["domain"]).lower() if item.get("domain") else None),
                description=truncate_snippet(
                    str(item.get("snippet") or item.get("description") or item.get("text") or ""),
                    snippet_max,
                ),
                claim_url=str(item["url"]) if item.get("url") else None,
                source="keyword-feed",
                raw={k: v for k, v in item.items() if k not in ("dump", "files", "download")},
            )
        )
    return out


def _parse_csv(text: str, *, snippet_max: int) -> list[VictimRecord]:
    reader = csv.DictReader(io.StringIO(text))
    out: list[VictimRecord] = []
    for row in reader:
        out.append(
            VictimRecord(
                victim=str(row.get("victim") or row.get("name") or "").strip(),
                group=str(row.get("group") or row.get("channel") or "import").strip(),
                domain=(str(row["domain"]).lower() if row.get("domain") else None),
                description=truncate_snippet(
                    str(row.get("snippet") or row.get("description") or row.get("text") or ""),
                    snippet_max,
                ),
                claim_url=str(row["url"]) if row.get("url") else None,
                source="keyword-feed",
            )
        )
    return out
