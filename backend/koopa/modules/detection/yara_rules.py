"""YARA rules from indicators.

* ``hash-md5`` / ``hash-sha1`` / ``hash-sha256``: whole-file hashes through the ``hash`` module.
* ``strings``: text indicators found in files, phishing kits, documents or memory —
  domains, URLs (scheme-less), e-mail addresses, crypto wallet addresses, phone numbers and
  kit strings collected by KOOPA (``any of them``).

Identifiers are built from the deterministic rule id, so they are valid and stable.
Text strings are escaped (``\\\\``, ``\\"``, control and non-ASCII bytes as ``\\xHH``).
"""

import re
from datetime import date

from koopa.modules.detection.indicators import Indicator, IndicatorSet, IOCType, chunks
from koopa.modules.detection.rules import (
    GeneratedRule,
    RuleContext,
    RuleFormat,
    related_ids,
    rule_uuid,
)

IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")

# YARA reserved words (an identifier must not be one of them)
_KEYWORDS = (
    "all and any ascii at base64 base64wide condition contains defined endswith entrypoint "
    "false filesize for fullword global icontains iendswith iequals import in include "
    "int16 int16be int32 int32be int8 int8be istartswith matches meta nocase none not of or "
    "private rule startswith strings them true uint16 uint16be uint32 uint32be uint8 uint8be "
    "wide xor"
)
KEYWORDS = frozenset(_KEYWORDS.split())

HASH_KINDS = {
    IOCType.MD5: ("hash-md5", "md5"),
    IOCType.SHA1: ("hash-sha1", "sha1"),
    IOCType.SHA256: ("hash-sha256", "sha256"),
}

STRING_TYPES = (
    IOCType.DOMAIN,
    IOCType.URL,
    IOCType.EMAIL,
    IOCType.WALLET,
    IOCType.PHONE,
    IOCType.STRING,
)


def escape_text(value: str) -> str:
    """Escape for a YARA text string literal (bytes outside printable ASCII as ``\\xHH``)."""
    out = []
    for b in value.encode("utf-8"):
        c = chr(b)
        if c == "\\":
            out.append("\\\\")
        elif c == '"':
            out.append('\\"')
        elif c == "\n":
            out.append("\\n")
        elif c == "\t":
            out.append("\\t")
        elif c == "\r":
            out.append("\\r")
        elif 0x20 <= b < 0x7F:
            out.append(c)
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def identifier(*parts: str) -> str:
    """A valid YARA identifier from free-form parts."""
    raw = "_".join(p for p in parts if p)
    ident = re.sub(r"[^A-Za-z0-9_]+", "_", raw).strip("_") or "rule"
    if ident[0].isdigit():
        ident = "r_" + ident
    if ident.lower() in KEYWORDS:
        ident = "koopa_" + ident
    return ident[:128]


def _meta(ctx: RuleContext, rid: str, description: str, created: date, modified: date | None):
    meta = [
        ("id", rid),
        ("author", ctx.author),
        ("description", description),
        ("date", created.isoformat()),
    ]
    if modified and modified != created:
        meta.append(("modified", modified.isoformat()))
    meta.append(("severity", ctx.severity))
    meta.append(("status", ctx.status))
    if ctx.techniques:
        meta.append(("mitre_attack", ", ".join(ctx.techniques)))
    for i, ref in enumerate(ctx.references[:10]):
        meta.append(("reference" if i == 0 else f"reference{i + 1}", ref))
    return "\n".join(f'        {k} = "{escape_text(str(v))}"' for k, v in meta)


def _tags(ctx: RuleContext, extra: str) -> str:
    tags = ["koopa", extra] + [t.replace(".", "_") for t in ctx.techniques]
    return " ".join(identifier(t) for t in dict.fromkeys(tags))


def _string_value(ind: Indicator) -> str:
    if ind.type == IOCType.URL:
        v = re.sub(r"(?i)^[a-z]+://", "", ind.value)
        return v[:-1] if v.endswith("/") and v.count("/") == 1 else v
    return ind.value


def _string_modifiers(ind: Indicator) -> str:
    if ind.type in (IOCType.WALLET, IOCType.PHONE):
        return "ascii wide"  # base58 addresses are case-sensitive
    return "ascii wide nocase"


def _title(what: str, label: str, part: int, total: int) -> str:
    t = f"KOOPA - {what}" + (f" - {label}" if label else "")
    return t + (f" ({part}/{total})" if total > 1 else "")


def generate(iset: IndicatorSet, ctx: RuleContext) -> list[GeneratedRule]:
    out: list[GeneratedRule] = []

    for ioc_type, (kind, fn) in HASH_KINDS.items():
        parts = chunks(iset.of(ioc_type), ctx.chunk_size)
        for n, part in enumerate(parts, start=1):
            rid = rule_uuid(RuleFormat.YARA, ctx.scope, kind, n)
            name = identifier("KOOPA", kind, rid.replace("-", "")[:12], str(n))
            what = f"Files matching {len(part)} malicious {fn.upper()} hash" + (
                "es" if len(part) > 1 else ""
            )
            title = _title(what, ctx.label, n, len(parts))
            cond = " or\n        ".join(f'hash.{fn}(0, filesize) == "{i.value}"' for i in part)

            def render(
                created: date,
                modified: date | None,
                *,
                name: str = name,
                rid: str = rid,
                title: str = title,
                cond: str = cond,
            ) -> str:
                return (
                    'import "hash"\n\n'
                    f"rule {name} : {_tags(ctx, 'hash')}\n{{\n"
                    f"    meta:\n{_meta(ctx, rid, title, created, modified)}\n"
                    f"    condition:\n        filesize > 0 and (\n        {cond}\n        )\n}}\n"
                )

            out.append(_rule(ctx, rid, kind, title, part, render))

    parts = chunks(iset.of(*STRING_TYPES), ctx.chunk_size)
    for n, part in enumerate(parts, start=1):
        rid = rule_uuid(RuleFormat.YARA, ctx.scope, "strings", n)
        name = identifier("KOOPA", "strings", rid.replace("-", "")[:12], str(n))
        types = sorted({i.type.value for i in part})
        what = f"Files containing {len(part)} indicator string" + ("s" if len(part) > 1 else "")
        title = _title(what, ctx.label, n, len(parts))
        strings = "\n".join(
            f'        $s{k} = "{escape_text(_string_value(i))}" {_string_modifiers(i)}'
            f"  // {i.type.value}"
            for k, i in enumerate(part)
        )

        def render(
            created: date,
            modified: date | None,
            *,
            name: str = name,
            rid: str = rid,
            title: str = title,
            strings: str = strings,
            types: list[str] = types,
        ) -> str:
            return (
                f"rule {name} : {_tags(ctx, 'strings')}\n{{\n"
                f"    meta:\n{_meta(ctx, rid, title, created, modified)}\n"
                f'        indicator_types = "{", ".join(types)}"\n'
                f"    strings:\n{strings}\n"
                "    condition:\n        any of them\n}\n"
            )

        out.append(_rule(ctx, rid, "strings", title, part, render))
    return out


def _rule(ctx: RuleContext, rid: str, kind: str, title: str, part: list[Indicator], render):
    return GeneratedRule(
        format=RuleFormat.YARA,
        rule_id=rid,
        kind=kind,
        title=title,
        level=ctx.severity,
        techniques=list(ctx.techniques),
        indicators=[f"{i.type.value}:{i.value}" for i in part],
        finding_ids=related_ids(part, "finding_ids"),
        entity_ids=related_ids(part, "entity_ids"),
        render=render,
        created=ctx.date,
    )


def bundle(contents: list[str]) -> str:
    """Concatenate YARA rules into one file with each ``import`` once at the top."""
    imports: list[str] = []
    bodies: list[str] = []
    for c in contents:
        lines = []
        for line in c.splitlines():
            if line.startswith("import "):
                if line not in imports:
                    imports.append(line)
            else:
                lines.append(line)
        bodies.append("\n".join(lines).strip())
    head = "\n".join(imports)
    return (head + "\n\n" if head else "") + "\n\n".join(b for b in bodies if b) + "\n"
