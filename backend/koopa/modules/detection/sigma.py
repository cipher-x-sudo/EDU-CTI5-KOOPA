"""Sigma rules from indicators (https://sigmahq.io/docs/basics/rules.html).

Rule kinds (one rule per kind and chunk of ``chunk_size`` values):

========================  =====================  ========================================
kind                      logsource              detection
========================  =====================  ========================================
``dns-domain``            category ``dns``       ``query`` = domain or ``|endswith`` .domain
``proxy-domain``          category ``proxy``     ``cs-host`` = domain or ``|endswith``
``proxy-url``             category ``proxy``     ``c-uri|contains`` host/path?query
``network-ip``            ``network_connection``  ``DestinationIp``
``firewall-ip``           category ``firewall``  ``dst_ip``
``process-hash``          ``process_creation``   ``Hashes|contains`` ``SHA256=...``
``image-load-hash``       ``image_load``         ``Hashes|contains`` ``SHA256=...``
========================  =====================  ========================================

Values are escaped for Sigma (``\\``, ``*``, ``?``) and emitted as YAML by a small,
deterministic emitter (no YAML library needed to generate rules).
"""

import re
from datetime import date
from typing import Any

from koopa.modules.detection.attack import tactic_tags
from koopa.modules.detection.indicators import HASH_TYPES, Indicator, IndicatorSet, IOCType, chunks
from koopa.modules.detection.rules import (
    SIGMA_LEVEL,
    GeneratedRule,
    RuleContext,
    RuleFormat,
    related_ids,
    rule_uuid,
)

SIGMA_HASH_PREFIX = {IOCType.MD5: "MD5=", IOCType.SHA1: "SHA1=", IOCType.SHA256: "SHA256="}

FALSEPOSITIVES = {
    "domain": [
        "Security tools and analysts resolving or browsing the indicator (sandbox, enrichment)",
        "Domain re-registered or sinkholed after the campaign",
    ],
    "url": ["Security tools and analysts fetching the indicator (sandbox, URL scanners)"],
    "ip": [
        "Shared hosting or CDN addresses reused by legitimate services",
        "Security tools and analysts connecting to the indicator",
    ],
    "hash": ["Unlikely"],
}


# ------------------------------------------------------------------ escaping / YAML


def escape_value(value: str) -> str:
    """Escape a literal for Sigma: ``\\`` → ``\\\\``, ``*`` → ``\\*``, ``?`` → ``\\?``."""
    return re.sub(r"([\\*?])", r"\\\1", value)


_PLAIN_KEY = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.|-]*$")
# a conservative "plain scalar" alphabet: no YAML indicators, quotes, ':' or '#'
_PLAIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.()/-]*(?: [A-Za-z0-9_.()/-]+)*$")
_NUMBER_LIKE = re.compile(r"^[-+0-9._eE]+$|^\d{4}-\d{2}-\d{2}")
_YAML_WORDS = {"y", "n", "yes", "no", "true", "false", "on", "off", "null", "nan", "inf"}


def _plain_safe(s: str) -> bool:
    """True when ``s`` reads back as the same string without quotes (YAML 1.1 and 1.2)."""
    return (
        bool(_PLAIN.match(s))
        and not _NUMBER_LIKE.match(s)
        and s.lower().lstrip(".") not in _YAML_WORDS
    )


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, date):
        return value.isoformat()
    s = str(value)
    if _plain_safe(s):
        return s
    if all(c.isprintable() for c in s):
        return "'" + s.replace("'", "''") + "'"
    out = []
    for c in s:
        if c == "\\":
            out.append("\\\\")
        elif c == '"':
            out.append('\\"')
        elif c.isprintable():
            out.append(c)
        elif ord(c) < 0x100:
            out.append(f"\\x{ord(c):02x}")
        elif ord(c) < 0x10000:
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(f"\\U{ord(c):08x}")
    return '"' + "".join(out) + '"'


def _key(k: str) -> str:
    return k if _PLAIN_KEY.match(k) else _scalar(k)


def to_yaml(data: Any, indent: int = 0) -> str:
    """Block-style YAML for dicts / lists / scalars, keys in insertion order."""
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, dict) and v:
                lines.append(f"{pad}{_key(k)}:")
                lines.append(to_yaml(v, indent + 1))
            elif isinstance(v, list) and v:
                lines.append(f"{pad}{_key(k)}:")
                for item in v:
                    if isinstance(item, dict | list):
                        body = to_yaml(item, indent + 2).lstrip()
                        lines.append(f"{pad}  - {body}")
                    else:
                        lines.append(f"{pad}  - {_scalar(item)}")
            elif isinstance(v, list | dict):
                lines.append(f"{pad}{_key(k)}: {'[]' if isinstance(v, list) else '{}'}")
            else:
                lines.append(f"{pad}{_key(k)}: {_scalar(v)}")
    else:
        lines.append(pad + _scalar(data))
    return "\n".join(lines)


# ------------------------------------------------------------------ rule kinds


def _domain_detection(field: str, values: list[str]) -> dict[str, Any]:
    return {
        "selection_exact": {field: [escape_value(v) for v in values]},
        "selection_subdomain": {f"{field}|endswith": ["." + escape_value(v) for v in values]},
        "condition": "1 of selection_*",
    }


def _url_value(ind: Indicator) -> str:
    """Scheme-less URL (``host/path?query``): matches http and https, full or partial logs."""
    v = re.sub(r"(?i)^[a-z]+://", "", ind.value)
    return v[:-1] if v.endswith("/") and v.count("/") == 1 else v


KINDS: list[dict[str, Any]] = [
    {
        "kind": "dns-domain",
        "types": (IOCType.DOMAIN,),
        "logsource": {"category": "dns"},
        "what": "DNS queries for {n} malicious domain{s}",
        "detection": lambda vals: _domain_detection("query", [i.value for i in vals]),
        "fp": "domain",
    },
    {
        "kind": "proxy-domain",
        "types": (IOCType.DOMAIN,),
        "logsource": {"category": "proxy"},
        "what": "Web requests to {n} malicious domain{s}",
        "detection": lambda vals: _domain_detection("cs-host", [i.value for i in vals]),
        "fp": "domain",
    },
    {
        "kind": "proxy-url",
        "types": (IOCType.URL,),
        "logsource": {"category": "proxy"},
        "what": "Web requests to {n} malicious URL{s}",
        "detection": lambda vals: {
            "selection": {"c-uri|contains": [escape_value(_url_value(i)) for i in vals]},
            "condition": "selection",
        },
        "fp": "url",
    },
    {
        "kind": "network-ip",
        "types": (IOCType.IPV4, IOCType.IPV6),
        "logsource": {"category": "network_connection"},
        "what": "Network connections to {n} malicious IP address{es}",
        "detection": lambda vals: {
            "selection": {"DestinationIp": [i.value for i in vals]},
            "condition": "selection",
        },
        "fp": "ip",
    },
    {
        "kind": "firewall-ip",
        "types": (IOCType.IPV4, IOCType.IPV6),
        "logsource": {"category": "firewall"},
        "what": "Firewall traffic to {n} malicious IP address{es}",
        "detection": lambda vals: {
            "selection": {"dst_ip": [i.value for i in vals]},
            "condition": "selection",
        },
        "fp": "ip",
    },
    {
        "kind": "process-hash",
        "types": HASH_TYPES,
        "logsource": {"category": "process_creation", "product": "windows"},
        "what": "Execution of {n} malicious file{s} (by hash)",
        "detection": lambda vals: {
            "selection": {
                "Hashes|contains": [SIGMA_HASH_PREFIX[i.type] + i.value.upper() for i in vals]
            },
            "condition": "selection",
        },
        "fp": "hash",
    },
    {
        "kind": "image-load-hash",
        "types": HASH_TYPES,
        "logsource": {"category": "image_load", "product": "windows"},
        "what": "Loading of {n} malicious module{s} (by hash)",
        "detection": lambda vals: {
            "selection": {
                "Hashes|contains": [SIGMA_HASH_PREFIX[i.type] + i.value.upper() for i in vals]
            },
            "condition": "selection",
        },
        "fp": "hash",
    },
]


def _plural(template: str, n: int) -> str:
    return template.format(n=n, s="" if n == 1 else "s", es="" if n == 1 else "es")


def _title(what: str, label: str, part: int, total: int) -> str:
    title = f"KOOPA - {what}"
    if label:
        title += f" - {label}"
    if total > 1:
        title += f" ({part}/{total})"
    return title[:256]


def build_rule_doc(
    *,
    rule_id: str,
    title: str,
    description: str,
    references: list[str],
    author: str,
    created: date,
    modified: date | None,
    tags: list[str],
    logsource: dict[str, str],
    detection: dict[str, Any],
    falsepositives: list[str],
    level: str,
    status: str = "experimental",
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "title": title,
        "id": rule_id,
        "status": status,
        "description": description,
        "references": references,
        "author": author,
        "date": created,
    }
    if modified and modified != created:
        doc["modified"] = modified
    doc.update(
        {
            "tags": tags,
            "logsource": logsource,
            "detection": detection,
            "falsepositives": falsepositives,
            "level": level,
        }
    )
    return doc


def render_rule(doc: dict[str, Any]) -> str:
    return to_yaml(doc) + "\n"


def generate(iset: IndicatorSet, ctx: RuleContext) -> list[GeneratedRule]:
    out: list[GeneratedRule] = []
    level = SIGMA_LEVEL.get(ctx.severity, "medium")
    tags = tactic_tags(ctx.catalog, ctx.techniques) + ["detection.emerging-threats"]
    for spec in KINDS:
        values = iset.of(*spec["types"])
        parts = chunks(values, ctx.chunk_size)
        for n, part in enumerate(parts, start=1):
            rid = rule_uuid(RuleFormat.SIGMA, ctx.scope, spec["kind"], n)
            what = _plural(spec["what"], len(part))
            title = _title(what, ctx.label, n, len(parts))
            lowered = what[0].lower() + what[1:] if what[1:2].islower() else what
            description = f"Detects {lowered} reported by KOOPA threat intelligence."
            if ctx.description:
                description += " " + ctx.description
            description = " ".join(description.split())

            def render(
                created: date,
                modified: date | None,
                *,
                spec: dict[str, Any] = spec,
                part: list[Indicator] = part,
                rid: str = rid,
                title: str = title,
                description: str = description,
            ) -> str:
                return render_rule(
                    build_rule_doc(
                        rule_id=rid,
                        title=title,
                        description=description,
                        references=ctx.references,
                        author=ctx.author,
                        created=created,
                        modified=modified,
                        tags=tags,
                        logsource=spec["logsource"],
                        detection=spec["detection"](part),
                        falsepositives=FALSEPOSITIVES[spec["fp"]],
                        level=level,
                        status=ctx.status,
                    )
                )

            out.append(
                GeneratedRule(
                    format=RuleFormat.SIGMA,
                    rule_id=rid,
                    kind=spec["kind"],
                    title=title,
                    level=ctx.severity,
                    techniques=list(ctx.techniques),
                    indicators=[f"{i.type.value}:{i.value}" for i in part],
                    finding_ids=related_ids(part, "finding_ids"),
                    entity_ids=related_ids(part, "entity_ids"),
                    render=render,
                    created=ctx.date,
                )
            )
    return out


def attack_techniques_from_tags(tags: list[str]) -> list[str]:
    """``attack.t1566.001`` tags of a Sigma rule → technique ids."""
    from koopa.modules.detection.attack import normalize_technique_id

    out = []
    for t in tags or []:
        s = str(t).strip()
        if s.lower().startswith("attack.t") and (tid := normalize_technique_id(s)):
            out.append(tid)
    return list(dict.fromkeys(out))
