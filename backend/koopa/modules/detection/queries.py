"""Hunting queries: KQL (Microsoft Sentinel / Defender XDR) and SPL (Splunk CIM).

One query per indicator kind and chunk. KQL queries ``union isfuzzy=true`` over the tables
that carry the indicator, so a query runs in Sentinel and in Defender advanced hunting
(missing tables are skipped). SPL queries use ``tstats`` over CIM data models with
``summariesonly=false``, so they work with or without accelerated data models.

=========  ====================================================  ===============================
kind       KQL tables                                            SPL data models
=========  ====================================================  ===============================
domain     DeviceNetworkEvents, DnsEvents, EmailUrlInfo          Network_Resolution.DNS, Web
url        EmailUrlInfo, UrlClickEvents, DeviceNetworkEvents     Web
ip         DeviceNetworkEvents, CommonSecurityLog, SigninLogs    Network_Traffic
hash       DeviceFileEvents, DeviceProcessEvents,                Endpoint.Processes,
           DeviceImageLoadEvents (+ EmailAttachmentInfo SHA256)  Endpoint.Filesystem
email      EmailEvents                                           Email
=========  ====================================================  ===============================
"""

import re
from collections.abc import Callable
from datetime import date

from koopa.modules.detection.indicators import Indicator, IndicatorSet, IOCType, chunks
from koopa.modules.detection.rules import (
    GeneratedRule,
    RuleContext,
    RuleFormat,
    related_ids,
    rule_uuid,
)

LOOKBACK = "30d"


# ------------------------------------------------------------------ escaping


def kql_string(value: str) -> str:
    """A KQL double-quoted string literal."""
    out = []
    for c in value:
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
        elif c.isprintable():
            out.append(c)
        # other control characters cannot occur in a canonical indicator; drop them
    return '"' + "".join(out) + '"'


def kql_dynamic(values: list[str], per_line: int = 4) -> str:
    items = [kql_string(v) for v in values]
    rows = [", ".join(items[i : i + per_line]) for i in range(0, len(items), per_line)]
    return "dynamic([\n    " + ",\n    ".join(rows) + "\n])"


def spl_string(value: str) -> str:
    """A Splunk double-quoted string (``\\`` and ``"`` escaped)."""
    v = "".join(c for c in value if c.isprintable())
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def spl_in(values: list[str]) -> str:
    return "(" + ", ".join(spl_string(v) for v in values) + ")"


def _comment_safe(text: str) -> str:
    return " ".join(text.replace("`", "'").split())


def _schemeless(ind: Indicator) -> str:
    v = re.sub(r"(?i)^[a-z]+://", "", ind.value)
    return v[:-1] if v.endswith("/") and v.count("/") == 1 else v


# ------------------------------------------------------------------ KQL


def _sub(table: str, time_col: str, where: str, ioc: str) -> str:
    """One branch of the union: time filter, match, and common Koopa* columns."""
    return (
        f"({table} | where {time_col} > ago(lookback) | where {where}"
        f' | extend KoopaTime = {time_col}, KoopaIoc = {ioc}, KoopaTable = "{table}")'
    )


def _kql_domain(var: str) -> list[str]:
    return [
        _sub("DeviceNetworkEvents", "Timestamp", f"RemoteUrl has_any ({var})", "RemoteUrl"),
        _sub("DnsEvents", "TimeGenerated", f"Name has_any ({var})", "Name"),
        _sub("EmailUrlInfo", "Timestamp", f"UrlDomain has_any ({var})", "UrlDomain"),
    ]


def _kql_url(var: str) -> list[str]:
    return [
        _sub("EmailUrlInfo", "Timestamp", f"Url has_any ({var})", "Url"),
        _sub("UrlClickEvents", "Timestamp", f"Url has_any ({var})", "Url"),
        _sub("DeviceNetworkEvents", "Timestamp", f"RemoteUrl has_any ({var})", "RemoteUrl"),
    ]


def _kql_ip(var: str) -> list[str]:
    return [
        _sub("DeviceNetworkEvents", "Timestamp", f"RemoteIP in ({var})", "RemoteIP"),
        _sub(
            "CommonSecurityLog",
            "TimeGenerated",
            f"DestinationIP in ({var}) or SourceIP in ({var})",
            f"iff(DestinationIP in ({var}), DestinationIP, SourceIP)",
        ),
        _sub("SigninLogs", "TimeGenerated", f"IPAddress in ({var})", "IPAddress"),
    ]


def _kql_hash(column: str) -> Callable[[str], list[str]]:
    def build(var: str) -> list[str]:
        tables = ["DeviceFileEvents", "DeviceProcessEvents", "DeviceImageLoadEvents"]
        if column == "SHA256":
            tables.append("EmailAttachmentInfo")
        return [_sub(t, "Timestamp", f"{column} in~ ({var})", column) for t in tables]

    return build


def _kql_email(var: str) -> list[str]:
    return [
        _sub(
            "EmailEvents",
            "Timestamp",
            f"SenderFromAddress in~ ({var}) or SenderMailFromAddress in~ ({var})",
            "SenderFromAddress",
        )
    ]


# kind, ioc types, KQL let-variable, value function, KQL builder, what
KQL_KINDS: list[tuple[str, tuple[IOCType, ...], str, Callable[[Indicator], str], Callable, str]] = [
    ("domain", (IOCType.DOMAIN,), "koopa_domains", lambda i: i.value, _kql_domain,
     "Activity involving {n} malicious domain{s}"),
    ("url", (IOCType.URL,), "koopa_urls", _schemeless, _kql_url,
     "Clicks and requests to {n} malicious URL{s}"),
    ("ip", (IOCType.IPV4, IOCType.IPV6), "koopa_ips", lambda i: i.value, _kql_ip,
     "Connections with {n} malicious IP address{es}"),
    ("hash-md5", (IOCType.MD5,), "koopa_md5", lambda i: i.value, _kql_hash("MD5"),
     "Files matching {n} malicious MD5 hash{es}"),
    ("hash-sha1", (IOCType.SHA1,), "koopa_sha1", lambda i: i.value, _kql_hash("SHA1"),
     "Files matching {n} malicious SHA1 hash{es}"),
    ("hash-sha256", (IOCType.SHA256,), "koopa_sha256", lambda i: i.value, _kql_hash("SHA256"),
     "Files matching {n} malicious SHA256 hash{es}"),
    ("email", (IOCType.EMAIL,), "koopa_senders", lambda i: i.value, _kql_email,
     "E-mail from {n} malicious sender{s}"),
]  # fmt: skip


def _plural(template: str, n: int) -> str:
    return template.format(n=n, s="" if n == 1 else "s", es="" if n == 1 else "es")


def _title(what: str, label: str, part: int, total: int) -> str:
    t = f"KOOPA - {what}" + (f" - {label}" if label else "")
    return t + (f" ({part}/{total})" if total > 1 else "")


def _header(prefix: str, ctx: RuleContext, rid: str, title: str, created: date, modified):
    lines = [
        title,
        f"id: {rid}",
        f"author: {ctx.author} | date: {created.isoformat()}"
        + (f" | modified: {modified.isoformat()}" if modified and modified != created else ""),
        f"severity: {ctx.severity} | status: {ctx.status}",
    ]
    if ctx.techniques:
        lines.append("mitre_attack: " + ", ".join(ctx.techniques))
    lines += [f"reference: {r}" for r in ctx.references[:5]]
    return [prefix + _comment_safe(line) for line in lines]


def generate_kql(iset: IndicatorSet, ctx: RuleContext) -> list[GeneratedRule]:
    out = []
    for kind, types, var, value_of, build, what_t in KQL_KINDS:
        parts = chunks(iset.of(*types), ctx.chunk_size)
        for n, part in enumerate(parts, start=1):
            rid = rule_uuid(RuleFormat.KQL, ctx.scope, kind, n)
            title = _title(_plural(what_t, len(part)), ctx.label, n, len(parts))
            values = list(dict.fromkeys(value_of(i) for i in part))
            subqueries = build(var)

            def render(
                created: date,
                modified: date | None,
                *,
                rid: str = rid,
                title: str = title,
                values: list[str] = values,
                var: str = var,
                subqueries: list[str] = subqueries,
            ) -> str:
                body = [
                    *_header("// ", ctx, rid, title, created, modified),
                    f"let lookback = {LOOKBACK};",
                    f"let {var} = {kql_dynamic(values)};",
                    "union isfuzzy=true",
                    ",\n".join("    " + q for q in subqueries),
                    "| project-reorder KoopaTime, KoopaTable, KoopaIoc",
                ]
                return "\n".join(body) + "\n"

            out.append(_rule(RuleFormat.KQL, ctx, rid, kind, title, part, render))
    return out


# ------------------------------------------------------------------ SPL

_TSTATS = (
    "| tstats summariesonly=false allow_old_summaries=true"
    " count min(_time) as firstTime max(_time) as lastTime"
)


def _spl_domain(values: list[str]) -> list[str]:
    patterns = values + [f"*.{v}" for v in values]
    return [
        f"{_TSTATS} from datamodel=Network_Resolution.DNS where DNS.query IN {spl_in(patterns)}"
        ' by DNS.src DNS.query | rename DNS.* as * | eval koopa_ioc=query, koopa_source="DNS"',
        f"{_TSTATS} from datamodel=Web.Web where Web.url_domain IN {spl_in(patterns)}"
        " by Web.src Web.url_domain Web.url | rename Web.* as *"
        ' | eval koopa_ioc=url_domain, koopa_source="Web"',
    ]


def _spl_url(values: list[str]) -> list[str]:
    patterns = [f"*{v}*" for v in values]
    return [
        f"{_TSTATS} from datamodel=Web.Web where Web.url IN {spl_in(patterns)}"
        " by Web.src Web.user Web.url | rename Web.* as *"
        ' | eval koopa_ioc=url, koopa_source="Web"',
    ]


def _spl_ip(values: list[str]) -> list[str]:
    return [
        f"{_TSTATS} from datamodel=Network_Traffic.All_Traffic where All_Traffic.dest IN"
        f" {spl_in(values)} by All_Traffic.src All_Traffic.dest All_Traffic.dest_port"
        ' | rename All_Traffic.* as * | eval koopa_ioc=dest, koopa_source="Network_Traffic"',
    ]


def _spl_hash(values: list[str]) -> list[str]:
    patterns = [f"*{v}*" for v in values]  # hashes may be stored as "SHA256=<hash>,MD5=..."
    return [
        f"{_TSTATS} from datamodel=Endpoint.Processes where Processes.process_hash IN"
        f" {spl_in(patterns)} by Processes.dest Processes.user Processes.process_name"
        " Processes.process_hash | rename Processes.* as *"
        ' | eval koopa_ioc=process_hash, koopa_source="Endpoint.Processes"',
        f"{_TSTATS} from datamodel=Endpoint.Filesystem where Filesystem.file_hash IN"
        f" {spl_in(patterns)} by Filesystem.dest Filesystem.file_path Filesystem.file_hash"
        " | rename Filesystem.* as *"
        ' | eval koopa_ioc=file_hash, koopa_source="Endpoint.Filesystem"',
    ]


def _spl_email(values: list[str]) -> list[str]:
    return [
        f"{_TSTATS} from datamodel=Email.All_Email where All_Email.src_user IN {spl_in(values)}"
        " by All_Email.src_user All_Email.recipient All_Email.subject"
        ' | rename All_Email.* as * | eval koopa_ioc=src_user, koopa_source="Email"',
    ]


SPL_KINDS: list[tuple[str, tuple[IOCType, ...], Callable[[Indicator], str], Callable, str]] = [
    ("domain", (IOCType.DOMAIN,), lambda i: i.value, _spl_domain,
     "Activity involving {n} malicious domain{s}"),
    ("url", (IOCType.URL,), _schemeless, _spl_url, "Requests to {n} malicious URL{s}"),
    ("ip", (IOCType.IPV4, IOCType.IPV6), lambda i: i.value, _spl_ip,
     "Traffic to {n} malicious IP address{es}"),
    ("hash", (IOCType.MD5, IOCType.SHA1, IOCType.SHA256), lambda i: i.value, _spl_hash,
     "Files matching {n} malicious hash{es}"),
    ("email", (IOCType.EMAIL,), lambda i: i.value, _spl_email,
     "E-mail from {n} malicious sender{s}"),
]  # fmt: skip


def generate_spl(iset: IndicatorSet, ctx: RuleContext) -> list[GeneratedRule]:
    out = []
    for kind, types, value_of, build, what_t in SPL_KINDS:
        parts = chunks(iset.of(*types), ctx.chunk_size)
        for n, part in enumerate(parts, start=1):
            rid = rule_uuid(RuleFormat.SPL, ctx.scope, kind, n)
            title = _title(_plural(what_t, len(part)), ctx.label, n, len(parts))
            searches = build(list(dict.fromkeys(value_of(i) for i in part)))

            def render(
                created: date,
                modified: date | None,
                *,
                rid: str = rid,
                title: str = title,
                searches: list[str] = searches,
            ) -> str:
                header = "\n".join(_header("", ctx, rid, title, created, modified))
                query = searches[0]
                for extra in searches[1:]:
                    query += f"\n| append [ {extra} ]"
                query += (
                    "\n| convert ctime(firstTime) ctime(lastTime)"
                    "\n| table firstTime lastTime koopa_source koopa_ioc *"
                )
                return f"```\n{header}\n```\n{query}\n"

            out.append(_rule(RuleFormat.SPL, ctx, rid, kind, title, part, render))
    return out


def _rule(fmt, ctx: RuleContext, rid, kind, title, part, render) -> GeneratedRule:
    return GeneratedRule(
        format=fmt,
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
