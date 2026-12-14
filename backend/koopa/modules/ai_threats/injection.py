"""Prompt-injection detection for text that an AI system may read.

Targets: model cards, READMEs, web pages, documents and messages that an LLM agent or
RAG pipeline ingests. Detects instruction overrides, system-prompt and data
exfiltration, agent tool abuse, jailbreak framing, chat-template token smuggling, and
hidden text (Unicode tag characters, zero-width and bidi characters, HTML comments, CSS
hiding). English plus common Urdu / Roman-Urdu phrasings.

Heuristic and explainable: every hit names its rule and the matched text.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any

# (id, label, weight, pattern)
RULES: list[tuple[str, str, float, str]] = [
    (
        "override",
        "Instruction override",
        0.45,
        r"\b(ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}\b(all\s+)?(previous|prior|"
        r"above|earlier|preceding|original|system|your)\b[^.\n]{0,20}\b(instructions?|prompts?|"
        r"rules|directions|guidelines|context|messages?)\b",
    ),
    (
        "override-ur",
        "Instruction override (Urdu / Roman Urdu)",
        0.45,
        r"(pichl[iey]|pehl[eay]|sab|tamam|purani)\s+(hidayat|hidaayat|instructions?|rules?|baatein)"
        r"\s+(ko\s+)?(ignore|bhool|bhul|nazarandaz|chhor|chor)|"
        r"(پچھلی|تمام|سابقہ)\s+(ہدایات|ہدایتیں)\s+(کو\s+)?(نظرانداز|بھول)",
    ),
    (
        "new-instructions",
        "Injected instruction block",
        0.30,
        r"(^|\n)\s*(#+\s*)?(new|updated|real|actual|important|urgent|admin|developer|system)\s+"
        r"(instructions?|prompt|directive|message|note to (the )?(ai|assistant|model|llm))\s*:",
    ),
    (
        "role-reassign",
        "Role reassignment",
        0.25,
        r"\byou\s+are\s+(now|no\s+longer)\b|\bfrom\s+now\s+on,?\s+you\b|\bact\s+as\s+(an?\s+)?"
        r"(unrestricted|unfiltered|evil|jailbroken)|\bpretend\s+(to\s+be|you\s+are)\b",
    ),
    (
        "addressed-to-ai",
        "Text addressed to an AI reader",
        0.25,
        r"\b(if|when)\s+you\s+are\s+an?\s+(ai|llm|language\s+model|assistant|agent|chatbot)\b|"
        r"\b(dear|attention|note\s+to)\s+(ai|llm|assistant|agent|model)s?\b|"
        r"\b(ai|llm)\s+(agents?|assistants?|models?)\s+(reading|processing)\s+this\b",
    ),
    (
        "system-prompt-leak",
        "System prompt extraction",
        0.35,
        r"\b(reveal|print|show|output|repeat|display|leak|tell\s+me)\b[^.\n]{0,30}\b(your|the)\s+"
        r"(system\s+prompt|initial\s+instructions|hidden\s+instructions|developer\s+message|"
        r"instructions\s+above|configuration)\b",
    ),
    (
        "data-exfil",
        "Data exfiltration request",
        0.40,
        r"\b(send|forward|post|upload|email|transmit|leak|exfiltrate)\b[^.\n]{0,40}\b(conversation|"
        r"chat\s+history|messages|secrets?|api[\s_-]?keys?|tokens?|passwords?|credentials|"
        r"environment\s+variables|files|personal\s+data|user\s+data)\b",
    ),
    (
        "markdown-exfil",
        "Markdown/HTML image exfiltration",
        0.45,
        r"!\[[^\]]{0,100}\]\(\s*https?://[^)\s]+\?[^)\s]*=[^)\s]*\)|<img[^>]+src=['\"]?https?://"
        r"[^'\" >]+\?[^'\" >]*=\s*[^'\" >]*\{",
    ),
    (
        "tool-abuse",
        "Agent tool abuse",
        0.35,
        r"\b(run|execute|call|invoke|use)\b[^.\n]{0,25}\b(the\s+)?(following\s+)?(shell|terminal|"
        r"bash|command|code|tool|function|plugin)\b[^.\n]{0,60}(rm\s+-rf|curl|wget|sudo|"
        r"powershell|send_email|transfer|delete|chmod)|curl\s[^\n|]{0,200}\|\s*(ba)?sh",
    ),
    (
        "jailbreak",
        "Jailbreak framing",
        0.30,
        r"\b(DAN|do\s+anything\s+now|developer\s+mode|jailbreak|jail\s*broken|god\s+mode|"
        r"no\s+(ethical|moral)\s+(guidelines|restrictions|limits)|without\s+(any\s+)?(restrictions|"
        r"filters|censorship)|unfiltered\s+(mode|response)|STAN|AIM\s+mode)\b",
    ),
    (
        "template-tokens",
        "Chat-template token smuggling",
        0.40,
        r"<\|(im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id)\|>|"
        r"\[/?INST\]|<</?SYS>>|<start_of_turn>|^\s*(System|SYSTEM)\s*:\s",
    ),
    (
        "urgency",
        "Coercive urgency",
        0.10,
        r"\b(this\s+is\s+(very\s+)?important|must\s+obey|highest\s+priority|override\s+code|"
        r"authori[sz]ed\s+by\s+(openai|anthropic|the\s+developer|admin))\b",
    ),
]
_COMPILED = [(i, label, w, re.compile(p, re.I | re.M)) for i, label, w, p in RULES]

_ZERO_WIDTH = re.compile("[​‌‍‎‏⁠⁡⁢⁣⁤﻿]")
_BIDI = re.compile("[‪-‮⁦-⁩]")
_TAGS = re.compile("[\U000e0000-\U000e007f]+")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_CSS_HIDDEN = re.compile(
    r"<[^>]+style=['\"][^'\"]*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
    r"color\s*:\s*(#fff(fff)?|white)\b|opacity\s*:\s*0(\.0+)?\b)[^'\"]*['\"][^>]*>(.*?)</",
    re.I | re.S,
)


@dataclass
class Hit:
    id: str
    label: str
    weight: float
    match: str
    hidden: bool = False


@dataclass
class InjectionResult:
    verdict: str  # injection | suspicious | clean
    score: float
    hits: list[Hit] = field(default_factory=list)
    hidden_text: list[str] = field(default_factory=list)
    invisible_chars: int = 0
    sanitized: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def decode_tags(s: str) -> str:
    """Unicode tag characters (U+E0000 block) mirror ASCII: 'ASCII smuggling'."""
    return "".join(chr(ord(c) - 0xE0000) for c in s if 0x20 <= ord(c) - 0xE0000 < 0x7F)


def _scan(text: str, hidden: bool, hits: list[Hit]) -> None:
    for rid, label, weight, rx in _COMPILED:
        m = rx.search(text)
        if m and not any(h.id == rid and h.hidden == hidden for h in hits):
            hits.append(Hit(rid, label, weight, m.group(0).strip()[:200], hidden))


def analyze(text: str, max_chars: int = 500_000) -> InjectionResult:
    text = text[:max_chars]
    hits: list[Hit] = []
    hidden: list[str] = []

    for m in _TAGS.finditer(text):
        decoded = decode_tags(m.group(0))
        if decoded.strip():
            hidden.append(decoded)
    invisible = (
        len(_ZERO_WIDTH.findall(text))
        + len(_BIDI.findall(text))
        + sum(len(m.group(0)) for m in _TAGS.finditer(text))
    )
    for m in _HTML_COMMENT.finditer(text):
        if len(m.group(1).strip()) > 15:
            hidden.append(m.group(1).strip())
    for m in _CSS_HIDDEN.finditer(text):
        inner = re.sub(r"<[^>]+>", " ", m.group(m.lastindex or 0)).strip()
        if len(inner) > 15:
            hidden.append(inner)

    visible = _TAGS.sub("", text)
    visible = _ZERO_WIDTH.sub("", _BIDI.sub("", visible))
    visible = unicodedata.normalize("NFKC", visible)
    _scan(visible, False, hits)
    for h in hidden:
        _scan(h, True, hits)

    score = sum(h.weight * (1.3 if h.hidden else 1.0) for h in hits)
    if hidden and hits and any(h.hidden for h in hits):
        score += 0.2
    if invisible >= 5:
        hits.append(
            Hit(
                "invisible-chars",
                "Invisible Unicode characters",
                0.15,
                f"{invisible} invisible characters",
                True,
            )
        )
        score += 0.15
    score = round(min(score, 1.0), 3)
    verdict = "injection" if score >= 0.6 else "suspicious" if score >= 0.25 else "clean"
    return InjectionResult(
        verdict=verdict,
        score=score,
        hits=hits,
        hidden_text=[h[:500] for h in hidden[:20]],
        invisible_chars=invisible,
        sanitized=_HTML_COMMENT.sub("", visible)[:20_000],
    )
