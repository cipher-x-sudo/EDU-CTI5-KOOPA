"""Explainable scam classifier for English, Urdu script and Roman Urdu messages.

Rule- and lexicon-based on purpose: every point of the score comes from a named cue that
an analyst can read, and the lexicon can be extended without retraining anything.

Scoring
-------
Each cue has a weight in (0, 1). Cues of one scam type combine as a noisy-OR
(``1 - prod(1 - w)``), so several weak cues add up but never exceed 1. Generic
pressure cues (urgency, threats, requests for money or credentials, contact details)
are combined with the best scam type the same way. Reassurance cues seen in genuine
bank messages ("never share your OTP") damp the score. A message is a scam when the
final score reaches :data:`SCAM_THRESHOLD`.
"""

import re
from dataclasses import dataclass, field
from typing import Any

from koopa.modules.fraud.textnorm import fold, fold_letters, script_counts

SCAM_THRESHOLD = 0.5

LABELS = (
    "prize-lottery",
    "govt-aid",
    "account-block-kyc",
    "otp-theft",
    "helpline-impersonation",
    "job-investment",
    "delivery-parcel",
    "romance-other",
)


@dataclass(frozen=True)
class Cue:
    id: str
    label: str  # one of LABELS, or "generic" / "negative"
    pattern: str
    weight: float

    def compiled(self) -> re.Pattern[str]:
        return re.compile(fold_letters(self.pattern), re.IGNORECASE)


# Roman Urdu spelling variants used in several cues.
_TELL = r"bata(?:y?e?i?n|ao|o|a?ein|ain|en|dein|de|do|na)?|btao|btaen"
_SEND = r"bhej(?:o|ein|en|ain|dein|de|do|na)?|send|transfer|forward|share"
_NOW = r"abhi|fori|foran|fauran|turant|jaldi|jldi"
_ACCOUNT = r"account|acc|a/c|acount|khata|khaata|sim|card|atm|wallet|easy\s?pa[iy]?sa|jazz\s?cash"
_BLOCKED = (
    r"block(?:ed)?|band|bnd|suspend(?:ed)?|deactivat(?:e|ed)|freez(?:e|ed)|frozen|"
    r"close(?:d)?|bund"
)
_SECRET = r"o\W?t\W?p|code|pin|mpin|tpin|password|pass\s?word|cvv"

CUES: tuple[Cue, ...] = (
    # ------------------------------------------------------------ prize / lottery
    Cue("prize.won", "prize-lottery", r"\byou(?:'ve| have)? (?:won|been selected)\b", 0.45),
    Cue("prize.congrats", "prize-lottery", r"\bcongrat(?:ulation)?s?\b|\bmubar[ai]k\b", 0.3),
    Cue("prize.lucky-draw", "prize-lottery", r"lucky\s?dr[ae]w|qur(?:r?a|ah)\s?andazi", 0.55),
    Cue("prize.lottery", "prize-lottery", r"\blotter(?:y|ies)\b|\bjackpot\b", 0.5),
    Cue("prize.prize", "prize-lottery", r"\b(?:cash\s)?prizes?\b|\breward\b", 0.35),
    Cue("prize.inaam", "prize-lottery", r"\bina+a?m(?:i|at)?\b|\binam\b", 0.5),
    Cue("prize.jeet", "prize-lottery", r"\bjee?t(?:a|i|e|o|ay|ein|liya|gaye)\b|\bjeeto\b", 0.35),
    Cue("prize.show", "prize-lottery", r"jeeto pakistan|khelo aur jeeto|bol(?:o)? aur jeeto", 0.4),
    Cue("prize.ur-inaam", "prize-lottery", r"انعام", 0.5),
    Cue("prize.ur-draw", "prize-lottery", r"لکی\s?ڈرا|قرعہ\s?اندازی", 0.55),
    Cue("prize.ur-congrats", "prize-lottery", r"مبارک", 0.3),
    Cue("prize.ur-won", "prize-lottery", r"جیت\s?(?:ا|ی|لی|لیا|گئے)", 0.35),
    # ------------------------------------------------------------ government aid
    Cue("govt.bisp", "govt-aid", r"\bbisp\b|benazir\s?(?:income|kafa+lat|card|support)", 0.55),
    Cue("govt.ehsaas", "govt-aid", r"\behsa+s\b|\behsas\b", 0.55),
    Cue("govt.kafalat", "govt-aid", r"\bkafa+lat\b", 0.45),
    Cue("govt.8171", "govt-aid", r"(?<!\d)8171(?!\d)", 0.45),
    Cue(
        "govt.scheme",
        "govt-aid",
        r"\b(?:pm|prime minister|cm|wazir[e-]?\s?azam)\s?(?:relief|package|scheme|program+e?)\b|"
        r"\brelief\s?(?:fund|package)\b|\bramzan\s?package\b|\bsasta\b",
        0.4,
    ),
    Cue("govt.govt", "govt-aid", r"\b(?:govt|government|hukoo?mat|hakumat|sarkar(?:i)?)\b", 0.2),
    Cue("govt.imdad", "govt-aid", r"\bimda+d\b|\bamdad\b|\bmali\s?madad\b", 0.3),
    Cue("govt.ur-bisp", "govt-aid", r"بے?ی?نظیر|احساس", 0.55),
    Cue("govt.ur-kafalat", "govt-aid", r"کفالت|انکم\s?سپورٹ", 0.45),
    Cue("govt.ur-imdad", "govt-aid", r"امداد|مالی\s?مدد|حکومت", 0.25),
    # ------------------------------------------------------------ account block / KYC
    Cue(
        "kyc.blocked",
        "account-block-kyc",
        rf"\b(?:{_ACCOUNT})\b.{{0,40}}\b(?:{_BLOCKED})\b",
        0.55,
    ),
    Cue(
        "kyc.ho-gaya",
        "account-block-kyc",
        r"(?:block|band|bnd)\s?(?:ho|kar)\s?(?:gaya|gya|jaye|jaega|jayega|diya)",
        0.5,
    ),
    Cue("kyc.kyc", "account-block-kyc", r"\bkyc\b|know your customer", 0.45),
    Cue("kyc.biometric", "account-block-kyc", r"\bbio\s?-?metric\b|\bbiometr", 0.35),
    Cue(
        "kyc.update",
        "account-block-kyc",
        r"\b(?:update|verify|re-?verify|confirm)\s(?:your\s|apna\s|apni\s)?"
        r"(?:cnic|kyc|details|account|information|info|identity|data)\b|"
        r"\b(?:cnic|kyc|account|biometric|details)\s?(?:expire|update|verif|tasdeeq)",
        0.4,
    ),
    Cue("kyc.verification", "account-block-kyc", r"\bverification\b|\btasdeeq\b", 0.2),
    Cue(
        "kyc.ur-blocked", "account-block-kyc", r"(?:اکاؤنٹ|اکاونٹ|سم|کارڈ).{0,30}(?:بند|بلاک)", 0.55
    ),
    Cue("kyc.ur-biometric", "account-block-kyc", r"بائیو\s?میٹرک|تصدیق", 0.35),
    # ------------------------------------------------------------ OTP theft
    Cue("otp.mention", "otp-theft", rf"\b(?:{_SECRET})\b", 0.25),
    Cue(
        "otp.ask",
        "otp-theft",
        rf"\b(?:{_TELL}|{_SEND}|tell|provide|give|de\s?dein|dein|bol(?:o|ein)?)\b.{{0,30}}\b(?:{_SECRET})\b|"
        rf"\b(?:{_SECRET})\b.{{0,30}}\b(?:{_TELL}|{_SEND}|tell|provide|give|dein|bol(?:o|ein|dein)?)\b",
        0.65,
    ),
    Cue(
        "otp.code-received",
        "otp-theft",
        r"code\s?(?:aya|aaya|ayega|aye|gaya)|(?:4|6)\s?-?digit\s?code",
        0.35,
    ),
    Cue(
        "otp.ur-ask", "otp-theft", r"(?:کوڈ|او\s?ٹی\s?پی|پن).{0,25}(?:بتائیں|بتا|بھیجیں|شیئر)", 0.6
    ),
    Cue("otp.ur-mention", "otp-theft", r"کوڈ|او\s?ٹی\s?پی", 0.25),
    # ------------------------------------------------------------ helpline / authority
    Cue(
        "helpline.call",
        "helpline-impersonation",
        r"(?:call|contact|rabta|raabta|phone)\b.{0,40}\b(?:helpline|customer\s?(?:care|service|support)|"
        r"call\s?cent(?:er|re)|support)",
        0.3,
    ),
    Cue("helpline.helpline", "helpline-impersonation", r"\bhelp\s?line\b|\bcustomer\s?care\b", 0.2),
    Cue(
        "helpline.speaking-from",
        "helpline-impersonation",
        r"(?:speaking from|calling from|from|baat kar raha|baat kar rahi|bol raha|bol rahi|se bol)"
        r"\b.{0,30}"
        r"\b(?:bank|head\s?office|fraud\s?(?:department|team|cell)|security\s?(?:department|team)|"
        r"state bank|sbp|pta|fia|nadra|complaint\s?cell)\b",
        0.55,
    ),
    Cue(
        "helpline.ur-order",
        "helpline-impersonation",
        r"\b(?:bank|head\s?office|fraud\s?(?:department|team|cell)|security\s?(?:department|team)|"
        r"state bank|sbp|pta|fia|nadra|complaint\s?cell|customer\s?(?:care|service))\b.{0,20}"
        r"\bse\s?(?:baat|bol|call)\s?(?:kar\s?)?(?:raha|rahi|rahe|rhe|rha|ki|kiya)?\b",
        0.55,
    ),
    Cue(
        "helpline.authority",
        "helpline-impersonation",
        r"\bstate bank\b|\bsbp\b|\bpta\b|\bfia\b|\bnadra\b|cyber\s?crime",
        0.35,
    ),
    Cue(
        "helpline.ur",
        "helpline-impersonation",
        r"ہیلپ\s?لائن|کسٹمر\s?(?:سروس|کیئر)|اسٹیٹ\s?بینک|ایف\s?آئی\s?اے|نادرا",
        0.4,
    ),
    Cue("helpline.ur-from", "helpline-impersonation", r"بینک\s?سے\s?(?:بات|بول)", 0.5),
    # ------------------------------------------------------------ jobs / investment
    Cue(
        "job.part-time",
        "job-investment",
        r"\b(?:part[\s-]?time|online|home[\s-]?based)\s?(?:job|work|earning|kaam)s?\b",
        0.5,
    ),
    Cue(
        "job.ghar-baithe",
        "job-investment",
        r"ghar\s?(?:bai?th?(?:e|ay|ey|kar)|se)\s?(?:kama|earn|paise|paisay|kaam)",
        0.6,
    ),
    Cue(
        "job.daily-profit",
        "job-investment",
        r"\bdaily\s?(?:profit|earning|income|return)|\brozana\s?(?:kamai|munafa|income)",
        0.5,
    ),
    Cue(
        "job.double",
        "job-investment",
        r"\b(?:double|guaranteed|fixed|confirm)\s?(?:profit|return|income|munafa)|"
        r"\b(?:paisa|paise|paisay|raqam|rakam|amount)\s?double\b",
        0.6,
    ),
    Cue(
        "job.percent",
        "job-investment",
        r"\d+\s?%\s?(?:profit|return|munafa|daily|monthly|weekly)",
        0.5,
    ),
    Cue("job.invest", "job-investment", r"\binvest(?:ment|ing)?\b|\bsarmaya\b", 0.3),
    Cue(
        "job.crypto",
        "job-investment",
        r"\bcrypto\b|\bbitcoin\b|\busdt\b|\bforex\b|\btrading\b|\bbinance\b",
        0.35,
    ),
    Cue(
        "job.task",
        "job-investment",
        r"like\s?(?:and|&)\s?(?:earn|subscribe)|\btask[\s-]?based\b|youtube\s?(?:like|task)|\bcommission\b",
        0.45,
    ),
    Cue(
        "job.fee",
        "job-investment",
        r"registration\s?fee|joining\s?fee|security\s?deposit|activation\s?fee",
        0.45,
    ),
    Cue(
        "job.job",
        "job-investment",
        r"\bjobs?\b|\bnau?kri\b|\bnokri\b|\bbharti\b|\bvacanc(?:y|ies)\b",
        0.25,
    ),
    Cue("job.ur-home", "job-investment", r"گھر\s?بیٹھے", 0.5),
    Cue("job.ur-profit", "job-investment", r"منافع|کمائی|کمائیں", 0.4),
    Cue("job.ur-invest", "job-investment", r"سرمایہ\s?کاری|انویسٹ", 0.35),
    Cue("job.ur-guarantee", "job-investment", r"گارنٹی|ڈبل", 0.3),
    Cue("job.ur-job", "job-investment", r"نوکری|ملازمت", 0.25),
    # ------------------------------------------------------------ delivery / parcel
    Cue(
        "parcel.parcel",
        "delivery-parcel",
        r"\b(?:parcel|package|shipment|courier|consignment)\b",
        0.3,
    ),
    Cue(
        "parcel.courier",
        "delivery-parcel",
        r"\btcs\b|\bleopards?\b|m\s?&\s?p\b|call\s?courier|\btrax\b|pakistan\s?post|\bdhl\b|\bfedex\b",
        0.3,
    ),
    Cue(
        "parcel.customs",
        "delivery-parcel",
        r"\bcustoms?\s?(?:duty|fee|charges|clearance)?\b|\bclearance\s?(?:fee|charges)\b",
        0.4,
    ),
    Cue(
        "parcel.problem",
        "delivery-parcel",
        r"incomplete\s?address|re-?schedul|re-?deliver|undeliver|could not be delivered|"
        r"(?:held|on hold|rok\s?li?ya)\b|update\s?(?:your\s)?address",
        0.4,
    ),
    Cue("parcel.ur", "delivery-parcel", r"پارسل|کسٹم|ڈیلیوری|کوریئر", 0.35),
    # ------------------------------------------------------------ romance / other
    Cue(
        "other.endearment",
        "romance-other",
        r"\b(?:darling|jaanu?|my love|sweetheart|dear friend)\b",
        0.25,
    ),
    Cue(
        "other.gift",
        "romance-other",
        r"(?:gift|tohfa)\b.{0,40}\b(?:sent|bheja|abroad|uk|usa|dubai|london)",
        0.45,
    ),
    Cue(
        "other.relationship",
        "romance-other",
        r"\b(?:marriage|shaadi|shadi|rishta|friendship|dosti)\b",
        0.25,
    ),
    Cue(
        "other.emergency",
        "romance-other",
        r"\b(?:emergency|hospital|accident|police)\b.{0,40}\b(?:money|paise|paisay|raqam|send|bhej)",
        0.45,
    ),
    Cue(
        "other.wrong-transfer",
        "romance-other",
        r"(?:galti|ghalti|ghalati|mistake|wrong)\s?(?:se\s)?.{0,40}(?:paise|paisay|balance|raqam|rs|amount|load|transfer)|"
        r"wapis\s?(?:kar|bhej)\s?(?:dein|do|den)",
        0.6,
    ),
    Cue("other.ur-wrong-transfer", "romance-other", r"غلطی\s?سے.{0,30}(?:پیسے|رقم|بیلنس)", 0.6),
    # ------------------------------------------------------------ generic pressure (any type)
    Cue(
        "generic.urgency",
        "generic",
        rf"\burgent(?:ly)?\b|\bimmediately\b|\b(?:{_NOW})\b|within\s?\d+\s?(?:hours?|hrs?|minutes?|mins?)|24\s?ghante|last\s?chance|aaj\s?hi",
        0.15,
    ),
    Cue("generic.ur-urgency", "generic", r"فوری|جلدی|ابھی|آج\s?ہی", 0.15),
    Cue(
        "generic.threat",
        "generic",
        r"\botherwise\b|\bwarna\b|\bvarna\b|legal\s?action|qanooni\s?karwai|"
        r"will be (?:blocked|closed|suspended)",
        0.15,
    ),
    Cue(
        "generic.pay",
        "generic",
        rf"\b(?:{_SEND}|jama|deposit|pay)\b.{{0,30}}\b(?:rs|pkr|rupe\w*|payment|fee|charges|amount|raqam)\b|"
        r"\b(?:processing|tax|service|delivery|registration)\s?(?:fee|charges)\b|\bfee\s?jama\b",
        0.25,
    ),
    Cue("generic.ur-pay", "generic", r"(?:فیس|رقم).{0,20}(?:جمع|بھیجیں)", 0.25),
    Cue(
        "generic.credentials",
        "generic",
        r"\b(?:cnic|card\s?number|atm\s?card|account\s?number|password)\b",
        0.15,
    ),
    Cue(
        "generic.click",
        "generic",
        r"\bclick\b|\bvisit\b|\blink\b|\bapply\s?now\b|\bregister\s?now\b",
        0.1,
    ),
    Cue(
        "generic.whatsapp",
        "generic",
        r"whats\s?app\s?(?:pe|par|per|on)?\s?(?:rabta|contact|message|msg)",
        0.1,
    ),
    # ------------------------------------------------------------ reassurance (genuine notices)
    Cue(
        "negative.never-share",
        "negative",
        r"(?:do\s?not|don'?t|never|na)\s?(?:share|disclose|tell|batay?e?i?n|bataen)|"
        r"kisi\s?(?:ko|se)\s?(?:bhi\s)?(?:na|mat)\s?(?:batay?e?i?n|bataen|btaen|share)|"
        r"(?:bank|we)\s?(?:will\s)?never\s?(?:ask|call)|kabhi\s?(?:bhi\s)?(?:otp|pin|password)\s?nahi\s?(?:mang|poch)|"
        r"کسی\s?کو\s?(?:نہ|مت)\s?(?:بتائیں|بتا)|کبھی.{0,20}نہیں\s?(?:مانگ|پوچھ)",
        0.65,
    ),
)

_COMPILED = [(c, c.compiled()) for c in CUES]

# Common Roman Urdu function words, used for language identification.
_ROMAN_URDU = re.compile(
    r"\b(?:hai|hain|ho|hy|he|gaya|gya|gayi|aap|ap|apka|apna|apne|ka|ki|ke|ko|se|mein|main|"
    r"nahi|nahin|kar|karein|karen|kren|raha|rahi|rahe|bhai|ji|kya|yeh|ye|woh|wo|abhi|jaldi|"
    r"liye|lye|wala|wali|batayen|bhejein|paise|paisay|hum|hamari|apni|aur|bhi|pe|par|sirf|"
    r"hoon|hun|dein|gayi|gaye|lene|karo|kro|mera|meri|tum|tha|thi)\b"
)


@dataclass
class Classification:
    label: str | None  # a scam type, or None when the message is not a scam
    score: float  # 0..1
    language: str  # en | ur | ur-Latn | mixed | unknown
    cues: list[dict[str, Any]] = field(default_factory=list)
    label_scores: dict[str, float] = field(default_factory=dict)

    @property
    def is_scam(self) -> bool:
        return self.label is not None

    def as_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "score": self.score,
            "is_scam": self.is_scam,
            "language": self.language,
            "cues": self.cues,
            "label_scores": self.label_scores,
        }


def detect_language(text: str) -> str:
    urdu, latin = script_counts(text)
    if urdu == 0 and latin == 0:
        return "unknown"
    if urdu and latin:
        share = urdu / (urdu + latin)
        if share >= 0.8:
            return "ur"
        if share >= 0.2:
            return "mixed"
    if urdu > latin:
        return "ur"
    words = re.findall(r"[a-z]+", text.casefold())
    roman = sum(1 for _ in _ROMAN_URDU.finditer(" ".join(words)))
    if words and (roman >= 3 or roman / len(words) >= 0.2):
        return "ur-Latn"
    return "en"


def _noisy_or(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1 - w
    return 1 - p


def classify(text: str, indicators: dict[str, int] | None = None) -> Classification:
    """Classify one message.

    ``indicators`` are counts from the extractor (``phones``, ``urls``, ``accounts``,
    ``amounts``, ``whatsapp``); a scam message usually carries a way to reach or pay the
    scammer, which adds a little to the score.
    """
    folded = fold(text)
    language = detect_language(text)
    hits: list[dict[str, Any]] = []
    by_label: dict[str, list[float]] = {}
    for cue, rx in _COMPILED:
        m = rx.search(folded)
        if not m:
            continue
        hits.append(
            {"id": cue.id, "label": cue.label, "weight": cue.weight, "match": m.group(0)[:80]}
        )
        by_label.setdefault(cue.label, []).append(cue.weight)

    indicators = indicators or {}
    contact = []
    if indicators.get("phones"):
        contact.append(("indicator.phone", 0.05))
    if indicators.get("urls"):
        contact.append(("indicator.url", 0.1))
    if indicators.get("whatsapp"):
        contact.append(("indicator.whatsapp", 0.05))
    if indicators.get("accounts"):
        contact.append(("indicator.payment-account", 0.15))
    if indicators.get("amounts"):
        contact.append(("indicator.amount", 0.05))

    label_scores = {
        label: round(_noisy_or(by_label[label]), 3) for label in LABELS if label in by_label
    }
    generic = by_label.get("generic", [])
    negative = by_label.get("negative", [])

    if label_scores:
        best = max(label_scores, key=lambda k: (label_scores[k], -LABELS.index(k)))
        base = label_scores[best]
        score = _noisy_or([base, *generic, *(w for _, w in contact)])
    else:
        # pressure and payment cues without a recognisable story: "other" at a discount
        best = "romance-other"
        score = 0.6 * _noisy_or([*generic, *(w for _, w in contact)]) if generic else 0.0
    for w in negative:
        score *= 1 - w
    score = round(min(1.0, score), 3)
    for cid, w in contact:
        if score > 0:
            hits.append({"id": cid, "label": "indicator", "weight": w, "match": None})

    label = best if score >= SCAM_THRESHOLD else None
    return Classification(
        label=label, score=score, language=language, cues=hits, label_scores=label_scores
    )
