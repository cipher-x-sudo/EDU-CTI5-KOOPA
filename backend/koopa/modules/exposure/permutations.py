"""Domain permutation engine: lookalike candidates for one official domain.

Own implementation; the set of permutation types follows the ideas of dnstwist
(Apache-2.0, https://github.com/elceef/dnstwist). Output is deterministic, deduplicated,
bounded and IDNA-valid: every candidate is returned in ASCII (``xn--`` for IDNs) together
with its Unicode form and the permutation type that produced it.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import zip_longest

import idna

from koopa.core.models.enums import EntityType
from koopa.core.pipeline.normalize import InvalidObservable, domain_parts, normalize

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
VOWELS = "aeiou"
_DNS_CHARS = set(ALPHABET + "-")
_ASCII_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

DEFAULT_TLDS: tuple[str, ...] = (
    "com",
    "net",
    "org",
    "info",
    "biz",
    "co",
    "io",
    "me",
    "app",
    "online",
    "site",
    "website",
    "live",
    "xyz",
    "top",
    "shop",
    "store",
    "click",
    "link",
    "support",
    "vip",
    "cc",
    "pk",
    "com.pk",
    "net.pk",
    "org.pk",
)

DEFAULT_DICTIONARY: tuple[str, ...] = (
    "login",
    "signin",
    "secure",
    "verify",
    "verification",
    "support",
    "help",
    "helpdesk",
    "update",
    "reward",
    "bonus",
    "offer",
    "pk",
    "online",
    "app",
    "portal",
    "account",
    "bank",
    "banking",
    "wallet",
    "service",
    "mobile",
    "my",
    "web",
    "net",
    "auth",
    "pay",
    "care",
    "digital",
    "official",
)

# QWERTY neighbours (fat-finger replacement / insertion).
KEYBOARD: dict[str, str] = {
    "1": "2q",
    "2": "3wq1",
    "3": "4ew2",
    "4": "5re3",
    "5": "6tr4",
    "6": "7yt5",
    "7": "8uy6",
    "8": "9iu7",
    "9": "0oi8",
    "0": "po9",
    "q": "12wa",
    "w": "3esaq2",
    "e": "4rdsw3",
    "r": "5tfde4",
    "t": "6ygfr5",
    "y": "7uhgt6",
    "u": "8ijhy7",
    "i": "9okju8",
    "o": "0plki9",
    "p": "lo0",
    "a": "qwsz",
    "s": "edxzaw",
    "d": "rfcxse",
    "f": "tgvcdr",
    "g": "yhbvft",
    "h": "ujnbgy",
    "j": "ikmnhu",
    "k": "olmji",
    "l": "kop",
    "z": "asx",
    "x": "zsdc",
    "c": "xdfv",
    "v": "cfgb",
    "b": "vghn",
    "n": "bhjm",
    "m": "njk",
}

# Visually confusable replacements for Latin letters: ASCII swaps, Latin with diacritics,
# Cyrillic and Greek lookalikes (subset of Unicode TR39 confusables).
HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("4", "à", "á", "â", "ã", "ä", "å", "ɑ", "а", "α"),
    "b": ("6", "8", "ḃ", "ь", "β"),
    "c": ("ç", "ć", "ċ", "с", "ϲ"),
    "d": ("ď", "đ", "ԁ"),
    "e": ("3", "è", "é", "ê", "ë", "ė", "ę", "е", "ε"),
    "f": ("ƒ",),
    "g": ("9", "ġ", "ğ", "ɡ"),
    "h": ("ĥ", "ħ", "һ", "н"),
    "i": ("1", "l", "í", "ì", "ï", "ı", "і", "ι"),
    "j": ("ĵ", "ј"),
    "k": ("ķ", "κ", "к"),
    "l": ("1", "i", "ĺ", "ļ", "ł", "ӏ"),
    "m": ("ṃ", "м"),
    "n": ("ñ", "ń", "ņ", "ŋ", "η"),
    "o": ("0", "ò", "ó", "ô", "õ", "ö", "ø", "о", "ο"),
    "p": ("ρ", "р"),
    "q": ("ԛ",),
    "r": ("ŕ", "ř", "г"),
    "s": ("5", "ś", "š", "ş", "ѕ"),
    "t": ("7", "ţ", "ť", "т", "τ"),
    "u": ("ù", "ú", "û", "ü", "ū", "υ"),
    "v": ("ν", "ѵ"),
    "w": ("ŵ", "ѡ", "ω"),
    "x": ("х", "χ"),
    "y": ("ý", "ÿ", "у"),
    "z": ("ź", "ż", "ž"),
}
# Multi-character lookalikes (both directions).
MULTI_GLYPHS: tuple[tuple[str, str], ...] = (
    ("m", "rn"),
    ("w", "vv"),
    ("d", "cl"),
    ("m", "nn"),
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
)

# Generation order; candidates are interleaved round-robin across types so a bounded
# result still covers every type.
FUZZERS: tuple[str, ...] = (
    "homoglyph",
    "tld-swap",
    "dictionary",
    "transposition",
    "omission",
    "replacement",
    "insertion",
    "repetition",
    "vowel-swap",
    "hyphenation",
    "bitsquatting",
    "addition",
    "subdomain",
)


@dataclass(frozen=True)
class Permutation:
    domain: str  # ASCII (IDNA) form
    kind: str  # permutation type
    unicode: str | None = None  # set for internationalised (IDN) candidates

    def as_dict(self) -> dict[str, str | None]:
        return {"domain": self.domain, "unicode": self.unicode, "kind": self.kind}


@dataclass(frozen=True)
class PermutationConfig:
    max_candidates: int = 2000
    tlds: tuple[str, ...] = DEFAULT_TLDS
    dictionary: tuple[str, ...] = DEFAULT_DICTIONARY
    fuzzers: tuple[str, ...] = FUZZERS
    exclude: frozenset[str] = field(default_factory=frozenset)  # ASCII domains to skip

    def __post_init__(self) -> None:
        unknown = set(self.fuzzers) - set(FUZZERS)
        if unknown:
            raise ValueError(f"unknown permutation types: {sorted(unknown)}")
        if self.max_candidates < 0:
            raise ValueError("max_candidates must be >= 0")


# ---------------------------------------------------------------- fuzzers (label level)


def _addition(label: str) -> Iterator[str]:
    for c in ALPHABET:
        yield label + c


def _bitsquatting(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        o = ord(ch)
        if o > 127:
            continue
        for bit in range(8):
            flipped = chr(o ^ (1 << bit))
            if flipped in _DNS_CHARS:
                yield label[:i] + flipped + label[i + 1 :]


def _homoglyph(label: str) -> Iterator[str]:
    # one substitution at every position
    for i, ch in enumerate(label):
        for g in HOMOGLYPHS.get(ch, ()):
            yield label[:i] + g + label[i + 1 :]
    for src, dst in MULTI_GLYPHS:
        start = label.find(src)
        while start != -1:
            yield label[:start] + dst + label[start + len(src) :]
            start = label.find(src, start + 1)
    # every occurrence of a letter swapped (e.g. both "e"s of "meezan")
    for ch in dict.fromkeys(label):
        if label.count(ch) > 1:
            for g in HOMOGLYPHS.get(ch, ()):
                yield label.replace(ch, g)


def _hyphenation(label: str) -> Iterator[str]:
    for i in range(1, len(label)):
        if label[i - 1] != "-" and label[i] != "-":
            yield label[:i] + "-" + label[i:]


def _insertion(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        for k in KEYBOARD.get(ch, ""):
            yield label[:i] + k + label[i:]
            yield label[: i + 1] + k + label[i + 1 :]


def _omission(label: str) -> Iterator[str]:
    for i in range(len(label)):
        yield label[:i] + label[i + 1 :]


def _repetition(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        if ch.isalnum():
            yield label[:i] + ch + label[i:]


def _replacement(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        for k in KEYBOARD.get(ch, ""):
            yield label[:i] + k + label[i + 1 :]


def _transposition(label: str) -> Iterator[str]:
    for i in range(len(label) - 1):
        if label[i] != label[i + 1]:
            yield label[:i] + label[i + 1] + label[i] + label[i + 2 :]


def _vowel_swap(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        if ch in VOWELS:
            for v in VOWELS:
                if v != ch:
                    yield label[:i] + v + label[i + 1 :]


def _subdomain(label: str) -> Iterator[str]:
    for i in range(1, len(label)):
        if label[i - 1] not in "-." and label[i] not in "-.":
            yield label[:i] + "." + label[i:]


_LABEL_FUZZERS: dict[str, Callable[[str], Iterable[str]]] = {
    "addition": _addition,
    "bitsquatting": _bitsquatting,
    "homoglyph": _homoglyph,
    "hyphenation": _hyphenation,
    "insertion": _insertion,
    "omission": _omission,
    "repetition": _repetition,
    "replacement": _replacement,
    "transposition": _transposition,
    "vowel-swap": _vowel_swap,
    "subdomain": _subdomain,
}


# ---------------------------------------------------------------- validation


def to_ascii(host: str) -> tuple[str, str | None] | None:
    """IDNA-encode a candidate hostname; ``None`` when it is not a valid domain name.

    Returns ``(ascii, unicode_or_None)``.
    """
    host = host.strip(".").lower()
    if not host or len(host) > 253:
        return None
    if host.isascii():
        labels = host.split(".")
        if all(_ASCII_LABEL.match(x) and (x[2:4] != "--" or x[:4] == "xn--") for x in labels):
            return host, None
        return None
    try:
        ascii_host = idna.encode(host, uts46=True, transitional=False).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        return None
    if len(ascii_host) > 253 or not all(_ASCII_LABEL.match(x) for x in ascii_host.split(".")):
        return None
    try:
        uni = idna.decode(ascii_host)
    except (idna.IDNAError, UnicodeError):
        return None
    return ascii_host, uni


def split_domain(domain: str) -> tuple[str, str, str]:
    """Return ``(ascii_registered_domain, unicode_label, suffix)`` of an official domain.

    Raises ``ValueError`` for anything that is not a registrable domain name.
    """
    try:
        ascii_host, _, attrs = normalize(EntityType.DOMAIN, domain)
    except InvalidObservable as exc:
        raise ValueError(str(exc)) from exc
    parts = domain_parts(ascii_host)
    if not parts["label"] or not parts["suffix"]:
        raise ValueError(f"not a registrable domain: {domain!r}")
    label = parts["label"]
    if label.startswith("xn--"):
        try:
            label = idna.decode(label)
        except idna.IDNAError as exc:
            raise ValueError(f"invalid IDN label: {domain!r}") from exc
    return parts["registered_domain"], label, parts["suffix"]


# ---------------------------------------------------------------- generation


def _raw_candidates(kind: str, label: str, suffix: str, cfg: PermutationConfig) -> Iterator[str]:
    if kind == "tld-swap":
        for tld in cfg.tlds:
            tld = tld.strip(".").lower()
            if tld and tld != suffix:
                yield f"{label}.{tld}"
        return
    if kind == "dictionary":
        # Original suffix plus configured TLDs (combosquat across common TLDs).
        suffixes = [suffix]
        for tld in cfg.tlds:
            t = tld.strip(".").lower()
            if t and t not in suffixes:
                suffixes.append(t)
        for word in cfg.dictionary:
            w = word.strip().lower()
            if not w or w == label:
                continue
            for suf in suffixes:
                yield f"{label}-{w}.{suf}"
                yield f"{w}-{label}.{suf}"
                yield f"{label}{w}.{suf}"
                yield f"{w}{label}.{suf}"
        return
    for variant in _LABEL_FUZZERS[kind](label):
        if variant and variant != label:
            yield f"{variant}.{suffix}"


def generate(domain: str, config: PermutationConfig | None = None) -> list[Permutation]:
    """Lookalike candidates for ``domain`` (its registered domain is permuted).

    Deterministic for a given input and config; the original domain and anything in
    ``config.exclude`` are never returned.
    """
    cfg = config or PermutationConfig()
    registered, label, suffix = split_domain(domain)
    seen: set[str] = {registered, *cfg.exclude}
    out: list[Permutation] = []
    if cfg.max_candidates == 0:
        return out

    def tagged(kind: str) -> Iterator[tuple[str, str]]:
        for c in _raw_candidates(kind, label, suffix, cfg):
            yield kind, c

    streams = [tagged(kind) for kind in dict.fromkeys(cfg.fuzzers)]
    for row in zip_longest(*streams):
        for item in row:
            if item is None:
                continue
            kind, candidate = item
            encoded = to_ascii(candidate)
            if encoded is None or encoded[0] in seen:
                continue
            seen.add(encoded[0])
            out.append(Permutation(encoded[0], kind, encoded[1]))
            if len(out) >= cfg.max_candidates:
                return out
    return out
