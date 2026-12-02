"""Indicator extraction from scam messages and complaints.

Finds phone numbers (Pakistani mobile, landline, UAN, toll-free and international, plus
WhatsApp click-to-chat links), URLs (including defanged ones), Pakistani IBANs (with the
ISO 13616 mod-97 checksum), mobile-wallet and bank account numbers named in context,
e-mail addresses, Telegram handles and links, and PKR amounts.

Sensitive values of *victims* are masked before anything is stored: CNIC numbers are
detected and never kept in full, payment card numbers keep only the first six and last
four digits, and one-time codes next to "OTP"/"code"/"PIN" are replaced.

Everything here is pure (no I/O) so it can be unit-tested and reused by every collector.
"""

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from koopa.core.models.enums import EntityType
from koopa.core.pipeline.normalize import InvalidObservable, domain_parts, normalize
from koopa.modules.fraud.textnorm import clean

# ---------------------------------------------------------------- data classes


@dataclass(frozen=True)
class Indicator:
    """One extracted indicator. ``value`` is canonical; ``raw`` is how it appeared."""

    kind: str  # phone | url | iban | wallet | bank-account | email | telegram | amount | cnic
    value: str
    raw: str
    attributes: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Extraction:
    phones: list[Indicator] = field(default_factory=list)
    urls: list[Indicator] = field(default_factory=list)
    ibans: list[Indicator] = field(default_factory=list)
    wallets: list[Indicator] = field(default_factory=list)
    accounts: list[Indicator] = field(default_factory=list)
    emails: list[Indicator] = field(default_factory=list)
    telegram: list[Indicator] = field(default_factory=list)
    amounts: list[Indicator] = field(default_factory=list)
    cnics: list[Indicator] = field(default_factory=list)  # masked values only
    redacted_text: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "phones": [i.as_dict() for i in self.phones],
            "urls": [i.as_dict() for i in self.urls],
            "ibans": [i.as_dict() for i in self.ibans],
            "wallets": [i.as_dict() for i in self.wallets],
            "accounts": [i.as_dict() for i in self.accounts],
            "emails": [i.as_dict() for i in self.emails],
            "telegram": [i.as_dict() for i in self.telegram],
            "amounts": [i.as_dict() for i in self.amounts],
            "cnics": [i.as_dict() for i in self.cnics],
        }

    @property
    def numbers(self) -> list[str]:
        return [p.value for p in self.phones]


# ---------------------------------------------------------------- reference data

# Mobile network by the first three digits after the country code (PTA numbering plan).
_OPERATORS = [
    (range(300, 310), "Jazz"),
    (range(310, 320), "Zong"),
    (range(320, 330), "Jazz"),  # former Warid
    (range(330, 340), "Ufone"),
    (range(340, 350), "Telenor"),
    (range(355, 356), "SCOM"),
]

# Four-letter bank codes in Pakistani IBANs (SBP list, most common).
BANK_CODES = {
    "ABPA": "Allied Bank",
    "AIIN": "Al Baraka Bank",
    "ALFH": "Bank Alfalah",
    "ASCM": "Askari Bank",
    "BAHL": "Bank AL Habib",
    "BKIP": "BankIslami",
    "BPUN": "The Bank of Punjab",
    "DUIB": "Dubai Islamic Bank",
    "FAYS": "Faysal Bank",
    "FWOM": "FINCA Microfinance Bank",
    "HABB": "HBL",
    "HMBL": "Habib Metropolitan Bank",
    "JSBL": "JS Bank",
    "KHYB": "Bank of Khyber",
    "MEZN": "Meezan Bank",
    "MPBL": "Mobilink Microfinance Bank",
    "MUCB": "MCB Bank",
    "NBPA": "National Bank of Pakistan",
    "NAYA": "NayaPay",
    "SADA": "SadaPay",
    "SCBL": "Standard Chartered",
    "SONE": "Soneri Bank",
    "TMFB": "Easypaisa (Telenor Microfinance Bank)",
    "UNIL": "UBL",
    "UMBL": "U Microfinance Bank",
}

# Mobile wallets and the words people use for them.
WALLETS = {
    "easypaisa": r"easy\s?pa[iy]?sa|ایزی\s?پیسہ",
    "jazzcash": r"jazz\s?cash|جاز\s?کیش",
    "sadapay": r"sada\s?pay|سادہ\s?پے",
    "nayapay": r"naya\s?pay|نیا\s?پے",
    "upaisa": r"u\s?pa[iy]sa|یو\s?پیسہ",
    "raast": r"raast|راست",
}
_WALLET_RES = {name: re.compile(p, re.I) for name, p in WALLETS.items()}
_ACCOUNT_WORDS = re.compile(
    r"\b(?:a/?c|acc(?:oun)?t?|account|acct|khata|khaata|iban|wallet)\b|اکاؤنٹ|اکاونٹ|کھاتہ|کھاتا",
    re.I,
)
_TELEGRAM_WORDS = re.compile(r"telegram|\btg\b|ٹیلی\s?گرام|ٹیلیگرام", re.I)

# ---------------------------------------------------------------- regexes

_CNIC = re.compile(r"(?<![\d-])(\d{5})[-\s](\d{7})[-\s](\d)(?![\d-])")
_CNIC_PLAIN = re.compile(r"(?<!\d)(\d{5})(\d{7})(\d)(?!\d)")
_CNIC_WORDS = re.compile(r"cnic|\bnic\b|id\s?card|shanakhti|شناختی|nadra|نادرا", re.I)
_CARD_WORDS = re.compile(r"card|debit|credit|visa|master|paypak|unionpay|\batm\b|کارڈ", re.I)
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_OTP_CODE = re.compile(
    r"(?i)((?:\botp\b|\bcode\b|\bpin\b|\bmpin\b|\btpin\b|password|کوڈ|پن)\D{0,25}?)"
    r"(?<!\d)(\d{4,8})(?![-\s.]?\d)"
)
_IBAN = re.compile(r"(?i)\bPK\s?\d{2}(?:\s?[A-Z0-9]){20}\b")
_EMAIL = re.compile(r"(?i)(?<![\w.+-])[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9-]+\.)+[a-z]{2,24}\b")
_URL = re.compile(r"(?i)\b(?:https?|hxxps?|ftp)://[^\s<>\"'`]+")
_BARE_HOST = re.compile(
    r"(?i)(?<![@\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})"
    r"(?::\d{2,5})?(/[^\s<>\"'`]*)?"
)
_TG_LINK = re.compile(
    r"(?i)\b(?:https?://)?(?:t|telegram)\.me/(\+[\w-]{8,}|joinchat/[\w-]{8,}|[a-z][\w]{3,31})"
)
_HANDLE = re.compile(r"(?<![\w@./])@([a-zA-Z][a-zA-Z0-9_]{4,31})\b")
_WA_LINK = re.compile(
    r"(?i)\b(?:https?://)?(?:wa\.me/|(?:api|web)\.whatsapp\.com/send/?\?(?:[^\s]*?&)?phone=)\+?(\d{8,15})"
)
_WA_GROUP = re.compile(r"(?i)\b(?:https?://)?chat\.whatsapp\.com/[\w-]{10,}")
# Phone candidates: optional + / ( then digits with spaces, dots, dashes or brackets.
_PHONE = re.compile(r"(?<![\w+])(?:\+|\(\+?)?\d[\d\s\-().]{5,40}\d(?![\w])")
_LONG_DIGITS = re.compile(r"(?<![\d])\d(?:[\d\s-]{8,24})\d(?!\d)")
_AMOUNT = re.compile(
    r"(?i)(?:(?:\brs\.?|\bpkr\.?|روپے)\s*(\d[\d,]*(?:\.\d+)?)\s*(k\b|lakh|lac|crore|thousand|hazaa?r|ہزار|لاکھ|کروڑ)?)"
    r"|(?:\b(\d[\d,]*(?:\.\d+)?)\s*(k\b|lakh|lac|crore|thousand|hazaa?r|ہزار|لاکھ|کروڑ)?\s*"
    r"(?:rs\b|pkr\b|rupees?\b|rupa[iy]?e?\b|rupay\b|روپے|روپیہ))"
)
_MULTIPLIER = {
    "k": 1_000,
    "thousand": 1_000,
    "hazar": 1_000,
    "hazaar": 1_000,
    "ہزار": 1_000,
    "lakh": 100_000,
    "lac": 100_000,
    "لاکھ": 100_000,
    "crore": 10_000_000,
    "کروڑ": 10_000_000,
}

# ---------------------------------------------------------------- refanging

_DEFANG = [
    (re.compile(r"(?i)\bhxxp(s?)"), r"http\1"),
    (re.compile(r"(?i)\bh\*\*p(s?)"), r"http\1"),
    (re.compile(r"\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?", re.I), "."),
    (re.compile(r"\[:\]|\(:\)"), ":"),
    (re.compile(r"\[/\]"), "/"),
    (re.compile(r"(?i)\[://\]"), "://"),
]


def refang(text: str) -> str:
    """Undo common defanging: hxxp, [.], (.), {.}, [dot], [:], [://]."""
    for rx, rep in _DEFANG:
        text = rx.sub(rep, text)
    return text


# ---------------------------------------------------------------- helpers


def iban_checksum_valid(iban: str) -> bool:
    """ISO 13616 / ISO 7064 mod-97-10 check."""
    s = re.sub(r"\s+", "", iban).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{1,30}", s):
        return False
    rearranged = s[4:] + s[:4]
    digits = "".join(str(int(c, 36)) for c in rearranged)
    return int(digits) % 97 == 1


def iban_with_checksum(country: str, bban: str) -> str:
    """Build an IBAN with valid check digits (used by tests and fixtures)."""
    body = bban.upper() + country.upper() + "00"
    check = 98 - int("".join(str(int(c, 36)) for c in body)) % 97
    return f"{country.upper()}{check:02d}{bban.upper()}"


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def mask_cnic(first5: str) -> str:
    return f"{first5}-*******-*"


def mobile_operator(national: str) -> str | None:
    """Operator for a 10-digit Pakistani mobile number (``3xxxxxxxxx``)."""
    try:
        prefix = int(national[:3])
    except ValueError:
        return None
    for rng, name in _OPERATORS:
        if prefix in rng:
            return name
    return None


def classify_phone(raw: str) -> tuple[str, str, dict[str, Any]] | None:
    """Return (canonical value, phone kind, attributes) or ``None`` if not a phone number.

    Kinds: ``mobile`` (+923xxxxxxxxx), ``landline`` (+92<area><subscriber>), ``uan``
    (``111xxxxxx``, the nationwide Universal Access Number, kept without area code),
    ``toll-free`` (``0800xxxxx``), ``premium`` (``0900xxxxx``) and ``international``.
    """
    s = raw.strip()
    digits = re.sub(r"\D", "", s)
    international = s.startswith("+") or s.startswith("(+") or digits.startswith("00")
    if digits.startswith("00"):
        digits = digits[2:]

    national: str | None = None
    if international or (digits.startswith("92") and len(digits) == 12 and digits[2] == "3"):
        if digits.startswith("92"):
            national = digits[2:]
        elif international:
            if not 8 <= len(digits) <= 15 or digits[0] == "0":
                return None
            return "+" + digits, "international", {"country_code_hint": digits[:3]}
    elif digits.startswith("0"):
        national = digits[1:]
    elif digits.startswith("111") and len(digits) == 9:
        national = digits
    else:
        return None

    n = national
    if re.fullmatch(r"3[0-9]{9}", n):
        attrs: dict[str, Any] = {"country": "PK"}
        if op := mobile_operator(n):
            attrs["operator"] = op
        return "+92" + n, "mobile", attrs
    if m := re.fullmatch(r"(?:(\d{2,3}))?(111\d{6})", n):
        attrs = {"country": "PK"}
        if m.group(1):
            attrs["area_code"] = m.group(1)
        return m.group(2), "uan", attrs
    if re.fullmatch(r"800\d{5}", n):
        return "0" + n, "toll-free", {"country": "PK"}
    if re.fullmatch(r"900\d{5}", n):
        return "0" + n, "premium", {"country": "PK"}
    if re.fullmatch(r"[2-9]\d{8,9}", n):
        # landline: 2-digit (21, 42, 51 ...) or 3-4 digit area code + 5-8 digit subscriber
        return "+92" + n, "landline", {"country": "PK"}
    return None


def _phone_segments(raw: str, offset: int) -> list[tuple[int, int, str]]:
    """Split a candidate into phone numbers ("0300 1234567 0321 7654321" holds two)."""
    text = raw.strip()
    if not text:
        return []
    base = offset + raw.index(text)
    if classify_phone(text):
        return [(base, base + len(text), text)]
    tokens = [(m.start(), m.end()) for m in re.finditer(r"\S+", text)]
    out: list[tuple[int, int, str]] = []
    i = 0
    while i < len(tokens):
        for j in range(i + 1, min(len(tokens), i + 6) + 1):
            a, b = tokens[i][0], tokens[j - 1][1]
            if classify_phone(text[a:b]):
                out.append((base + a, base + b, text[a:b]))
                i = j
                break
        else:
            i += 1
    return out


def _dedupe(items: list[Indicator]) -> list[Indicator]:
    seen: dict[tuple[str, str], Indicator] = {}
    for i in items:
        key = (i.kind, i.value)
        if key in seen:
            # merge attributes (e.g. WhatsApp flag on a number also written as text)
            seen[key].attributes.update({k: v for k, v in i.attributes.items() if v})
        else:
            seen[key] = i
    return list(seen.values())


def _blank(text: str, spans: list[tuple[int, int]]) -> str:
    """Replace spans by spaces so later regexes do not see them (offsets are kept)."""
    if not spans:
        return text
    chars = list(text)
    for a, b in spans:
        for i in range(a, b):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def _context(text: str, start: int, end: int, width: int = 40) -> str:
    return text[max(0, start - width) : end + width]


# ---------------------------------------------------------------- redaction


def redact(text: str) -> tuple[str, list[Indicator]]:
    """Mask victims' CNIC numbers, payment card numbers and one-time codes.

    Returns the redacted text and the (masked) CNIC indicators.
    """
    cnics: list[Indicator] = []

    def _cnic(m: re.Match[str]) -> str:
        masked = mask_cnic(m.group(1))
        cnics.append(Indicator("cnic", masked, masked, {"masked": True}))
        return masked

    text = _CNIC.sub(_cnic, text)

    def _cnic_plain(m: re.Match[str]) -> str:
        # 13 bare digits are a CNIC only when the context says so
        if not _CNIC_WORDS.search(_context(m.string, m.start(), m.end())):
            return m.group(0)
        return _cnic(m)

    text = _CNIC_PLAIN.sub(_cnic_plain, text)

    def _card(m: re.Match[str]) -> str:
        raw = m.group(0)
        digits = re.sub(r"\D", "", raw)
        if not 13 <= len(digits) <= 19 or not luhn_valid(digits) or digits[0] not in "23456":
            return raw
        grouped = bool(re.fullmatch(r"\d{4}([ -])\d{4}\1\d{4}\1\d{1,7}", raw.strip()))
        ctx = _context(m.string, m.start(), m.end())
        if not (_CARD_WORDS.search(ctx) or (grouped and not _ACCOUNT_WORDS.search(ctx))):
            return raw  # probably a bank account number, which we keep
        return f"{digits[:6]}{'*' * (len(digits) - 10)}{digits[-4:]}"

    text = _CARD.sub(_card, text)
    text = _OTP_CODE.sub(lambda m: m.group(1) + "******", text)
    return text, _dedupe(cnics)


# ---------------------------------------------------------------- extraction


def path_or_www(raw: str, host: str) -> bool:
    return host.startswith("www.") or "/" in raw.rstrip("/")


def _extract_urls(text: str, original: str) -> tuple[list[Indicator], list[tuple[int, int]]]:
    found: list[Indicator] = []
    spans: list[tuple[int, int]] = []
    orig_folded = original.casefold()

    def add(raw: str, start: int, end: int, explicit_scheme: bool) -> None:
        candidate = raw.rstrip(".,;:!?)]}'\"")
        try:
            value, _, attrs = normalize(EntityType.URL, candidate)
        except (InvalidObservable, ValueError):
            return
        host = attrs.get("host", "")
        if not attrs.get("host_is_ip"):
            parts = domain_parts(host)
            if not parts["suffix"] or not parts["label"] or parts["label"].isdigit():
                return
        if (
            not explicit_scheme
            and not path_or_www(raw, host)
            and domain_parts(host)["suffix"] not in _BARE_SUFFIXES
        ):
            return
        spans.append((start, start + len(candidate)))
        if host in _WA_CHAT_HOSTS:
            return  # click-to-chat link: kept as a phone number with whatsapp=True
        attrs = {**attrs, "defanged": host not in orig_folded}
        if host == "chat.whatsapp.com":
            attrs["whatsapp_group"] = True
        if host in _SHORTENERS:
            attrs["shortener"] = True
        found.append(Indicator("url", value, candidate, attrs))

    for m in _URL.finditer(text):
        add(m.group(0), m.start(), m.end(), True)
    rest = _blank(text, spans)
    for m in _BARE_HOST.finditer(rest):
        host = m.group(1)
        if host.lower().endswith((".jpg", ".png", ".pdf", ".apk")) and not m.group(2):
            # a file name, not a host
            continue
        add(m.group(0), m.start(), m.end(), False)
    return found, spans


# Bare host names (no scheme, no path) are accepted only under these suffixes, so that
# "ok.How" style typos are not read as domains.
_BARE_SUFFIXES = {
    "com",
    "net",
    "org",
    "info",
    "biz",
    "pk",
    "com.pk",
    "net.pk",
    "org.pk",
    "gov.pk",
    "edu.pk",
    "web.pk",
    "xyz",
    "top",
    "online",
    "site",
    "shop",
    "store",
    "live",
    "app",
    "me",
    "ly",
    "co",
    "io",
    "in",
    "cc",
    "club",
    "link",
    "click",
    "vip",
    "buzz",
    "icu",
    "life",
    "website",
    "space",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "ru",
    "cn",
    "ae",
    "uk",
    "co.uk",
    "tech",
    "pro",
    "win",
    "fun",
    "today",
    "support",
    "help",
    "services",
    "cloud",
    "page",
    "net.in",
    "cyou",
    "sbs",
    "lol",
    "rest",
    "monster",
    "work",
    "mobi",
    "bond",
}

_WA_CHAT_HOSTS = {"wa.me", "api.whatsapp.com", "web.whatsapp.com"}

_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "ow.ly",
    "tiny.cc",
    "rebrand.ly",
}


def extract(text: str, extra_numbers: list[str] | None = None) -> Extraction:
    """Extract every supported indicator from ``text``.

    ``extra_numbers`` are numbers given outside the text (e.g. the caller ID field of a
    complaint form); they become the first phone indicators.
    """
    original = clean(text)
    redacted, cnics = redact(original)
    work = refang(redacted)
    out = Extraction(cnics=cnics, redacted_text=redacted)

    phones: list[Indicator] = []
    for n in extra_numbers or []:
        if n and (c := classify_phone(clean(n))):
            phones.append(
                Indicator("phone", c[0], n, {"phone_kind": c[1], **c[2], "caller_id": True})
            )

    # Blank masked CNICs so their digits are never read as phone numbers.
    work = _blank(work, [m.span() for m in re.finditer(r"\d{5}-\*{7}-\*", work)])

    # E-mails first (their domains are not URLs).
    email_spans = []
    for m in _EMAIL.finditer(work):
        try:
            value, _, attrs = normalize(EntityType.EMAIL, m.group(0))
        except InvalidObservable:
            continue
        out.emails.append(Indicator("email", value, m.group(0), attrs))
        email_spans.append(m.span())
    work = _blank(work, email_spans)

    # WhatsApp click-to-chat links carry a phone number.
    for m in _WA_LINK.finditer(work):
        if c := classify_phone("+" + m.group(1)):
            phones.append(
                Indicator("phone", c[0], m.group(0), {"phone_kind": c[1], **c[2], "whatsapp": True})
            )

    # Telegram links and handles.
    tg_spans = []
    for m in _TG_LINK.finditer(work):
        target = m.group(1)
        if target.startswith(("+", "joinchat/")):
            value, attrs = f"https://t.me/{target}", {"invite": True, "platform": "telegram"}
        else:
            value, attrs = "@" + target.lower(), {"platform": "telegram", "link": True}
        out.telegram.append(Indicator("telegram", value, m.group(0), attrs))
        tg_spans.append(m.span())
    telegram_context = bool(_TELEGRAM_WORDS.search(work))
    for m in _HANDLE.finditer(work):
        attrs = {"platform": "telegram" if telegram_context else None}
        out.telegram.append(Indicator("telegram", "@" + m.group(1).lower(), m.group(0), attrs))
    work = _blank(work, tg_spans)

    # URLs (after refanging).
    out.urls, url_spans = _extract_urls(work, original)
    work = _blank(work, url_spans)

    # IBANs (validated), blanked so their digits are not read as numbers.
    iban_spans = []
    for m in _IBAN.finditer(work):
        compact = re.sub(r"\s+", "", m.group(0)).upper()
        if len(compact) != 24:
            continue
        valid = iban_checksum_valid(compact)
        bank = compact[4:8]
        attrs = {
            "account_type": "iban",
            "checksum_valid": valid,
            "bank_code": bank,
            "bank": BANK_CODES.get(bank),
        }
        if valid:
            out.ibans.append(Indicator("iban", compact, m.group(0), attrs))
        iban_spans.append(m.span())
    work = _blank(work, iban_spans)

    # Phone numbers.
    phone_spans: list[tuple[int, int]] = []
    mobile_at: list[tuple[int, int, Indicator]] = []
    for m in _PHONE.finditer(work):
        for start, end, raw in _phone_segments(m.group(0), m.start()):
            c = classify_phone(raw)
            if not c:
                continue
            ind = Indicator("phone", c[0], raw, {"phone_kind": c[1], **c[2]})
            phones.append(ind)
            phone_spans.append((start, end))
            if c[1] == "mobile":
                mobile_at.append((start, end, ind))
    out.phones = _dedupe(phones)

    # Wallets: the mobile number written closest to a wallet name is that wallet's account.
    for name, rx in _WALLET_RES.items():
        for w in rx.finditer(work):
            best: tuple[int, Indicator] | None = None
            for start, end, ind in mobile_at:
                gap = start - w.end() if start >= w.end() else w.start() - end
                if gap <= 40 and (best is None or gap < best[0]):
                    best = (gap, ind)
            if best:
                ind = best[1]
                out.wallets.append(
                    Indicator(
                        "wallet",
                        f"{name}:{ind.value}",
                        ind.raw,
                        {"account_type": "mobile-wallet", "provider": name, "msisdn": ind.value},
                    )
                )
    out.wallets = _dedupe(out.wallets)

    # Bank account numbers: long digit runs that are not phones, named as accounts.
    rest = _blank(work, phone_spans)
    for m in _LONG_DIGITS.finditer(rest):
        digits = re.sub(r"\D", "", m.group(0))
        if not 10 <= len(digits) <= 20:
            continue
        ctx = _context(rest, m.start(), m.end(), 40)
        if not _ACCOUNT_WORDS.search(ctx):
            continue
        provider = next((n for n, rx in _WALLET_RES.items() if rx.search(ctx)), None)
        attrs = {"account_type": "bank-account"}
        if provider:
            attrs["provider"] = provider
        out.accounts.append(Indicator("bank-account", digits, m.group(0).strip(), attrs))
    out.accounts = _dedupe(out.accounts)

    # Amounts in PKR.
    for m in _AMOUNT.finditer(original):
        num, mult = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        if not num:
            continue
        try:
            amount = float(num.replace(",", ""))
        except ValueError:
            continue
        amount *= _MULTIPLIER.get((mult or "").lower(), 1)
        if amount <= 0:
            continue
        value = str(int(amount)) if amount.is_integer() else f"{amount:.2f}"
        out.amounts.append(Indicator("amount", value, m.group(0).strip(), {"currency": "PKR"}))
    out.amounts = _dedupe(out.amounts)

    out.urls = _dedupe(out.urls)
    out.emails = _dedupe(out.emails)
    out.telegram = _dedupe(out.telegram)
    out.ibans = _dedupe(out.ibans)
    return out
