"""Unicode and spelling normalisation for English, Urdu script and Roman Urdu text.

Two forms are used:

* :func:`clean` keeps the text readable (NFKC, Urdu/Arabic-Indic digits to ASCII,
  invisible characters removed). Extractors run on it.
* :func:`fold` is the matching form for the classifier: case-folded, Urdu letter
  variants unified, diacritics removed, simple leetspeak undone and stretched letters
  ("pleaseee") collapsed.
"""

import re
import unicodedata

# Arabic-Indic (U+0660..) and Extended Arabic-Indic / Urdu (U+06F0..) digits.
_DIGITS = {ord(c): str(i) for i, c in enumerate("٠١٢٣٤٥٦٧٨٩")}
_DIGITS.update({ord(c): str(i) for i, c in enumerate("۰۱۲۳۴۵۶۷۸۹")})

# Zero-width and bidi control characters used to break up keywords.
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0xFEFF, 0x00AD, 0x061C, 0x0640], None
)

# Arabic code points that Urdu writes with different letters.
_URDU_LETTERS = str.maketrans(
    {
        "ي": "ی",  # Arabic yeh -> Farsi/Urdu yeh
        "ى": "ی",  # alef maksura
        "ك": "ک",  # Arabic kaf -> keheh
        "ه": "ہ",  # heh -> heh goal
        "ة": "ہ",  # teh marbuta
        "ۃ": "ہ",
        "ۀ": "ہ",
        "أ": "ا",
        "إ": "ا",
        "ٱ": "ا",
        "ؤ": "و",
    }
)
# Harakat, superscript alef and other Arabic combining marks.
_URDU_MARKS = re.compile("[ً-ٰٟۖ-ۭ]")

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"})
_LEET_TOKEN = re.compile(r"\b(?=\w*[a-z])(?=\w*[01345])[a-z0-9]{3,}\b")
_STRETCH = re.compile(r"([a-z])\1{2,}")
_SPACE = re.compile(r"\s+")

_URDU_RANGE = re.compile("[؀-ۿݐ-ݿﭐ-﷿ﹰ-﻿]")
_LATIN = re.compile(r"[a-zA-Z]")


def clean(text: str) -> str:
    """Readable normalised text: NFKC, ASCII digits, no invisible characters."""
    text = unicodedata.normalize("NFKC", text or "")
    text = text.translate(_DIGITS).translate(_INVISIBLE)
    return text.replace("\r\n", "\n")


def _unleet(match: re.Match[str]) -> str:
    token = match.group(0)
    # keep tokens that are mostly digits (numbers, codes, amounts like "50k")
    digits = sum(c.isdigit() for c in token)
    return token if digits * 2 > len(token) else token.translate(_LEET)


def fold_letters(text: str) -> str:
    """Unify Urdu letter variants and drop diacritics (also applied to lexicon patterns)."""
    return _URDU_MARKS.sub("", text.translate(_URDU_LETTERS))


def fold(text: str) -> str:
    """Matching form used by the scam classifier."""
    text = clean(text).casefold()
    text = fold_letters(text)
    text = _LEET_TOKEN.sub(_unleet, text)
    text = _STRETCH.sub(r"\1\1", text)
    return _SPACE.sub(" ", text).strip()


def script_counts(text: str) -> tuple[int, int]:
    """(Urdu/Arabic letters, Latin letters)."""
    return len(_URDU_RANGE.findall(text)), len(_LATIN.findall(text))
