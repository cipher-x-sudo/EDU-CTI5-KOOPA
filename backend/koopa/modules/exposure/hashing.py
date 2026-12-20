"""Page fingerprints: favicon MurmurHash3 (Shodan ``http.favicon.hash`` compatible) and simhash.

MurmurHash3 x86_32 is implemented here from Austin Appleby's public-domain reference, so
the module needs no compiled extension.
"""

import base64
import hashlib
import re
from collections.abc import Iterable

_M32 = 0xFFFFFFFF


def _rotl32(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & _M32


def murmur3_32(data: bytes | str, seed: int = 0) -> int:
    """MurmurHash3 x86_32 as a signed 32-bit int (same value as ``mmh3.hash``)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & _M32
    n = len(data)
    tail = n - n % 4
    for i in range(0, tail, 4):
        k = int.from_bytes(data[i : i + 4], "little")
        k = (k * c1) & _M32
        k = _rotl32(k, 15)
        k = (k * c2) & _M32
        h ^= k
        h = _rotl32(h, 13)
        h = (h * 5 + 0xE6546B64) & _M32
    k = 0
    rest = n & 3
    if rest == 3:
        k ^= data[tail + 2] << 16
    if rest >= 2:
        k ^= data[tail + 1] << 8
    if rest >= 1:
        k ^= data[tail]
        k = (k * c1) & _M32
        k = _rotl32(k, 15)
        k = (k * c2) & _M32
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _M32
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _M32
    h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h


def favicon_hash(content: bytes) -> int:
    """Shodan-style favicon hash: mmh3 of the base64 (MIME, 76-char lines) encoding."""
    return murmur3_32(base64.encodebytes(content))


def favicon_dhash(content: bytes) -> str | None:
    """64-bit difference hash (dHash) of an image as 16 hex chars; ``None`` if not an image."""
    try:
        import io

        from PIL import Image

        with Image.open(io.BytesIO(content)) as img:
            gray = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            pixels = gray.tobytes()
    except Exception:
        return None
    bits = 0
    for row in range(8):
        for col in range(8):
            left = pixels[row * 9 + col]
            right = pixels[row * 9 + col + 1]
            bits = (bits << 1) | (1 if left > right else 0)
    return f"{bits:016x}"


_TAG = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9]*)")
_TEXT = re.compile(r"[^\W_]{2,}", re.UNICODE)
_STRIP = re.compile(r"<(script|style)[^>]*>.*?</\1\s*>", re.S | re.I)
_MARKUP = re.compile(r"<[^>]+>")


def html_features(html: str) -> list[str]:
    """Structure + text features of an HTML document (tag sequence and words)."""
    tags = [t.lower() for t in _TAG.findall(html)]
    text = _MARKUP.sub(" ", _STRIP.sub(" ", html)).casefold()
    words = _TEXT.findall(text)
    feats = [f"t:{' '.join(tags[i : i + 3])}" for i in range(max(0, len(tags) - 2))]
    feats += [f"w:{' '.join(words[i : i + 2])}" for i in range(max(0, len(words) - 1))]
    return feats or [f"t:{t}" for t in tags] or [f"w:{w}" for w in words]


def simhash(features: Iterable[str], bits: int = 64) -> int:
    """Charikar simhash of a feature multiset."""
    acc = [0] * bits
    nbytes = bits // 8
    any_feature = False
    for f in features:
        any_feature = True
        h = int.from_bytes(hashlib.blake2b(f.encode(), digest_size=nbytes).digest(), "big")
        for i in range(bits):
            acc[i] += 1 if (h >> i) & 1 else -1
    if not any_feature:
        return 0
    return sum(1 << i for i in range(bits) if acc[i] > 0)


def html_simhash(html: str) -> str:
    """64-bit simhash of an HTML page as 16 hex characters."""
    return f"{simhash(html_features(html)):016x}"


def hamming(a: str | int, b: str | int) -> int:
    x = int(a, 16) if isinstance(a, str) else a
    y = int(b, 16) if isinstance(b, str) else b
    return (x ^ y).bit_count()
