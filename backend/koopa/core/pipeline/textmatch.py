"""String-matching primitives: Aho-Corasick keyword search, edit distance, homoglyph skeletons."""

import re
import unicodedata
from collections import deque
from dataclasses import dataclass, field

# Visually confusable characters mapped to a Latin "skeleton" (subset of Unicode TR39 data,
# plus the digit/letter swaps typosquatters use most).
_CONFUSABLES = {
    # Cyrillic
    "а": "a",
    "в": "b",
    "е": "e",
    "к": "k",
    "м": "m",
    "н": "h",
    "о": "o",
    "р": "p",
    "с": "c",
    "т": "t",
    "у": "y",
    "х": "x",
    "і": "i",
    "ј": "j",
    "ѕ": "s",
    "ԁ": "d",
    "ɡ": "g",
    "ӏ": "l",
    "һ": "h",
    # Greek
    "α": "a",
    "β": "b",
    "ε": "e",
    "ι": "i",
    "κ": "k",
    "ν": "v",
    "ο": "o",
    "ρ": "p",
    "τ": "t",
    "υ": "u",
    "χ": "x",
    # digits and symbols
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "i": "l",
    "|": "l",
}
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))


_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLES)


def skeleton(text: str) -> str:
    """Collapse visually similar strings to the same form ('hbI-0nline' -> 'hbl-online')."""
    text = text.casefold()
    if not text.isascii():  # NFKD and combining marks only matter outside ASCII
        text = unicodedata.normalize("NFKD", text)
        text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.translate(_CONFUSABLE_TABLE)
    for src, dst in _MULTI:
        text = text.replace(src, dst)
    return text


def damerau_levenshtein(a: str, b: str) -> int:
    """Optimal string alignment distance (insert, delete, substitute, transpose)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if not la or not lb:
        return la or lb
    prev2: list[int] = []
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


def similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    return 1.0 - damerau_levenshtein(a, b) / max(len(a), len(b))


def tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^0-9a-zÀ-￿]+", text.casefold()) if t]


@dataclass
class _Node:
    children: dict[str, int] = field(default_factory=dict)
    fail: int = 0
    outputs: list[str] = field(default_factory=list)


class AhoCorasick:
    """Multi-pattern substring search in O(text + matches)."""

    def __init__(self, patterns: list[str]):
        self._nodes = [_Node()]
        for p in {p for p in patterns if p}:
            self._add(p)
        self._build()

    def _add(self, pattern: str) -> None:
        node = 0
        for ch in pattern:
            nxt = self._nodes[node].children.get(ch)
            if nxt is None:
                nxt = len(self._nodes)
                self._nodes.append(_Node())
                self._nodes[node].children[ch] = nxt
            node = nxt
        self._nodes[node].outputs.append(pattern)

    def _build(self) -> None:
        queue: deque[int] = deque()
        for child in self._nodes[0].children.values():
            queue.append(child)
        while queue:
            idx = queue.popleft()
            for ch, child in self._nodes[idx].children.items():
                queue.append(child)
                f = self._nodes[idx].fail
                while f and ch not in self._nodes[f].children:
                    f = self._nodes[f].fail
                cand = self._nodes[f].children.get(ch, 0)
                self._nodes[child].fail = cand if cand != child else 0
                self._nodes[child].outputs += self._nodes[self._nodes[child].fail].outputs

    def search(self, text: str) -> list[tuple[int, str]]:
        """Return (start_index, pattern) for every occurrence."""
        node, found = 0, []
        for i, ch in enumerate(text):
            while node and ch not in self._nodes[node].children:
                node = self._nodes[node].fail
            node = self._nodes[node].children.get(ch, 0)
            for p in self._nodes[node].outputs:
                found.append((i - len(p) + 1, p))
        return found
