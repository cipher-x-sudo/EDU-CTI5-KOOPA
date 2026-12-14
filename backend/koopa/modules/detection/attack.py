"""MITRE ATT&CK catalog: tactics and techniques.

The catalog is read from a STIX 2.1 bundle (MITRE's ``enterprise-attack.json``) given by
path or URL in ``KOOPA_DETECTION_ATTACK_BUNDLE``, or from the subset bundled with KOOPA
(``data/attack_enterprise_subset.json``), which works offline.

ATT&CK data © The MITRE Corporation, used under the ATT&CK terms of use.
"""

import json
import logging
import re
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

log = logging.getLogger("koopa.detection.attack")

SUBSET_PATH = Path(__file__).parent / "data" / "attack_enterprise_subset.json"

TECHNIQUE_RE = re.compile(r"(?i)\bT(\d{4})(?:\.(\d{3}))?\b")
# "attack.t1566.001" as used in Sigma tags
_TAG_RE = re.compile(r"(?i)^attack\.t(\d{4})(?:\.(\d{3}))?$")


def normalize_technique_id(value: str) -> str | None:
    """``t1566.001`` / ``attack.t1566.001`` / ``T1566/001`` → ``T1566.001`` (None if not an id)."""
    v = value.strip()
    m = _TAG_RE.match(v)
    if not m:
        m = re.fullmatch(r"(?i)T(\d{4})(?:[./](\d{3}))?", v)
    if not m:
        return None
    return f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else "")


def find_technique_ids(text: str) -> list[str]:
    """Every technique id mentioned in a free-text string, in order, without duplicates."""
    out = [f"T{a}" + (f".{b}" if b else "") for a, b in TECHNIQUE_RE.findall(text)]
    return list(dict.fromkeys(x.upper() for x in out))


def parent_of(technique_id: str) -> str | None:
    return technique_id.split(".")[0] if "." in technique_id else None


@dataclass(frozen=True)
class Tactic:
    id: str  # TA0001
    shortname: str  # initial-access
    name: str  # Initial Access


@dataclass(frozen=True)
class Technique:
    id: str  # T1566.001
    name: str
    tactics: tuple[str, ...]  # tactic shortnames
    parent: str | None = None
    url: str = ""

    @property
    def is_subtechnique(self) -> bool:
        return self.parent is not None


@dataclass
class AttackCatalog:
    tactics: list[Tactic]
    techniques: dict[str, Technique]
    version: str = ""
    domain: str = "enterprise-attack"
    source: str = ""
    _by_name: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for t in self.techniques.values():
            key = t.name.casefold()
            if t.parent and t.parent in self.techniques:
                # "Phishing: Spearphishing Link" is the full name of a sub-technique
                self._by_name.setdefault(
                    f"{self.techniques[t.parent].name}: {t.name}".casefold(), t.id
                )
            else:
                self._by_name.setdefault(key, t.id)

    def get(self, technique_id: str) -> Technique | None:
        return self.techniques.get(technique_id)

    def tactic(self, shortname: str) -> Tactic | None:
        return next((t for t in self.tactics if t.shortname == shortname), None)

    def resolve(self, value: str) -> str | None:
        """A technique id from an id, a Sigma tag or a technique name (None if unknown form)."""
        tid = normalize_technique_id(value)
        if tid:
            return tid
        return self._by_name.get(value.strip().casefold())

    def full_name(self, technique_id: str) -> str:
        t = self.techniques.get(technique_id)
        if t is None:
            return technique_id
        if t.parent and t.parent in self.techniques:
            return f"{self.techniques[t.parent].name}: {t.name}"
        return t.name

    def tactics_of(self, technique_id: str) -> tuple[str, ...]:
        t = self.techniques.get(technique_id) or self.techniques.get(parent_of(technique_id) or "")
        return t.tactics if t else ()

    def subtechniques(self, technique_id: str) -> list[str]:
        return sorted(t.id for t in self.techniques.values() if t.parent == technique_id)


def _url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def load_subset(path: Path = SUBSET_PATH) -> AttackCatalog:
    data = json.loads(path.read_text(encoding="utf-8"))
    tactics = [Tactic(*row) for row in data["tactics"]]
    techniques = {
        tid: Technique(tid, name, tuple(tac), parent_of(tid), _url(tid))
        for tid, name, tac in data["techniques"]
    }
    return AttackCatalog(
        tactics,
        techniques,
        version=str(data.get("attack_version", "")),
        domain=data.get("domain", "enterprise-attack"),
        source="bundled-subset",
    )


def _mitre_ref(obj: dict[str, Any]) -> dict[str, Any] | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
            return ref
    return None


def parse_stix_bundle(bundle: dict[str, Any], source: str = "stix") -> AttackCatalog:
    """Build a catalog from a MITRE ATT&CK STIX 2.x bundle (revoked/deprecated objects skipped)."""
    objects = bundle.get("objects") or []
    live = [o for o in objects if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    tactic_by_stix: dict[str, Tactic] = {}
    for o in live:
        if o.get("type") != "x-mitre-tactic":
            continue
        ref = _mitre_ref(o)
        if ref and o.get("x_mitre_shortname"):
            tactic_by_stix[o["id"]] = Tactic(ref["external_id"], o["x_mitre_shortname"], o["name"])

    # tactic order: from the matrix if present, else by TA id
    order: list[Tactic] = []
    for o in live:
        if o.get("type") == "x-mitre-matrix":
            order = [tactic_by_stix[r] for r in o.get("tactic_refs", []) if r in tactic_by_stix]
            break
    if not order:
        order = sorted(tactic_by_stix.values(), key=lambda t: t.id)

    domain = "enterprise-attack"
    techniques: dict[str, Technique] = {}
    for o in live:
        if o.get("type") != "attack-pattern":
            continue
        ref = _mitre_ref(o)
        if not ref or not ref.get("external_id", "").startswith("T"):
            continue
        tid = ref["external_id"]
        phases = tuple(
            p["phase_name"]
            for p in o.get("kill_chain_phases") or []
            if str(p.get("kill_chain_name", "")).startswith("mitre")
        )
        domains = o.get("x_mitre_domains") or []
        if domains:
            domain = domains[0]
        techniques[tid] = Technique(
            tid, o.get("name", tid), phases, parent_of(tid), ref.get("url") or _url(tid)
        )
    version = ""
    for o in objects:
        if o.get("type") == "x-mitre-collection":
            version = str(o.get("x_mitre_version", ""))
            break
    if not version:
        versions = {o.get("x_mitre_attack_spec_version") for o in objects} - {None}
        version = max(versions) if versions else ""
    return AttackCatalog(order, techniques, version=version, domain=domain, source=source)


def _read_bundle(location: str, timeout: float) -> dict[str, Any]:
    if re.match(r"(?i)^https?://", location):
        req = urllib.request.Request(location, headers={"User-Agent": "koopa-detection"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (configured URL)
            return json.loads(resp.read())
    return json.loads(Path(location).read_text(encoding="utf-8"))


@lru_cache(maxsize=4)
def load_catalog(location: str = "", timeout: float = 30.0) -> AttackCatalog:
    """The configured catalog. Falls back to the bundled subset if the bundle cannot be read."""
    if location:
        try:
            return parse_stix_bundle(_read_bundle(location, timeout), source=location)
        except (OSError, ValueError, KeyError) as exc:
            log.warning("cannot load ATT&CK bundle %s (%s); using bundled subset", location, exc)
    return load_subset()


def get_catalog() -> AttackCatalog:
    from koopa.modules.detection.settings import get_detection_settings

    s = get_detection_settings()
    return load_catalog(s.attack_bundle, s.attack_bundle_timeout)


def tactic_tags(catalog: AttackCatalog, technique_ids: Iterable[str]) -> list[str]:
    """Sigma tags for techniques: tactics first (``attack.initial-access``), then ids."""
    tactics: list[str] = []
    ids: list[str] = []
    for tid in technique_ids:
        for tac in catalog.tactics_of(tid):
            tag = f"attack.{tac}"
            if tag not in tactics:
                tactics.append(tag)
        tag = f"attack.{tid.lower()}"
        if tag not in ids:
            ids.append(tag)
    return tactics + ids
