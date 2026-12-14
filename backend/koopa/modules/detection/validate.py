"""Validation of generated (and uploaded) rules.

* Sigma: parsed and checked with pySigma (LGPL-2.1, extra ``detection``) when installed,
  with the core validators that work offline; otherwise a structural schema check.
* YARA: compiled with yara-python (Apache-2.0, extra ``detection``) when installed.

Both libraries are optional: generation works without them.
"""

import re
import uuid
from datetime import date
from functools import lru_cache
from typing import Any

VALID_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}
VALID_LEVEL = {"informational", "low", "medium", "high", "critical"}
REQUIRED = ("title", "id", "status", "description", "author", "date", "logsource", "detection")
_TAG = re.compile(r"^[a-z0-9_-]+\.[a-z0-9._-]+$")
_MODIFIERS = {
    "contains", "startswith", "endswith", "all", "base64", "base64offset", "utf16le",
    "utf16be", "wide", "utf16", "windash", "re", "i", "m", "s", "cidr", "exists", "expand",
    "fieldref", "gt", "gte", "lt", "lte", "cased", "neq",
}  # fmt: skip

# pySigma validators that need network access (ATT&CK download) or judge style rather
# than validity (escaped wildcards are required for literal * and ?).
_SKIP_VALIDATORS = {"attacktag", "escaped_wildcard", "duplicate_filename", "filename_length"}


def yaml_load_all(text: str) -> list[Any]:
    import yaml  # PyYAML (installed with pySigma; imported lazily)

    return [d for d in yaml.safe_load_all(text) if d is not None]


def sigma_available() -> bool:
    try:
        import sigma.rule  # noqa: F401
    except ImportError:
        return False
    return True


def yara_available() -> bool:
    try:
        import yara  # noqa: F401
    except ImportError:
        return False
    return True


def structural_check(doc: Any) -> list[str]:
    """Schema check of one Sigma rule (subset of the Sigma specification)."""
    if not isinstance(doc, dict):
        return ["rule is not a mapping"]
    errors = [f"missing field: {f}" for f in REQUIRED if f not in doc]
    if not isinstance(doc.get("title", ""), str) or len(str(doc.get("title", ""))) > 256:
        errors.append("title must be a string of at most 256 characters")
    if "id" in doc:
        try:
            uuid.UUID(str(doc["id"]))
        except ValueError:
            errors.append("id must be a UUID")
    if "status" in doc and doc["status"] not in VALID_STATUS:
        errors.append(f"invalid status: {doc['status']}")
    if "level" in doc and doc["level"] not in VALID_LEVEL:
        errors.append(f"invalid level: {doc['level']}")
    if (
        "date" in doc
        and not isinstance(doc["date"], date)
        and not re.fullmatch(r"\d{4}[-/]\d{2}[-/]\d{2}", str(doc["date"]))
    ):
        errors.append("date must be YYYY-MM-DD")
    for key in ("references", "falsepositives", "tags"):
        if key in doc and not (
            isinstance(doc[key], list) and all(isinstance(x, str) for x in doc[key])
        ):
            errors.append(f"{key} must be a list of strings")
    for t in doc.get("tags") or []:
        if isinstance(t, str) and not _TAG.match(t):
            errors.append(f"invalid tag: {t}")
    ls = doc.get("logsource")
    if "logsource" in doc and (
        not isinstance(ls, dict) or not ({"category", "product", "service"} & set(ls))
    ):
        errors.append("logsource needs category, product or service")
    det = doc.get("detection")
    if "detection" in doc:
        if not isinstance(det, dict) or "condition" not in det:
            errors.append("detection needs a condition")
        else:
            names = [k for k in det if k != "condition" and k != "timeframe"]
            if not names:
                errors.append("detection has no search identifiers")
            for name in names:
                sel = det[name]
                items = sel if isinstance(sel, list) else [sel]
                for item in items:
                    if isinstance(item, dict):
                        for field in item:
                            for mod in str(field).split("|")[1:]:
                                if mod not in _MODIFIERS:
                                    errors.append(f"unknown modifier: {mod}")
            cond = det.get("condition")
            conds = cond if isinstance(cond, list) else [cond]
            for c in conds:
                ids = set(re.findall(r"[A-Za-z_][A-Za-z0-9_*]*", str(c)))
                ids -= {"and", "or", "not", "of", "them", "all", "1"}
                for ident in ids:
                    pattern = re.compile("^" + re.escape(ident).replace(r"\*", ".*") + "$")
                    if not any(pattern.match(n) for n in names):
                        errors.append(f"condition references unknown identifier: {ident}")
    return errors


@lru_cache
def _pysigma_validator():
    from sigma.validation import SigmaValidator
    from sigma.validators.core import validators

    return SigmaValidator(v for k, v in validators.items() if k not in _SKIP_VALIDATORS)


def validate_sigma(text: str) -> list[str]:
    """Errors in a Sigma rule (empty list = valid)."""
    try:
        docs = yaml_load_all(text)
    except ImportError:
        return []  # no YAML parser: nothing more to check offline
    except Exception as exc:  # yaml.YAMLError
        return [f"invalid YAML: {exc}"]
    if len(docs) != 1:
        return [f"expected one rule, got {len(docs)} documents"]
    errors = structural_check(docs[0])
    if errors or not sigma_available():
        return errors
    from sigma.exceptions import SigmaError
    from sigma.rule import SigmaRule

    try:
        rule = SigmaRule.from_dict(docs[0])
    except SigmaError as exc:
        return [f"pySigma: {exc}"]
    return [
        f"pySigma {type(issue).__name__}: {issue.description}"
        for issue in _pysigma_validator().validate_rule(rule)
    ]


def compile_yara(text: str) -> list[str]:
    """Compile errors of a YARA source (empty list = valid, or yara-python not installed)."""
    if not yara_available():
        return []
    import yara

    try:
        yara.compile(source=text)
    except yara.SyntaxError as exc:
        return [f"yara: {exc}"]
    except yara.Error as exc:
        return [f"yara: {exc}"]
    return []


def validate(fmt: str, text: str) -> list[str]:
    if fmt == "sigma":
        return validate_sigma(text)
    if fmt == "yara":
        return compile_yara(text)
    return []
