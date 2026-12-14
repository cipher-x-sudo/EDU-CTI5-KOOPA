"""Scan orchestration: Hugging Face model repositories and PyPI / npm packages.

Pure functions over the source interfaces (synchronous; the API and collectors run them
in a worker thread). They return plain dicts that are stored, returned by the API and
turned into pipeline events.
"""

from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

from koopa.modules.ai_threats import codescan, injection, modelscan, names
from koopa.modules.ai_threats.settings import AIThreatSettings
from koopa.modules.ai_threats.sources import ModelHub, PackageRegistry, SourceError, TooLarge

CODE_EXEC_RULES = {
    "exec-decoded",
    "js-eval-decoded",
    "reverse-shell",
    "download-exec",
    "npm-hook-exec",
    "pth-autorun",
    "crypto-miner",
}
EXFIL_RULES = {"exfil-endpoint", "credential-exfiltration"}
OBFUSCATION_RULES = {"js-obfuscator", "long-base64", "exec-decoded", "js-eval-decoded"}
SAFE_WEIGHT_EXT = (".safetensors", ".gguf", ".onnx", ".tflite", ".msgpack")


def _verdict(risk: int, hard: bool) -> str:
    if hard or risk >= 75:
        return "malicious"
    if risk >= 30:
        return "suspicious"
    return "clean"


def _iso(v: Any) -> str | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (d if d.tzinfo else d.replace(tzinfo=UTC)).isoformat()


# --------------------------------------------------------------------------- model repos


def scan_model_repo(
    hub: ModelHub,
    repo: str,
    settings: AIThreatSettings,
    revision: str = "main",
    files: list[str] | None = None,
    known_orgs: list[str] | None = None,
) -> dict[str, Any]:
    repo = repo.strip().strip("/")
    if repo.startswith("https://"):
        repo = repo.split("huggingface.co/", 1)[-1].split("/tree/")[0].split("/blob/")[0]
    report: dict[str, Any] = {
        "type": "model",
        "ecosystem": "huggingface",
        "target": repo,
        "revision": revision,
        "url": f"{settings.hf_endpoint.rstrip('/')}/{repo}",
        "exists": False,
        "verdict": "clean",
        "risk": 0,
        "files": [],
        "safe_files": [],
        "skipped": [],
        "reasons": [],
        "signals": {},
        "iocs": {"urls": [], "ips": [], "hashes": []},
    }
    info = hub.model_info(repo, revision)
    if info is None:
        report["verdict"] = "not_found"
        report["reasons"].append("repository not found or not accessible")
        return report
    report["exists"] = True
    report["sha"] = info.get("sha")
    report["metadata"] = {
        "author": info.get("author") or names.split_repo(repo)[0],
        "downloads": info.get("downloads"),
        "likes": info.get("likes"),
        "created_at": _iso(info.get("createdAt")),
        "last_modified": _iso(info.get("lastModified")),
        "gated": info.get("gated"),
        "private": info.get("private"),
        "library": info.get("library_name"),
        "pipeline_tag": info.get("pipeline_tag"),
        "tags": (info.get("tags") or [])[:30],
    }
    siblings = info.get("siblings") or []
    sizes = {
        s.get("rfilename"): int(s.get("size") or (s.get("lfs") or {}).get("size") or 0)
        for s in siblings
        if s.get("rfilename")
    }
    wanted = files or [f for f in sizes if modelscan.is_risky_format(f)]
    report["safe_files"] = [f for f in sizes if f.lower().endswith(SAFE_WEIGHT_EXT)][:50]

    hard = False
    risk = 0
    budget = settings.max_fetch_mb * 1024 * 1024
    for fname in wanted[: settings.max_files_per_repo]:
        if fname not in sizes and not files:
            continue
        try:
            fh = hub.open_file(repo, fname, revision, sizes.get(fname, 0))
            res = modelscan.scan_file(
                fh, fname, sizes.get(fname, 0), max_bytes=budget, compute_hash=False
            )
        except (SourceError, OSError) as exc:
            report["skipped"].append({"file": fname, "reason": str(exc)[:200]})
            continue
        d = res.as_dict()
        lfs = next((s.get("lfs") for s in siblings if s.get("rfilename") == fname), None)
        if lfs and lfs.get("sha256"):
            d["sha256"] = lfs["sha256"]
        report["files"].append(d)
        if res.verdict == "malicious":
            hard = True
            risk = max(risk, 95)
            report["signals"]["code_execution"] = True
            bad = ", ".join(f"{g.module}.{g.name}" for g in res.dangerous[:5]) or res.issues[0].code
            report["reasons"].append(f"{fname}: loads {bad}")
            if d.get("sha256"):
                report["iocs"]["hashes"].append(d["sha256"])
        elif res.verdict == "suspicious":
            risk = max(risk, 45)
            unknown = [f"{g.module}.{g.name}" for g in res.globals if g.risk == "unknown"][:5]
            report["reasons"].append(
                f"{fname}: unusual imports {', '.join(unknown)}"
                if unknown
                else f"{fname}: {res.issues[0].message if res.issues else 'suspicious'}"
            )
    if len(wanted) > settings.max_files_per_repo:
        report["skipped"].append(
            {"file": "*", "reason": f"only {settings.max_files_per_repo} files scanned"}
        )
    pickles = [
        f
        for f in report["files"]
        if str(f.get("format", "")).startswith(("pickle", "pytorch", "torchscript", "numpy"))
    ]
    if pickles and not report["safe_files"]:
        report["reasons"].append("weights only in pickle formats (no safetensors)")
        risk = max(risk, 10)

    # custom code (trust_remote_code)
    if settings.scan_custom_code:
        cfg_text = (
            hub.read_text(repo, "config.json", revision, 512_000)
            if "config.json" in sizes
            else None
        )
        auto_map = None
        if cfg_text:
            try:
                auto_map = json.loads(cfg_text).get("auto_map")
            except (ValueError, AttributeError):
                auto_map = None
        py_files = [f for f in sizes if f.endswith(".py")][:20]
        if py_files:
            texts = {}
            for f in py_files:
                t = hub.read_text(repo, f, revision, 1_000_000)
                if t:
                    texts[f] = t
            code = codescan.scan_files(texts)
            report["custom_code"] = {"auto_map": auto_map, **code.as_dict()}
            if auto_map:
                report["reasons"].append("needs trust_remote_code (custom Python in the repo)")
                risk = max(risk, 15)
            if code.rules & (CODE_EXEC_RULES | EXFIL_RULES):
                hard = True
                risk = max(risk, 90)
                report["signals"]["code_execution"] = True
                report["reasons"].append(
                    "custom code: "
                    + ", ".join(sorted(code.rules & (CODE_EXEC_RULES | EXFIL_RULES)))
                )
            elif code.score >= 30:
                risk = max(risk, 40 + code.score // 4)
                report["reasons"].append("custom code: " + ", ".join(sorted(code.rules)))
            if code.rules & EXFIL_RULES:
                report["signals"]["exfiltration"] = True
            report["iocs"]["urls"] += code.iocs["urls"]
            report["iocs"]["ips"] += code.iocs["ips"]

    # model card prompt injection (targets agents that read model cards)
    if settings.scan_model_card and "README.md" in sizes:
        card = hub.read_text(repo, "README.md", revision, 512_000)
        if card:
            inj = injection.analyze(card)
            if inj.verdict != "clean":
                report["model_card"] = {k: v for k, v in inj.as_dict().items() if k != "sanitized"}
                risk = max(risk, 60 if inj.verdict == "injection" else 30)
                report["signals"]["prompt_injection"] = True
                report["reasons"].append(f"model card: prompt injection ({inj.verdict})")

    # owner impersonating a well-known organisation
    imp = names.org_impersonation(repo, known_orgs or names.POPULAR["huggingface"])
    if imp:
        report["impersonation"] = imp.as_dict()
        report["signals"]["typosquat"] = True
        risk = max(risk, 35) + (15 if report["signals"].get("code_execution") else 0)
        report["reasons"].append(f"owner imitates '{imp.target}' ({imp.technique})")

    created = report["metadata"].get("created_at")
    if created:
        report["signals"]["created_at"] = created
    report["risk"] = min(100, risk)
    report["verdict"] = _verdict(report["risk"], hard)
    return report


# --------------------------------------------------------------------------- packages


def _pypi_meta(data: dict, version: str | None) -> dict[str, Any]:
    info = data.get("info") or {}
    ver = version or info.get("version")
    releases = data.get("releases") or {}
    files = data.get("urls") or releases.get(ver) or []
    uploads = [f.get("upload_time_iso_8601") for rel in releases.values() for f in rel]
    uploads = sorted(u for u in uploads if u)
    project_urls = info.get("project_urls") or {}
    repo = next(
        (
            u
            for k, u in project_urls.items()
            if any(w in k.lower() for w in ("source", "repo", "code", "github", "homepage"))
        ),
        None,
    )
    # the sdist runs setup.py on install; otherwise the smallest wheel is representative
    sdist = next((f for f in files if f.get("packagetype") == "sdist"), None)
    wheels = sorted(
        (f for f in files if f.get("packagetype") == "bdist_wheel"),
        key=lambda f: f.get("size") or 0,
    )
    archive = sdist or (wheels[0] if wheels else None)
    return {
        "version": ver,
        "summary": info.get("summary"),
        "author": info.get("author") or info.get("maintainer"),
        "author_email": info.get("author_email") or info.get("maintainer_email"),
        "homepage": info.get("home_page") or repo,
        "repository": repo,
        "releases": len(releases),
        "first_release": _iso(uploads[0]) if uploads else None,
        "latest_release": _iso(uploads[-1]) if uploads else None,
        "yanked": bool(info.get("yanked")),
        "archive": {
            "url": archive.get("url"),
            "filename": archive.get("filename"),
            "size": archive.get("size"),
            "sha256": (archive.get("digests") or {}).get("sha256"),
            "kind": archive.get("packagetype"),
        }
        if archive
        else None,
        "install_scripts": {},
        "maintainers": None,
    }


def _npm_meta(data: dict, version: str | None) -> dict[str, Any]:
    ver = version or (data.get("dist-tags") or {}).get("latest")
    v = (data.get("versions") or {}).get(ver) or {}
    times = data.get("time") or {}
    repo = v.get("repository") or data.get("repository")
    if isinstance(repo, dict):
        repo = repo.get("url")
    dist = v.get("dist") or {}
    scripts = v.get("scripts") or {}
    return {
        "version": ver,
        "summary": v.get("description") or data.get("description"),
        "author": (v.get("author") or {}).get("name")
        if isinstance(v.get("author"), dict)
        else v.get("author"),
        "author_email": None,
        "homepage": v.get("homepage") or data.get("homepage"),
        "repository": repo,
        "releases": len(data.get("versions") or {}),
        "first_release": _iso(times.get("created")),
        "latest_release": _iso(times.get(ver) or times.get("modified")),
        "yanked": bool(v.get("deprecated")),
        "archive": {
            "url": dist.get("tarball"),
            "filename": (dist.get("tarball") or "").rsplit("/", 1)[-1],
            "size": dist.get("unpackedSize"),
            "sha256": None,
            "sha1": dist.get("shasum"),
            "kind": "tarball",
        }
        if dist.get("tarball")
        else None,
        "install_scripts": {k: s for k, s in scripts.items() if k in codescan.NPM_HOOKS},
        "maintainers": len(data.get("maintainers") or []),
    }


def scan_package(
    registry: PackageRegistry,
    ecosystem: str,
    name: str,
    settings: AIThreatSettings,
    version: str | None = None,
    deep: bool = True,
    watch_targets: list[str] | None = None,
) -> dict[str, Any]:
    name = name.strip()
    targets = list(dict.fromkeys(names.POPULAR.get(ecosystem, []) + (watch_targets or [])))
    report: dict[str, Any] = {
        "type": "package",
        "ecosystem": ecosystem,
        "target": names.normalize(ecosystem, name),
        "version": version,
        "exists": False,
        "verdict": "clean",
        "risk": 0,
        "reasons": [],
        "signals": {},
        "iocs": {"urls": [], "ips": [], "hashes": []},
    }
    squats = names.squat_targets(ecosystem, name, targets)
    report["typosquat_of"] = [s.as_dict() for s in squats[:5]]
    data = registry.info(ecosystem, name, version)
    if data is None:
        report["verdict"] = "not_found"
        report["reasons"].append("package not found on the registry")
        if squats:
            report["reasons"].append(
                f"name imitates '{squats[0].target}' ({squats[0].technique}); unregistered"
            )
        return report
    report["exists"] = True
    meta = _pypi_meta(data, version) if ecosystem == "pypi" else _npm_meta(data, version)
    report["version"] = meta["version"]
    report["metadata"] = meta
    report["url"] = (
        f"https://pypi.org/project/{name}/"
        if ecosystem == "pypi"
        else f"https://www.npmjs.com/package/{name}"
    )

    risk = 0
    hard = False
    if squats:
        risk += 25
        report["signals"]["typosquat"] = True
        report["reasons"].append(f"name imitates '{squats[0].target}' ({squats[0].technique})")
    first = meta.get("first_release")
    if first:
        report["signals"]["created_at"] = first
        try:
            age = datetime.now(UTC) - datetime.fromisoformat(first)
        except ValueError:
            age = timedelta(days=9999)
        if age < timedelta(days=settings.new_package_days):
            risk += 10
            report["reasons"].append(f"first published {age.days} days ago")
    if not meta.get("repository") and not meta.get("homepage"):
        risk += 5
        report["reasons"].append("no source repository or homepage")
    if meta.get("install_scripts"):
        report["signals"]["install_hook"] = True
        report["reasons"].append("install scripts: " + ", ".join(meta["install_scripts"]))

    code = None
    archive = meta.get("archive")
    if deep and archive and archive.get("url"):
        try:
            blob = registry.download(archive["url"], settings.max_archive_mb * 1024 * 1024)
            archive["sha256"] = archive.get("sha256") or hashlib.sha256(blob).hexdigest()
            code = codescan.scan_archive(blob, archive.get("filename") or "")
        except TooLarge as exc:
            report["reasons"].append(f"archive too large for a deep scan ({exc})")
        except (SourceError, OSError) as exc:
            report["reasons"].append(f"archive download failed: {exc}")
    elif meta.get("install_scripts"):
        # metadata alone: npm hook commands
        code = codescan.CodeReport()
        codescan.scan_source("package.json", json.dumps({"scripts": meta["install_scripts"]}), code)

    if code is not None:
        report["code"] = code.as_dict()
        risk += code.score
        rules = code.rules
        if code.install_hooks:
            report["signals"]["install_hook"] = True
        if rules & CODE_EXEC_RULES:
            report["signals"]["code_execution"] = True
        if rules & EXFIL_RULES:
            report["signals"]["exfiltration"] = True
        if rules & OBFUSCATION_RULES:
            report["signals"]["obfuscated"] = True
        high = {f.rule for f in code.findings if f.severity == "high"}
        if high:
            report["reasons"].append("code: " + ", ".join(sorted(high)))
            if high & (CODE_EXEC_RULES | EXFIL_RULES) and (
                squats
                or code.install_hooks
                or any(codescan._is_install_file(f.file) for f in code.findings if f.rule in high)
            ):
                hard = True
        report["iocs"]["urls"] = code.iocs["urls"]
        report["iocs"]["ips"] = code.iocs["ips"]
    if archive and archive.get("sha256") and (hard or risk >= 30):
        report["iocs"]["hashes"].append(archive["sha256"])
    report["risk"] = min(100, risk)
    report["verdict"] = _verdict(report["risk"], hard)
    return report


def typosquat_check(
    registry: PackageRegistry,
    ecosystem: str,
    target: str,
    limit: int,
    check: bool,
    workers: int = 8,
) -> list[dict[str, Any]]:
    cands = names.candidates(ecosystem, target, limit=limit)
    if not check:
        return cands

    def probe(c: dict[str, Any]) -> None:
        try:
            data = registry.info(ecosystem, c["name"])
        except (SourceError, OSError):
            c["registered"] = None
            return
        c["registered"] = data is not None
        if data:
            meta = _pypi_meta(data, None) if ecosystem == "pypi" else _npm_meta(data, None)
            c["first_release"] = meta.get("first_release")
            c["summary"] = (meta.get("summary") or "")[:200]

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        list(pool.map(probe, cands))
    return cands
