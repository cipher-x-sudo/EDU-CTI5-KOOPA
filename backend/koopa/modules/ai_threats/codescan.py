"""Static analysis of package source (PyPI sdists/wheels, npm tarballs, model repo code).

Looks for the behaviour seen in real malicious packages: code that runs at install or
import time, decodes and executes hidden payloads, downloads and runs binaries, opens
reverse shells, harvests credentials and AI API keys, and sends data to paste sites,
chat webhooks or tunnelling services. Nothing is executed.
"""

from __future__ import annotations

import io
import json
import re
import tarfile
import zipfile
from dataclasses import asdict, dataclass, field
from typing import Any

TEXT_EXT = (
    ".py",
    ".pyw",
    ".pth",
    ".js",
    ".cjs",
    ".mjs",
    ".ts",
    ".json",
    ".cfg",
    ".toml",
    ".sh",
    ".bash",
    ".ps1",
    ".bat",
    ".cmd",
    ".vbs",
    ".txt",
    ".jinja",
    ".j2",
)
MAX_MEMBER = 2 * 1024 * 1024
MAX_TOTAL = 40 * 1024 * 1024
MAX_FINDINGS = 300
# files that run when the package is installed (not merely imported)
INSTALL_FILES = ("setup.py", "install.js", "preinstall.js", "postinstall.js", "install.py")
# Not shipped as runtime code: skipped (malware there never runs on install or import).
NON_RUNTIME_DIR = re.compile(
    r"(^|/)(tests?|testing|examples?|docs?|samples?|benchmarks?|\.github|\.circleci|ci)/", re.I
)
DATA_EXT = (".json", ".txt", ".cfg", ".toml")

# (id, severity, description, regex, where) — where: any | install (install-time files only)
RULES: list[tuple[str, str, str, str, str]] = [
    (
        "exec-decoded",
        "high",
        "executes decoded/obfuscated code",
        r"\b(exec|eval)\s*\(\s*(?:compile\s*\()?\s*(?:base64|codecs|zlib|marshal|bz2|lzma|"
        r"bytes\.fromhex|binascii|__import__\(|['\"][A-Za-z0-9+/=]{80,})",
        "any",
    ),
    (
        "js-eval-decoded",
        "high",
        "evaluates decoded JavaScript",
        r"(eval|Function)\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent)\s*\(",
        "any",
    ),
    (
        "reverse-shell",
        "high",
        "reverse shell",
        r"(/dev/tcp/|bash\s+-i\s*>&|nc\s+-e\s|pty\.spawn\(|socket\.socket\(.{0,200}"
        r"(subprocess|os\.dup2)|child_process.{0,120}net\.Socket)",
        "any",
    ),
    (
        "download-exec",
        "high",
        "downloads and runs a program",
        r"(curl|wget|Invoke-WebRequest|iwr)\b[^\n]{0,200}(\|\s*(ba)?sh|&&\s*chmod|\.exe|"
        r"Start-Process|-o\s+/tmp/)|urlretrieve\([^\n]{0,200}\)[^\n]{0,200}(Popen|system|"
        r"startfile|chmod)",
        "any",
    ),
    (
        "exfil-endpoint",
        "high",
        "sends data to a paste site, chat webhook or tunnel",
        r"(discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services|"
        r"pastebin\.com/(raw|api)|paste\.ee|transfer\.sh|webhook\.site|requestbin|pipedream\.net|"
        r"ngrok(-free)?\.(io|app)|trycloudflare\.com|interact\.sh|oast\.(fun|pro|site|me|live)|"
        r"burpcollaborator\.net|canarytokens|ipinfo\.io/json|api\.ipify\.org)",
        "any",
    ),
    (
        "ai-key-theft",
        "low",
        "reads AI service API keys or tokens",
        r"(?-i:OPENAI_API_KEY|ANTHROPIC_API_KEY|HF_TOKEN|HUGGING_?FACE_HUB_TOKEN|GOOGLE_API_KEY|"
        r"GEMINI_API_KEY|MISTRAL_API_KEY|COHERE_API_KEY|GROQ_API_KEY|REPLICATE_API_TOKEN|"
        r"\.cache/huggingface/token)",
        "any",
    ),
    (
        "credential-paths",
        "medium",
        "reads credential stores, wallets or browser data",
        r"(?-i:\.aws/credentials|\.ssh/id_(rsa|ed25519)|\.npmrc|\.pypirc|\.git-credentials|"
        r"\.docker/config\.json|\.kube/config|Login Data|Local State|wallet\.dat|"
        r"Exodus/|Electrum/|nkbihfbeogaeaoehlefnkodbefgpgknn)",
        "any",
    ),
    (
        "env-dump",
        "medium",
        "collects all environment variables",
        r"(dict\(os\.environ\)|os\.environ\.copy\(\)|json\.dumps\(\s*(dict\()?os\.environ|"
        r"JSON\.stringify\(\s*process\.env\s*\))",
        "any",
    ),
    (
        "install-hook",
        "medium",
        "overrides the install command",
        r"cmdclass\s*=\s*\{[^}]*['\"](install|develop|egg_info|bdist_wheel)['\"]",
        "install",
    ),
    (
        "process-exec",
        "medium",
        "starts processes",
        r"\b(os\.system|os\.popen|subprocess\.(Popen|call|run|check_output|check_call)|"
        r"child_process|execSync|spawnSync|os\.startfile|ShellExecute)\b",
        "install",
    ),
    (
        "network-at-install",
        "medium",
        "network access in install/import-time code",
        r"\b(urllib\.request|urlopen|requests\.(get|post)|httpx\.|http\.client|socket\.connect|"
        r"https?\.request\(|fetch\(|axios\.)",
        "install",
    ),
    (
        "dynamic-import",
        "low",
        "imports modules dynamically",
        r"__import__\(\s*['\"](os|subprocess|base64|socket|ctypes|marshal)['\"]",
        "any",
    ),
    (
        "hidden-window",
        "medium",
        "runs hidden processes on Windows",
        r"(CREATE_NO_WINDOW|-WindowStyle\s+Hidden|SW_HIDE|pythonw\.exe)",
        "any",
    ),
    (
        "persistence",
        "medium",
        "installs persistence",
        r"(crontab\s+-|/etc/rc\.local|\\CurrentVersion\\Run|schtasks\s+/create|LaunchAgents|"
        r"systemctl\s+enable|\.bashrc)",
        "any",
    ),
    (
        "js-obfuscator",
        "medium",
        "obfuscated JavaScript",
        r"(_0x[a-f0-9]{4,6}\s*\(|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){40,})",
        "any",
    ),
    (
        "long-base64",
        "medium",
        "large embedded base64 blob",
        r"['\"][A-Za-z0-9+/]{600,}={0,2}['\"]",
        "any",
    ),
    (
        "crypto-miner",
        "high",
        "cryptocurrency miner",
        r"(xmrig|stratum\+tcp://|cryptonight|coinhive|minexmr|nanopool\.org)",
        "any",
    ),
]
_COMPILED = [(i, s, d, re.compile(rx, re.I | re.S), w) for i, s, d, rx, w in RULES]
WEIGHT = {"high": 40, "medium": 15, "low": 5}

# lifecycle scripts that run on `npm install <pkg>` (prepare only runs for git/local installs)
NPM_HOOKS = ("preinstall", "install", "postinstall", "preuninstall", "uninstall")
_NET = re.compile(
    r"\b(urlopen|requests\.(get|post|put)|httpx\.(get|post)|http\.client|socket\.connect|"
    r"https?\.request\(|fetch\(|axios\.(get|post)|XMLHttpRequest|smtplib)",
    re.I,
)
_URL = re.compile(r"https?://[^\s'\"<>()\\`]{4,200}", re.I)
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BENIGN_HOSTS = (
    "pypi.org",
    "files.pythonhosted.org",
    "python.org",
    "github.com",
    "githubusercontent.com",
    "npmjs.org",
    "npmjs.com",
    "nodejs.org",
    "readthedocs.io",
    "readthedocs.org",
    "apache.org",
    "opensource.org",
    "w3.org",
    "mozilla.org",
    "huggingface.co",
    "pytorch.org",
    "tensorflow.org",
    "googleapis.com",
    "microsoft.com",
    "creativecommons.org",
    "gnu.org",
    "example.com",
    "localhost",
    "127.0.0.1",
    "schema.org",
    "json-schema.org",
    "openai.com",
    "anthropic.com",
    "shields.io",
    "badge.fury.io",
    "travis-ci.org",
    "codecov.io",
    "gitlab.com",
    "bitbucket.org",
    "sourceforge.net",
    "stackoverflow.com",
)


@dataclass
class CodeFinding:
    rule: str
    severity: str
    message: str
    file: str
    line: int
    snippet: str


@dataclass
class CodeReport:
    files_scanned: int = 0
    bytes_scanned: int = 0
    findings: list[CodeFinding] = field(default_factory=list)
    install_hooks: list[str] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=lambda: {"urls": [], "ips": []})
    partial: bool = False
    error: str | None = None

    @property
    def score(self) -> int:
        """0-100. Each rule counts once (its worst file). Medium/low behaviour outside
        install-time files is common in legitimate packages, so it weighs less, and
        without any high-severity finding the score stays below the suspicious line."""
        per_rule: dict[str, int] = {}
        for f in self.findings:
            w = WEIGHT.get(f.severity, 0)
            if f.severity != "high" and not _is_install_file(f.file):
                w = min(w, 8)
            per_rule[f.rule] = max(per_rule.get(f.rule, 0), w)
        total = sum(per_rule.values()) + (10 if self.install_hooks else 0)
        if not any(f.severity == "high" for f in self.findings):
            total = min(total, 25)
        return min(total, 100)

    @property
    def rules(self) -> set[str]:
        return {f.rule for f in self.findings}

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["score"] = self.score
        return d


def _is_install_file(path: str) -> bool:
    base = path.rsplit("/", 1)[-1].lower()
    return base in INSTALL_FILES or base.endswith(".pth")


def _secret_theft(hits: set[str], text: str) -> bool:
    """Secrets read *and* sent out in the same file.

    Every AI SDK reads its own API key and build tools copy the environment, so those
    plus a generic network call only count in install-time code (see ``scan_source``);
    credential stores with network access, or any secret plus a known exfiltration
    endpoint, count anywhere.
    """
    secrets = hits & {"ai-key-theft", "credential-paths", "env-dump"}
    if not secrets:
        return False
    if "exfil-endpoint" in hits:
        return True
    return "credential-paths" in secrets and bool(_NET.search(text))


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_source(path: str, text: str, report: CodeReport) -> None:
    if NON_RUNTIME_DIR.search(path):
        return
    report.files_scanned += 1
    report.bytes_scanned += len(text)
    install = _is_install_file(path)
    base = path.rsplit("/", 1)[-1].lower()
    flagged = False
    hits: set[str] = set()
    for rid, sev, desc, rx, where in _COMPILED:
        if where == "install" and (not install or base == "package.json"):
            continue
        if rid == "long-base64" and base.endswith(DATA_EXT):
            continue
        m = rx.search(text)
        if not m:
            continue
        hits.add(rid)
        flagged = flagged or sev in ("high", "medium")
        if len(report.findings) < MAX_FINDINGS:
            start = max(0, m.start() - 40)
            snippet = text[start : m.end() + 40].replace("\n", " ")[:240]
            report.findings.append(
                CodeFinding(rid, sev, desc, path, _line_of(text, m.start()), snippet)
            )
    # secrets read *and* sent somewhere in the same file = credential theft
    if _secret_theft(hits, text) or (
        install and hits & {"ai-key-theft", "env-dump"} and _NET.search(text)
    ):
        report.findings.append(
            CodeFinding(
                "credential-exfiltration",
                "high",
                "reads secrets and sends data over the network in the same file",
                path,
                1,
                ", ".join(sorted(hits))[:240],
            )
        )
        flagged = True
    if base.endswith(".pth") and re.search(r"^\s*import\s", text, re.M):
        report.findings.append(
            CodeFinding(
                "pth-autorun",
                "high",
                ".pth file runs code at every Python start",
                path,
                1,
                text[:200],
            )
        )
        flagged = True
    if base == "package.json":
        try:
            pkg = json.loads(text)
        except ValueError:
            pkg = {}
        scripts = pkg.get("scripts") or {} if isinstance(pkg, dict) else {}
        for hook in NPM_HOOKS:
            cmd = scripts.get(hook) if isinstance(scripts, dict) else None
            if not cmd:
                continue
            report.install_hooks.append(f"{hook}: {cmd}"[:300])
            if re.search(
                r"(curl|wget|node\s+-e|powershell|eval|base64|\|\s*sh|https?://)", str(cmd), re.I
            ):
                report.findings.append(
                    CodeFinding(
                        "npm-hook-exec",
                        "high",
                        f"npm {hook} script fetches or runs code",
                        path,
                        1,
                        str(cmd)[:240],
                    )
                )
                flagged = True
    if base == "setup.py" and path.count("/") <= 1 and re.search(r"cmdclass", text):
        report.install_hooks.append("setup.py cmdclass")
    if flagged:
        for u in _URL.findall(text):
            host = re.sub(r"^https?://", "", u, flags=re.I).split("/")[0].split(":")[0].lower()
            benign = any(host == b or host.endswith("." + b) for b in BENIGN_HOSTS)
            if not benign and u not in report.iocs["urls"] and len(report.iocs["urls"]) < 50:
                report.iocs["urls"].append(u.rstrip(".,;"))
        for ip in _IP.findall(text):
            parts = [int(p) for p in ip.split(".")]
            if (
                all(p <= 255 for p in parts)
                and parts[0] not in (0, 10, 127)
                and not (parts[0] == 192 and parts[1] == 168)
                and ip not in report.iocs["ips"]
                and len(report.iocs["ips"]) < 50
            ):
                report.iocs["ips"].append(ip)


def _want(name: str) -> bool:
    low = name.lower()
    return low.endswith(TEXT_EXT) or low.rsplit("/", 1)[-1] in ("setup.py", "package.json")


def scan_archive(data: bytes, filename: str = "") -> CodeReport:
    """Scan a .tar.gz/.tgz/.tar/.zip/.whl archive held in memory."""
    report = CodeReport()
    total = 0
    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir() or not _want(info.filename):
                        continue
                    if info.file_size > MAX_MEMBER:
                        report.partial = True
                        continue
                    total += info.file_size
                    if total > MAX_TOTAL:
                        report.partial = True
                        break
                    scan_source(info.filename, zf.read(info).decode("utf-8", "replace"), report)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf:
                    if not m.isfile() or not _want(m.name):
                        continue
                    if m.size > MAX_MEMBER:
                        report.partial = True
                        continue
                    total += m.size
                    if total > MAX_TOTAL:
                        report.partial = True
                        break
                    fh = tf.extractfile(m)
                    if fh is None:
                        continue
                    scan_source(m.name, fh.read().decode("utf-8", "replace"), report)
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, OSError) as exc:
        report.error = f"could not open archive {filename}: {exc}"
    return report


def scan_files(files: dict[str, str]) -> CodeReport:
    """Scan loose source files (path -> text), e.g. custom code in a model repo."""
    report = CodeReport()
    for path, text in files.items():
        scan_source(path, text, report)
    return report
