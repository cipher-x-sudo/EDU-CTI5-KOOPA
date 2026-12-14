"""Static scanner for machine-learning model files.

Model files in pickle-based formats (PyTorch ``.bin/.pt/.pth/.ckpt``, joblib, raw
``.pkl``, NumPy object arrays) can run arbitrary code when they are loaded. This scanner
never unpickles anything: it walks the pickle opcode stream with :mod:`pickletools` and
reports every imported global, classifying it as dangerous, unknown or known-safe.

It also understands the containers these pickles travel in (zip archives used by PyTorch,
TorchScript, ``.keras`` and ``.npz``; gzip/bz2/xz/zlib compression used by joblib) and a
few non-pickle risks: Keras ``Lambda`` layers (serialised Python bytecode) and Jinja chat
templates in GGUF files that reach Python internals (template injection).

Safe tensor formats (safetensors, GGUF without template tricks, ONNX) are reported as such.

Approach inspired by picklescan (MIT, mmaitre314) and modelscan (Apache-2.0, Protect AI);
no code is copied from either.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import pickletools
import re
import struct
import zipfile
import zlib
from dataclasses import asdict, dataclass, field
from typing import IO, Any

# --------------------------------------------------------------------------- classification

# module -> names ("*" = every name in the module). Loading any of these from a model file
# lets the file run code, touch the filesystem or the network.
DANGEROUS: dict[str, set[str]] = {
    "builtins": {
        "eval",
        "exec",
        "execfile",
        "compile",
        "open",
        "__import__",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "input",
        "breakpoint",
        "apply",
        "memoryview",
    },
    "__builtin__": {
        "eval",
        "exec",
        "execfile",
        "compile",
        "open",
        "__import__",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "input",
        "breakpoint",
        "apply",
        "file",
    },
    "os": {"*"},
    "posix": {"*"},
    "nt": {"*"},
    "posixpath": {"*"},
    "ntpath": {"*"},
    "subprocess": {"*"},
    "sys": {"*"},
    "socket": {"*"},
    "shutil": {"*"},
    "pty": {"*"},
    "commands": {"*"},
    "popen2": {"*"},
    "platform": {"*"},
    "webbrowser": {"*"},
    "runpy": {"*"},
    "importlib": {"*"},
    "imp": {"*"},
    "ctypes": {"*"},
    "cffi": {"*"},
    "pickle": {"*"},
    "_pickle": {"*"},
    "cPickle": {"*"},
    "dill": {"*"},
    "marshal": {"*"},
    "code": {"*"},
    "codeop": {"*"},
    "pdb": {"*"},
    "bdb": {"*"},
    "timeit": {"*"},
    "multiprocessing": {"*"},
    "threading": {"*"},
    "_thread": {"*"},
    "asyncio": {"*"},
    "signal": {"*"},
    "tempfile": {"*"},
    "io": {"open", "FileIO"},
    "requests": {"*"},
    "httpx": {"*"},
    "aiohttp": {"*"},
    "urllib": {"*"},
    "urllib.request": {"*"},
    "urllib2": {"*"},
    "http.client": {"*"},
    "httplib": {"*"},
    "ftplib": {"*"},
    "smtplib": {"*"},
    "telnetlib": {"*"},
    "paramiko": {"*"},
    "operator": {"attrgetter", "methodcaller"},
    "functools": {"partial", "reduce"},
    "types": {"CodeType", "FunctionType", "MethodType", "ModuleType", "LambdaType"},
    "pydoc": {"locate", "pipepager", "tempfilepager"},
    "numpy.testing._private.utils": {"runstring"},
    "torch.hub": {"*"},
    "torch.load": {"*"},
    "torch.jit": {"load", "_load_for_lite_interpreter"},
    "torch.serialization": {"load"},
    "torch._dynamo": {"*"},
    "torch._inductor": {"*"},
    "torch.utils.cpp_extension": {"*"},
    "pip": {"*"},
    "setuptools": {"*"},
    "distutils": {"*"},
    "venv": {"*"},
    "joblib": {"load"},
    "keras.models": {"load_model"},
    "tensorflow.io": {"*"},
    "cloudpickle.cloudpickle": {"_make_function", "_make_skel_func", "_builtin_type"},
    "cloudpickle": {"*"},
    "_operator": {"attrgetter", "methodcaller"},
}

# Globals that ordinary model checkpoints use. Anything not here and not dangerous is
# "unknown": not proof of malice, but worth a look.
SAFE: dict[str, set[str]] = {
    "collections": {"OrderedDict", "defaultdict", "Counter", "deque", "namedtuple"},
    "builtins": {
        "set",
        "frozenset",
        "slice",
        "range",
        "complex",
        "bytearray",
        "bytes",
        "dict",
        "list",
        "tuple",
        "int",
        "float",
        "str",
        "bool",
        "object",
        "type",
        "Ellipsis",
    },
    "__builtin__": {
        "set",
        "frozenset",
        "slice",
        "complex",
        "bytearray",
        "dict",
        "list",
        "tuple",
        "int",
        "float",
        "str",
        "bool",
        "object",
        "long",
        "unicode",
    },
    "_codecs": {"encode"},
    "copyreg": {"_reconstructor", "__newobj__"},
    "copy_reg": {"_reconstructor"},
    "datetime": {"datetime", "date", "time", "timedelta", "timezone"},
    "decimal": {"Decimal"},
    "uuid": {"UUID"},
    "argparse": {"Namespace"},
    "pathlib": {"PosixPath", "WindowsPath", "Path", "PurePosixPath", "PureWindowsPath"},
    "torch._utils": {
        "_rebuild_tensor",
        "_rebuild_tensor_v2",
        "_rebuild_tensor_v3",
        "_rebuild_parameter",
        "_rebuild_parameter_with_state",
        "_rebuild_qtensor",
        "_rebuild_sparse_tensor",
        "_rebuild_sparse_csr_tensor",
        "_rebuild_device_tensor_from_numpy",
        "_rebuild_meta_tensor_no_storage",
        "_rebuild_nested_tensor",
        "_rebuild_wrapper_subclass",
    },
    "torch._tensor": {"_rebuild_from_type", "_rebuild_from_type_v2"},
    "torch": {
        "Size",
        "device",
        "dtype",
        "finfo",
        "iinfo",
        "layout",
        "memory_format",
        "Tensor",
        "float16",
        "float32",
        "float64",
        "bfloat16",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint8",
        "bool",
        "complex64",
        "complex128",
        "strided",
        "sparse_coo",
        "channels_last",
        "contiguous_format",
        "preserve_format",
    },
    "torch.nn.parameter": {"Parameter", "Buffer"},
    "torch.storage": {"_load_from_bytes", "UntypedStorage", "TypedStorage"},
    "numpy": {"dtype", "ndarray", "float32", "float64", "int64", "int32", "bool_", "core"},
    "numpy.core.multiarray": {"_reconstruct", "scalar"},
    "numpy._core.multiarray": {"_reconstruct", "scalar"},
    "numpy.dtypes": {"*"},
    "numpy.random._pickle": {"__randomstate_ctor", "__bit_generator_ctor", "__generator_ctor"},
}

# Whole namespaces of model classes (layers, estimators). Their constructors do not run
# arbitrary code by themselves, so they count as safe classes.
SAFE_PREFIXES = (
    "torch.nn.modules.",
    "torch.optim.",
    "torch.ao.",
    "torch.distributions.",
    "transformers.",
    "sklearn.",
    "xgboost.",
    "lightgbm.",
    "catboost.",
    "scipy.sparse.",
    "pandas.core.",
    "pandas._libs.",
    "tokenizers.",
    "sentencepiece.",
    "timm.",
    "torchvision.",
    "diffusers.",
    "peft.",
    "accelerate.",
    "numpy.random.",
)

PICKLE_EXTENSIONS = (
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".bin",
    ".ckpt",
    ".joblib",
    ".sav",
    ".dat",
    ".model",
    ".mar",
    ".pt2",
    ".data",
    ".dill",
)
SAFE_EXTENSIONS = (".safetensors", ".gguf", ".ggml", ".onnx", ".tflite", ".msgpack")
MAX_ISSUES = 200

# Jinja payloads that reach Python internals (SSTI in GGUF chat templates).
_TEMPLATE_ABUSE = re.compile(
    rb"__class__|__globals__|__subclasses__|__builtins__|__import__|__mro__|__base__|"
    rb"\.popen|os\.system|subprocess|lipsum\.|cycler\.|joiner\.|namespace\.__init__",
)


def classify(module: str, name: str) -> str:
    """Return ``dangerous``, ``safe`` or ``unknown`` for one imported global."""
    for mod in (module, module.split(".")[0]):
        names = DANGEROUS.get(mod)
        if names and ("*" in names or name in names):
            return "dangerous"
    names = SAFE.get(module)
    if names is not None and ("*" in names or name in names):
        return "safe"
    if module == "torch" and name.endswith("Storage"):
        return "safe"
    if module.startswith(SAFE_PREFIXES):
        return "safe"
    return "unknown"


# --------------------------------------------------------------------------- report


@dataclass
class GlobalRef:
    module: str
    name: str
    risk: str
    count: int = 1
    location: str = ""


@dataclass
class Issue:
    severity: str  # critical | high | medium | low | info
    code: str
    message: str
    location: str = ""


@dataclass
class ScanReport:
    filename: str
    size: int
    format: str = "unknown"
    sha256: str | None = None
    verdict: str = "clean"  # malicious | suspicious | clean | unsupported
    globals: list[GlobalRef] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    members: list[str] = field(default_factory=list)  # archive members that were scanned
    partial: bool = False

    def add_issue(self, severity: str, code: str, message: str, location: str = "") -> None:
        if len(self.issues) < MAX_ISSUES:
            self.issues.append(Issue(severity, code, message, location))

    def add_global(self, module: str, name: str, location: str) -> None:
        for g in self.globals:
            if g.module == module and g.name == name:
                g.count += 1
                return
        risk = classify(module, name)
        self.globals.append(GlobalRef(module, name, risk, 1, location))
        if risk == "dangerous":
            self.add_issue(
                "critical",
                "dangerous-import",
                f"loads {module}.{name}: code execution when the file is loaded",
                location,
            )

    def finish(self) -> ScanReport:
        sev = {i.severity for i in self.issues}
        if "critical" in sev or "high" in sev:
            self.verdict = "malicious" if "critical" in sev else "suspicious"
        elif any(g.risk == "unknown" for g in self.globals) or "medium" in sev:
            self.verdict = "suspicious"
        elif self.format == "unknown" and not self.members:
            self.verdict = "unsupported"
        else:
            self.verdict = "clean"
        return self

    @property
    def dangerous(self) -> list[GlobalRef]:
        return [g for g in self.globals if g.risk == "dangerous"]

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["summary"] = {
            "dangerous": len(self.dangerous),
            "unknown": sum(g.risk == "unknown" for g in self.globals),
            "safe": sum(g.risk == "safe" for g in self.globals),
            "issues": len(self.issues),
        }
        return d


# --------------------------------------------------------------------------- pickle walking

_STRING_OPS = {
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "UNICODE",
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
}


class ScanLimitExceeded(Exception):
    """Raised by readers when a byte budget is used up; the scan becomes partial."""


def scan_pickle_stream(fh: IO[bytes], report: ScanReport, location: str) -> int:
    """Walk every pickle in ``fh`` (files may hold several, e.g. legacy torch).

    Returns the number of pickles parsed. Errors are recorded as issues, never raised.
    """
    count = 0
    while True:
        start = fh.tell()
        head = fh.read(1)
        if not head:
            break
        fh.seek(start)
        memo: dict[int, Any] = {}
        recent: list[Any] = []  # values pushed recently (strings or None)
        try:
            for op, arg, _pos in pickletools.genops(fh):
                name = op.name
                if name in _STRING_OPS:
                    recent.append(arg if isinstance(arg, str) else None)
                elif name in ("BINPUT", "LONG_BINPUT", "PUT"):
                    memo[int(arg)] = recent[-1] if recent else None
                elif name == "MEMOIZE":
                    memo[len(memo)] = recent[-1] if recent else None
                elif name in ("BINGET", "LONG_BINGET", "GET"):
                    recent.append(memo.get(int(arg)))
                elif name in ("GLOBAL", "INST"):
                    mod, _, attr = str(arg).partition(" ")
                    report.add_global(mod, attr, location)
                    recent.append(None)
                elif name == "STACK_GLOBAL":
                    if (
                        len(recent) >= 2
                        and isinstance(recent[-2], str)
                        and isinstance(recent[-1], str)
                    ):
                        report.add_global(recent[-2], recent[-1], location)
                    else:
                        report.add_issue(
                            "high",
                            "unresolved-global",
                            "STACK_GLOBAL whose module/name could not be resolved statically",
                            location,
                        )
                    recent.append(None)
                elif name in ("EXT1", "EXT2", "EXT4"):
                    report.add_issue(
                        "medium",
                        "extension-registry",
                        f"uses copyreg extension code {arg}",
                        location,
                    )
                elif op.stack_after and name not in ("MARK", "POP", "POP_MARK", "STOP"):
                    recent.append(None)
                if len(recent) > 64:
                    del recent[:-32]
            count += 1
        except ScanLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 - malformed pickles are a finding, not a crash
            if count == 0:
                report.add_issue(
                    "medium", "malformed-pickle", f"pickle could not be parsed: {exc}", location
                )
            break
        # torch legacy files put raw tensor bytes after the pickles; stop at non-pickle data
        nxt = fh.read(1)
        if not nxt or nxt != b"\x80":
            break
        fh.seek(fh.tell() - 1)
    return count


# --------------------------------------------------------------------------- formats


class _CappedReader(io.RawIOBase):
    """Wraps a stream and raises once more than ``limit`` bytes were read."""

    def __init__(self, inner: IO[bytes], limit: int):
        self.inner, self.limit, self.used = inner, limit, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return self.inner.seekable()

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.inner.seek(offset, whence)

    def tell(self) -> int:
        return self.inner.tell()

    def readinto(self, b) -> int:  # type: ignore[override]
        data = self.inner.read(len(b))
        self.used += len(data)
        if self.used > self.limit:
            raise ScanLimitExceeded()
        b[: len(data)] = data
        return len(data)


def _decompress(head: bytes, data: bytes, limit: int) -> tuple[str, bytes] | None:
    try:
        if head.startswith(b"\x1f\x8b"):
            return "gzip", gzip.GzipFile(fileobj=io.BytesIO(data)).read(limit + 1)
        if head.startswith(b"BZh"):
            return "bz2", bz2.BZ2Decompressor().decompress(data, limit + 1)
        if head.startswith(b"\xfd7zXZ"):
            return "xz", lzma.LZMADecompressor().decompress(data, limit + 1)
        if head[:1] == b"\x78" and head[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
            return "zlib", zlib.decompressobj().decompress(data, limit + 1)
    except Exception:  # noqa: BLE001
        return None
    return None


def _walk_json(node: Any):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk_json(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_json(v)


def _keras_config(cfg: Any, report: ScanReport, location: str) -> None:
    for node in _walk_json(cfg):
        cls = node.get("class_name")
        if cls == "Lambda":
            report.add_issue(
                "critical",
                "keras-lambda",
                "Keras Lambda layer: serialised Python code runs when the model is loaded",
                location,
            )
        elif isinstance(node.get("module"), str) and node.get("registered_name") and cls:
            mod = node["module"]
            if classify(mod, str(cls)) == "dangerous":
                report.add_issue(
                    "critical", "keras-object", f"Keras config references {mod}.{cls}", location
                )


def _scan_npy(fh: IO[bytes], report: ScanReport, location: str) -> None:
    magic = fh.read(8)
    major = magic[6]
    hlen = struct.unpack("<H", fh.read(2))[0] if major == 1 else struct.unpack("<I", fh.read(4))[0]
    header = fh.read(hlen).decode("latin-1", "replace")
    if "'O'" in header or '"O"' in header or "|O" in header:
        report.add_issue(
            "medium",
            "numpy-object-array",
            "NumPy object array: loading needs allow_pickle",
            location,
        )
        scan_pickle_stream(fh, report, location)


def _scan_zip(fh: IO[bytes], report: ScanReport, limit: int) -> None:
    try:
        zf = zipfile.ZipFile(fh)
    except zipfile.BadZipFile as exc:
        report.add_issue("medium", "bad-zip", f"corrupt zip archive: {exc}")
        return
    names = zf.namelist()
    if any(n.endswith("/data.pkl") or n == "data.pkl" for n in names):
        report.format = "pytorch-zip"
        if any("/code/" in n for n in names):
            report.format = "torchscript"
    elif "config.json" in names and any(n.endswith(".weights.h5") for n in names):
        report.format = "keras-v3"
    elif all(n.endswith(".npy") for n in names if not n.endswith("/")):
        report.format = "numpy-npz"
    else:
        report.format = "zip"
    for info in zf.infolist():
        n = info.filename
        if info.is_dir():
            continue
        if ".." in n.split("/") or n.startswith("/"):
            report.add_issue("high", "zip-path-traversal", f"archive member escapes: {n}", n)
        if info.file_size > limit:
            report.add_issue("info", "member-too-large", f"skipped {n} ({info.file_size} B)", n)
            report.partial = True
            continue
        low = n.lower()
        if low.endswith((".pkl", ".pickle")) or low.endswith("/data") and info.file_size < 4096:
            with zf.open(info) as m:
                buf = io.BytesIO(m.read())
            if buf.getvalue()[:1] == b"\x80" or low.endswith((".pkl", ".pickle")):
                report.members.append(n)
                scan_pickle_stream(buf, report, n)
        elif low.endswith(".npy"):
            with zf.open(info) as m:
                buf = io.BytesIO(m.read())
            report.members.append(n)
            _scan_npy(buf, report, n)
        elif low.endswith("config.json") and report.format == "keras-v3":
            report.members.append(n)
            try:
                _keras_config(json.loads(zf.read(info)), report, n)
            except ValueError:
                report.add_issue("medium", "bad-config", "unreadable Keras config.json", n)
        elif "/code/" in n and low.endswith(".py"):
            src = zf.read(info)
            report.members.append(n)
            if re.search(rb"torch\.ops\.(?!aten|prim|quantized)\w+|__import__|os\.system", src):
                report.add_issue(
                    "high", "torchscript-code", "TorchScript code calls non-standard ops", n
                )


def _scan_safetensors(fh: IO[bytes], size: int, report: ScanReport) -> bool:
    raw = fh.read(8)
    if len(raw) < 8:
        return False
    hlen = struct.unpack("<Q", raw)[0]
    if hlen <= 1 or hlen > min(size - 8, 100_000_000):
        return False
    head = fh.read(min(hlen, 2_000_000))
    if not head.lstrip().startswith(b"{"):
        return False
    report.format = "safetensors"
    try:
        meta = json.loads(head)
    except ValueError:
        report.add_issue("low", "bad-header", "safetensors header is not valid JSON")
        return True
    if not isinstance(meta, dict):
        report.add_issue("low", "bad-header", "safetensors header is not an object")
    return True


def _scan_gguf(fh: IO[bytes], report: ScanReport, limit: int) -> None:
    report.format = "gguf"
    data = fh.read(min(limit, 64 * 1024 * 1024))
    idx = data.find(b"tokenizer.chat_template")
    if idx >= 0:
        window = data[idx : idx + 200_000]
        m = _TEMPLATE_ABUSE.search(window)
        if m:
            report.add_issue(
                "critical",
                "template-injection",
                f"chat template reaches Python internals ({m.group(0).decode(errors='replace')})",
                "tokenizer.chat_template",
            )


def scan_file(
    fh: IO[bytes],
    filename: str,
    size: int,
    max_bytes: int = 256 * 1024 * 1024,
    compute_hash: bool = True,
) -> ScanReport:
    """Scan one model file. ``fh`` must be seekable (BytesIO, a file, an HTTP range reader)."""
    report = ScanReport(filename=filename, size=size)
    low = filename.lower()
    reader: IO[bytes] = _CappedReader(fh, max_bytes)  # type: ignore[assignment]
    try:
        head = reader.read(16)
        reader.seek(0)
        if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
            _scan_zip(reader, report, max_bytes)
        elif head.startswith(b"\x93NUMPY"):
            report.format = "numpy"
            _scan_npy(reader, report, filename)
        elif head.startswith(b"GGUF"):
            _scan_gguf(reader, report, max_bytes)
        elif head.startswith(b"\x89HDF\r\n\x1a\n"):
            report.format = "hdf5"
            # Keras stores model_config as a root attribute, near the start of the file
            data = reader.read(min(max_bytes, 4 * 1024 * 1024))
            if re.search(rb'"class_name":\s*"Lambda"', data):
                report.add_issue(
                    "critical",
                    "keras-lambda",
                    "Keras Lambda layer in HDF5 model: serialised code runs on load",
                    "model_config",
                )
        elif head.startswith(b"\x80") or low.endswith(PICKLE_EXTENSIONS):
            if head.startswith(b"\x80") or head[:1] in (b"(", b"c", b"]", b"}", b"I"):
                report.format = "pickle"
                if scan_pickle_stream(reader, report, filename) == 0 and not head.startswith(
                    b"\x80"
                ):
                    report.format = "unknown"
            else:
                dec = _decompress(head, reader.read(), max_bytes)
                if dec:
                    kind, payload = dec
                    report.format = f"pickle+{kind}"
                    scan_pickle_stream(io.BytesIO(payload), report, f"{filename} ({kind})")
                elif not _scan_safetensors(reader, size, report):
                    report.format = "unknown"
        elif low.endswith(".safetensors") or _scan_safetensors(reader, size, report):
            reader.seek(0)
            if report.format != "safetensors" and not _scan_safetensors(reader, size, report):
                report.add_issue("medium", "bad-safetensors", "not a valid safetensors file")
        elif low.endswith(".onnx"):
            report.format = "onnx"
        elif low.endswith((".keras",)):
            report.add_issue("medium", "bad-zip", "a .keras file must be a zip archive")
        else:
            dec = _decompress(head, reader.read(), max_bytes)
            if dec and dec[1][:1] == b"\x80":
                report.format = f"pickle+{dec[0]}"
                scan_pickle_stream(io.BytesIO(dec[1]), report, f"{filename} ({dec[0]})")
    except ScanLimitExceeded:
        report.partial = True
        report.add_issue("info", "partial-scan", f"stopped after {max_bytes} bytes")
    if compute_hash and size <= max_bytes:
        try:
            fh.seek(0)
            h = hashlib.sha256()
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
            report.sha256 = h.hexdigest()
        except Exception:  # noqa: BLE001
            report.sha256 = None
    return report.finish()


def scan_bytes(data: bytes, filename: str, max_bytes: int = 256 * 1024 * 1024) -> ScanReport:
    return scan_file(io.BytesIO(data), filename, len(data), max_bytes=max_bytes)


def is_risky_format(filename: str) -> bool:
    """Files a hub scan should open (pickle family, Keras, NumPy, GGUF templates)."""
    low = filename.lower()
    return low.endswith(PICKLE_EXTENSIONS + (".npy", ".npz", ".keras", ".h5", ".hdf5", ".gguf"))
