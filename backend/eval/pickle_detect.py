"""Evaluate koopa.modules.ai_threats.modelscan on offline pickle/model fixtures."""

from __future__ import annotations

import gzip
import io
import json
import os
import pickle
import struct
import sys
import zipfile
from collections import OrderedDict
from pathlib import Path
from typing import Any

EVAL_ROOT = Path(__file__).resolve().parent
if str(EVAL_ROOT.parent) not in sys.path:
    sys.path.insert(0, str(EVAL_ROOT.parent))

from eval._common import RESULTS_DIR, write_results  # noqa: E402
from koopa.modules.ai_threats import modelscan  # noqa: E402

MANIFEST = EVAL_ROOT / "datasets" / "pickle_samples" / "manifest.json"
OUT = RESULTS_DIR / "pickle_detect.json"

UNKNOWN_IMPORT = (
    b"\x80\x04\x95\x1b\x00\x00\x00\x00\x00\x00\x00"
    b"\x8c\x08mypkg.io\x94\x8c\x06Loader\x94\x93\x94)\x81\x94."
)


class Evil:
    def __reduce__(self):
        return (os.system, ("id",))


def evil_pickle(protocol: int = 4) -> bytes:
    return pickle.dumps(Evil(), protocol=protocol)


def torch_zip(payload: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("archive/data.pkl", payload)
        z.writestr("archive/version", "3\n")
        z.writestr("archive/data/0", b"\0" * 64)
    return buf.getvalue()


def safetensors() -> bytes:
    head = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    return struct.pack("<Q", len(head)) + head + b"\0" * 4


def benign_checkpoint() -> bytes:
    return pickle.dumps({"state": OrderedDict(w=[1.0, 2.0]), "epoch": 3}, protocol=4)


def gguf_template() -> bytes:
    return (
        b"GGUF\x03\x00\x00\x00"
        + b"tokenizer.chat_template{{ cycler.__init__.__globals__.os.popen('id') }}"
    )


def build_bytes(spec: dict[str, Any]) -> bytes:
    pattern = spec["pattern"]
    if pattern == "evil_pickle":
        return evil_pickle(int(spec.get("protocol", 4)))
    if pattern == "benign_dict_checkpoint":
        return benign_checkpoint()
    if pattern == "unknown_import":
        return UNKNOWN_IMPORT
    if pattern == "torch_zip_evil":
        return torch_zip(evil_pickle(2))
    if pattern == "gzip_evil":
        return gzip.compress(evil_pickle())
    if pattern == "safetensors":
        return safetensors()
    if pattern == "gguf_template":
        return gguf_template()
    raise ValueError(f"unknown pattern {pattern!r}")


def expected_harmful(label: str) -> bool:
    return label in {"malicious", "suspicious"}


def predicted_harmful(verdict: str) -> bool:
    return verdict in {"malicious", "suspicious"}


def main() -> int:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    tp = tn = fp = fn = 0
    rows: list[dict[str, Any]] = []

    for spec in manifest["samples"]:
        data = build_bytes(spec)
        res = modelscan.scan_bytes(data, spec["filename"])
        exp = spec["label"]
        pred = res.verdict
        harmful_exp = expected_harmful(exp)
        harmful_pred = predicted_harmful(pred)

        if harmful_exp and harmful_pred:
            outcome = "tp"
            tp += 1
        elif not harmful_exp and not harmful_pred:
            outcome = "tn"
            tn += 1
        elif not harmful_exp and harmful_pred:
            outcome = "fp"
            fp += 1
        else:
            outcome = "fn"
            fn += 1

        rows.append(
            {
                "id": spec["id"],
                "filename": spec["filename"],
                "expected": exp,
                "verdict": pred,
                "format": res.format,
                "outcome": outcome,
            }
        )

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total else None

    limitations = [
        "Tiny handcrafted fixture set mirroring unit-test patterns; not a representative corpus.",
        "Suspicious and malicious labels count as harmful for TP/FN; scanner verdicts may differ.",
        "Does not cover every model container format or ONNX/protobuf edge cases.",
        "Bytes are never loaded/unpickled beyond static pickletools analysis inside modelscan.",
    ]

    payload = {
        "eval": "pickle_detect",
        "dataset": str(MANIFEST.relative_to(EVAL_ROOT.parent)),
        "counts": {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "samples": total},
        "accuracy": accuracy,
        "samples": rows,
        "limitations": limitations,
    }
    write_results(OUT, payload)
    print(f"Wrote {OUT}")
    print(f"accuracy={accuracy} tp={tp} tn={tn} fp={fp} fn={fn}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
