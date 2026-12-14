"""Package and model-repository names: normalisation, typosquat detection and generation."""

from __future__ import annotations

import re
from dataclasses import dataclass

Ecosystem = str  # "pypi" | "npm" | "huggingface"

# Widely used AI/ML packages that attackers imitate. Tenants add their own via the watchlist.
POPULAR: dict[str, list[str]] = {
    "pypi": [
        "torch",
        "torchvision",
        "torchaudio",
        "tensorflow",
        "keras",
        "jax",
        "flax",
        "transformers",
        "tokenizers",
        "datasets",
        "huggingface-hub",
        "safetensors",
        "accelerate",
        "diffusers",
        "peft",
        "trl",
        "bitsandbytes",
        "sentence-transformers",
        "openai",
        "anthropic",
        "mistralai",
        "cohere",
        "google-generativeai",
        "google-genai",
        "groq",
        "ollama",
        "litellm",
        "tiktoken",
        "langchain",
        "langchain-core",
        "langchain-community",
        "langchain-openai",
        "langchain-anthropic",
        "langgraph",
        "llama-index",
        "llama-cpp-python",
        "vllm",
        "onnx",
        "onnxruntime",
        "xformers",
        "chromadb",
        "pinecone",
        "pinecone-client",
        "weaviate-client",
        "qdrant-client",
        "faiss-cpu",
        "faiss-gpu",
        "crewai",
        "autogen",
        "pyautogen",
        "semantic-kernel",
        "gradio",
        "streamlit",
        "mlflow",
        "wandb",
        "numpy",
        "pandas",
        "scikit-learn",
        "scipy",
        "xgboost",
        "lightgbm",
        "opencv-python",
        "pillow",
        "matplotlib",
        "requests",
        "fastapi",
        "pydantic",
        "instructor",
        "dspy",
        "haystack-ai",
        "unstructured",
        "pypdf",
    ],
    "npm": [
        "openai",
        "@anthropic-ai/sdk",
        "@google/generative-ai",
        "@google/genai",
        "langchain",
        "@langchain/core",
        "@langchain/openai",
        "@langchain/anthropic",
        "@langchain/community",
        "llamaindex",
        "ai",
        "@ai-sdk/openai",
        "@ai-sdk/anthropic",
        "@huggingface/inference",
        "@huggingface/transformers",
        "@xenova/transformers",
        "@tensorflow/tfjs",
        "@tensorflow/tfjs-node",
        "onnxruntime-node",
        "onnxruntime-web",
        "ollama",
        "cohere-ai",
        "@mistralai/mistralai",
        "groq-sdk",
        "@pinecone-database/pinecone",
        "chromadb",
        "@modelcontextprotocol/sdk",
        "tiktoken",
        "gpt-3-encoder",
        "js-tiktoken",
        "react",
        "express",
        "axios",
        "lodash",
        "next",
        "typescript",
        "dotenv",
    ],
    "huggingface": [
        "meta-llama",
        "mistralai",
        "google",
        "openai",
        "microsoft",
        "Qwen",
        "deepseek-ai",
        "stabilityai",
        "tiiuae",
        "bigscience",
        "EleutherAI",
        "facebook",
        "nvidia",
        "sentence-transformers",
        "BAAI",
        "black-forest-labs",
        "CohereForAI",
        "allenai",
        "HuggingFaceH4",
        "openai-community",
        "google-bert",
        "FacebookAI",
        "intfloat",
        "TheBloke",
        "unsloth",
        "bartowski",
        "ibm-granite",
        "apple",
        "amazon",
        "xai-org",
    ],
}

AFFIXES_SUFFIX = (
    "-py",
    "py",
    "-python",
    "python",
    "-lib",
    "lib",
    "-sdk",
    "sdk",
    "-api",
    "api",
    "-client",
    "2",
    "3",
    "-dev",
    "-tools",
    "-utils",
    "-cli",
    "js",
    "-js",
    "-node",
    "-official",
    "-ai",
    "-plus",
    "-pro",
    "-core",
    "-latest",
    "-free",
    "-new",
    "-fix",
    "-patch",
)
AFFIXES_PREFIX = ("py", "py-", "python-", "node-", "js-", "official-", "free-", "the-")
HOMOGLYPHS = {"l": "1", "1": "l", "o": "0", "0": "o", "i": "l", "rn": "m", "m": "rn", "vv": "w"}
KEYBOARD = {
    "a": "qs",
    "b": "vn",
    "c": "xv",
    "d": "sf",
    "e": "wr",
    "f": "dg",
    "g": "fh",
    "h": "gj",
    "i": "uo",
    "j": "hk",
    "k": "jl",
    "l": "k",
    "m": "n",
    "n": "bm",
    "o": "ip",
    "p": "o",
    "q": "w",
    "r": "et",
    "s": "ad",
    "t": "ry",
    "u": "yi",
    "v": "cb",
    "w": "qe",
    "x": "zc",
    "y": "tu",
    "z": "x",
}


def normalize(ecosystem: Ecosystem, name: str) -> str:
    name = name.strip()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "npm":
        return name.lower()
    return name  # huggingface repo ids are case sensitive


def bare(name: str) -> str:
    """Name without scope and separators, for separator/scope confusion checks."""
    return re.sub(r"[^a-z0-9]", "", name.lower().replace("@", "").replace("/", ""))


def damerau(a: str, b: str, cap: int = 3) -> int:
    """Optimal-string-alignment distance, cut off at ``cap``."""
    if abs(len(a) - len(b)) >= cap:
        return cap
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
        if min(prev) >= cap:
            return cap
    return min(prev[-1], cap)


@dataclass
class Squat:
    target: str
    technique: str
    distance: int = 0

    def as_dict(self) -> dict:
        return {"target": self.target, "technique": self.technique, "distance": self.distance}


def _deglyph(s: str) -> str:
    return s.replace("rn", "m").replace("vv", "w").replace("1", "l").replace("0", "o")


def squat_targets(ecosystem: Ecosystem, name: str, targets: list[str]) -> list[Squat]:
    """Which ``targets`` does ``name`` imitate, and how? Empty if ``name`` is a target."""
    n = normalize(ecosystem, name)
    norm_targets = {normalize(ecosystem, t): t for t in targets}
    if n in norm_targets:
        return []
    out: list[Squat] = []
    nb = bare(n)
    for tn, original in norm_targets.items():
        tb = bare(tn)
        if len(tb) < 3:
            continue
        technique = None
        dist = 0
        if nb == tb:
            technique = "scope-confusion" if "/" in tn or "/" in n else "separator-confusion"
        elif _deglyph(nb) == _deglyph(tb):
            technique = "homoglyph"
        elif any(nb == tb + bare(s) for s in AFFIXES_SUFFIX) or any(
            nb == bare(p) + tb for p in AFFIXES_PREFIX
        ):
            technique = "affix"
        else:
            dist = damerau(nb, tb)
            limit = 1 if len(tb) <= 5 else 2
            if 0 < dist <= limit:
                technique = "edit-distance"
        if technique:
            out.append(Squat(original, technique, dist))
    order = {
        "homoglyph": 0,
        "scope-confusion": 1,
        "separator-confusion": 2,
        "edit-distance": 3,
        "affix": 4,
    }
    out.sort(key=lambda s: (order.get(s.technique, 9), s.distance))
    return out


def candidates(ecosystem: Ecosystem, target: str, limit: int = 300) -> list[dict]:
    """Typosquat names an attacker could register for ``target`` (not checked online)."""
    t = normalize(ecosystem, target)
    scope = ""
    if ecosystem == "npm" and t.startswith("@") and "/" in t:
        scope, t = t.split("/", 1)
    seen: dict[str, str] = {}

    def add(name: str, kind: str) -> None:
        name = name.strip("-._")
        if len(name) < 2 or name == t:
            return
        full = f"{scope}/{name}" if scope and kind not in ("scope-confusion",) else name
        full = normalize(ecosystem, full)
        if full != normalize(ecosystem, target) and full not in seen:
            seen[full] = kind

    for i in range(len(t)):
        add(t[:i] + t[i + 1 :], "omission")
        add(t[:i] + t[i] + t[i:], "repetition")
        if i < len(t) - 1:
            add(t[:i] + t[i + 1] + t[i] + t[i + 2 :], "transposition")
        for k in KEYBOARD.get(t[i], ""):
            add(t[:i] + k + t[i + 1 :], "keyboard")
    for a, b in HOMOGLYPHS.items():
        idx = t.find(a)
        while idx >= 0:
            add(t[:idx] + b + t[idx + len(a) :], "homoglyph")
            idx = t.find(a, idx + 1)
    for sep in ("-", "_", ".", ""):
        if "-" in t or "_" in t or "." in t:
            add(re.sub(r"[-_.]", sep, t), "separator")
    for s in AFFIXES_SUFFIX:
        add(t + s, "affix")
    for p in AFFIXES_PREFIX:
        add(p + t, "affix")
    if scope:
        sc = scope.lstrip("@")
        for joined in (f"{sc}-{t}", f"{sc}{t}", f"{sc}_{t}", t):
            add(joined, "scope-confusion")
            seen.setdefault(normalize(ecosystem, joined), "scope-confusion")
    items = [{"name": n, "kind": k} for n, k in seen.items()]
    return items[:limit]


def split_repo(repo: str) -> tuple[str, str]:
    owner, _, name = repo.strip().strip("/").partition("/")
    return owner, name


def org_impersonation(repo: str, orgs: list[str]) -> Squat | None:
    """Does a Hugging Face repo owner imitate a well-known organisation?"""
    owner, _ = split_repo(repo)
    if not owner:
        return None
    lower = {o.lower(): o for o in orgs}
    if owner.lower() in lower:
        return None
    ob = bare(owner)
    for low, original in lower.items():
        tb = bare(low)
        if len(tb) < 4:
            continue
        if ob == tb or _deglyph(ob) == _deglyph(tb):
            return Squat(original, "homoglyph" if ob != tb else "separator-confusion")
        if (
            ob.startswith(tb)
            and len(ob) - len(tb) <= 10
            and any(
                ob == tb + bare(s)
                for s in (
                    "official",
                    "ai",
                    "team",
                    "org",
                    "hf",
                    "inc",
                    "labs",
                    "research",
                    "models",
                    "community",
                )
            )
        ):
            return Squat(original, "affix")
        d = damerau(ob, tb)
        if 0 < d <= (1 if len(tb) <= 6 else 2):
            return Squat(original, "edit-distance", d)
    return None
