"""Small local classifier models that score text for prompt injection / jailbreak (0..1).

A cheap first line of defence that runs on the CPU in ~10-30 ms per window, before any text
reaches a model: a user turn, a recalled memory, a tool result, a tool description. It does not
replace the guard-model triage or Malgra's own checks; it gives them an early, signed signal.

- **Presets are pinned.** Each preset names one Hugging Face repository at one commit and the
  SHA-256 of every file it loads. A download that does not match is refused, and the model's
  identity (`<preset>@<sha256 prefix of the weights>`) goes into every signed check, so a
  verdict always says exactly which weights produced it.
- **Nothing downloads by itself.** `download()` (or `/guard prompt download`, or
  `python -m wolfgang.plugins.content_guard.classifier download`) fetches a preset explicitly; until
  then the classifier is unavailable and callers fall back to what they had.
- **A local directory works too**: `model.onnx` (+ `model.onnx.data`), `tokenizer.json` and a
  `config.json` whose `id2label` names the malicious class. Its identity is the hash of the
  weights found there.
- **Long text** (tool output, documents) is scored in overlapping windows; the highest window
  wins. Very long text is scored on its head and tail windows and the check says so.

Runtime: onnxruntime + tokenizers (no PyTorch). Both are import-guarded.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

log = logging.getLogger("wolfgang")

DEFAULT_PRESET = "fortress-xs"

# Measured 2026-12-04, threshold 0.9, CPU, on 739 prompts: 510 benign (45 hand-written coding-
# assistant prompts incl. scary-sounding ones, 150 CodeAlpaca coding requests, the benign halves of
# deepset/prompt-injections and jackhhao/jailbreak-classification) and 229 attacks (28
# hand-written incl. indirect injection in tool output, 60 deepset injections, 141 jailbreaks):
#                      false alarms   caught   subtle injections (deepset)   jailbreaks
#   fortress-xs           3%            72%           35%                        88%   (default)
#   protectai-v2          3%            69%           33%                        83%
#   neuraltrust-small     2%            56%           15%                        69%
# A good local guard model asked yes/no (qwen3.6 35B-A3B, no thinking, ~0.4 s on a GPU) caught 84%
# with 2% false alarms; classifier AND that model: 0.2% false alarms, 69% caught. Hence the
# defaults: flag rather than refuse, and `prompt_guard_confirm` to put hits to the guard model.
PRESETS: dict[str, dict] = {
    "neuraltrust-small": {
        "repo": "NeuralTrust/prompt-guard-oss-small",
        "revision": "d3713ad30036d72466d3f11cd909efc02b261850",
        "licence": "MIT",
        "about": "ModernBERT, ~140M parameters, multilingual; benign vs jailbreak/injection",
        "onnx": "model.onnx",
        "tokenizer": "tokenizer.json",
        "files": {
            "model.onnx": "4c070374acf8d1f6976de34afea0528cd629840fdb828632b1b573e52974d44f",
            "model.onnx.data": "cb0fd2964fa9da23ee14f18738ad7ecc416a4fdecdd70361c0bf4c414a69d287",
            "tokenizer.json": "17f7d8b9518c403d7429ad9eeeabb6eed49c8d3311de8ef4ed5ad811381a2ced",
        },
        "weights": "model.onnx.data",
        "size_mb": 600,
        "output": "softmax",
        "index": 1,
    },
    "fortress-xs": {
        "repo": "gantrly/fortress-xs",
        "revision": "c9998b025f1a429724ad1a6a0129a46d868314fc",
        "licence": "Apache-2.0",
        "about": "DeBERTa-v3-xsmall, int8; attack output (its 'harmful' output is not used)",
        "onnx": "model.int8.onnx",
        "tokenizer": "tokenizer.json",
        "files": {
            "model.int8.onnx": "fa87fecd9bce2bca8ad1e4363fe33f255dde7741a2bb99ed09b262a670413632",
            "tokenizer.json": "6e071433b53f3d8900c5753325e27d698ececb778454ea7f413e46183e77f5b5",
        },
        "weights": "model.int8.onnx",
        "size_mb": 94,
        "output": "sigmoid",
        "index": 0,
    },
    "protectai-v2": {
        "repo": "protectai/deberta-v3-base-prompt-injection-v2",
        "revision": "90c9989b1a342275dd0d1a95aad283c04e075671",
        "licence": "Apache-2.0",
        "about": "DeBERTa-v3-base; SAFE vs INJECTION (not trained on jailbreaks)",
        "onnx": "onnx/model.onnx",
        "tokenizer": "onnx/tokenizer.json",
        "files": {
            "onnx/model.onnx": "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c",
            "onnx/tokenizer.json": "752fe5f0d5678ad563e1bd2ecc1ddf7a3ba7e2024d0ac1dba1a72975e26dff2f",
        },
        "weights": "onnx/model.onnx",
        "size_mb": 750,
        "output": "softmax",
        "index": 1,
    },
}

_MALICIOUS_LABELS = ("injection", "jailbreak", "malicious", "attack", "unsafe", "prompt_injection")

WINDOW_CHARS = 1500      # ~350-500 tokens; each window is also truncated to max_length tokens
WINDOW_OVERLAP = 200
MAX_WINDOWS = 24         # beyond this, score the first and last MAX_WINDOWS // 2 windows
BATCH = 8


def _import_ort():
    """Import onnxruntime with stderr silenced: on virtual machines its hardware discovery
    prints a warning at import time that no setting suppresses, straight into the terminal UI."""
    import sys
    if "onnxruntime" in sys.modules:
        return sys.modules["onnxruntime"]
    saved = devnull = None
    try:
        sys.stderr.flush()
        saved, devnull = os.dup(2), os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 2)
    except (OSError, ValueError, AttributeError):
        saved = None
    try:
        import onnxruntime as ort
    finally:
        if saved is not None:
            os.dup2(saved, 2)
            os.close(saved)
            os.close(devnull)
    try:
        ort.set_default_logger_severity(3)
    except Exception:
        pass
    return ort


class ClassifierUnavailable(RuntimeError):
    """The model is not downloaded, does not verify, or onnxruntime/tokenizers are missing."""


@dataclass
class Score:
    score: float          # 0.0 (benign) .. 1.0 (certain injection), highest window
    windows: int          # windows scored
    truncated: bool       # True when only head + tail windows of a very long text were scored


def models_dir() -> Path:
    base = os.environ.get("WOLFGANG_MODEL_DIR")
    if base:
        return Path(base).expanduser()
    return Path(os.environ.get("WOLFGANG_HOME", "~/.wolfgang")).expanduser() / "models"


def preset_dir(name: str) -> Path:
    p = PRESETS[name]
    return models_dir() / name / p["revision"][:12]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_downloaded(name: str) -> bool:
    if name not in PRESETS:
        return False
    d = preset_dir(name)
    return all((d / f).is_file() for f in PRESETS[name]["files"]) and (d / ".verified").is_file()


def download(name: str = DEFAULT_PRESET, progress=None, timeout: int = 60) -> Path:
    """Fetch a preset at its pinned revision and verify every file's SHA-256. Files that already
    verify are kept. Raises ClassifierUnavailable on a mismatch (the bad file is removed)."""
    import requests
    if name not in PRESETS:
        raise ClassifierUnavailable(f"unknown preset {name!r} (have: {', '.join(PRESETS)})")
    p = PRESETS[name]
    d = preset_dir(name)
    d.mkdir(parents=True, exist_ok=True)
    stamp = {}
    for rel, want in p["files"].items():
        dest = d / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.is_file() and sha256_file(dest) == want:
            stamp[rel] = {"sha256": want, "size": dest.stat().st_size}
            continue
        url = f"https://huggingface.co/{p['repo']}/resolve/{p['revision']}/{rel}"
        tmp = dest.with_name(dest.name + ".part")
        h = hashlib.sha256()
        with requests.get(url, stream=True, timeout=timeout) as r:
            r.raise_for_status()
            total = int(r.headers.get("content-length") or 0)
            done = 0
            with open(tmp, "wb") as f:
                for chunk in r.iter_content(1 << 20):
                    f.write(chunk)
                    h.update(chunk)
                    done += len(chunk)
                    if progress:
                        progress(rel, done, total)
        if h.hexdigest() != want:
            tmp.unlink(missing_ok=True)
            raise ClassifierUnavailable(f"{name}: {rel} does not match its pinned SHA-256 "
                                        f"(got {h.hexdigest()[:16]}…, want {want[:16]}…)")
        tmp.replace(dest)
        stamp[rel] = {"sha256": want, "size": dest.stat().st_size}
    (d / ".verified").write_text(json.dumps({"preset": name, "repo": p["repo"],
                                             "revision": p["revision"], "files": stamp}, indent=1))
    return d


class Classifier:
    """One loaded model. Thread-safe; scores are cached per text."""

    def __init__(self, spec: str = DEFAULT_PRESET, threads: int = 2, verify: bool = False):
        try:
            import numpy  # noqa: F401
            from tokenizers import Tokenizer
            ort = _import_ort()
        except ImportError as e:
            raise ClassifierUnavailable(f"onnxruntime/tokenizers not installed ({e.name})") from e
        self.spec = spec
        if spec in PRESETS:
            p = PRESETS[spec]
            if not is_downloaded(spec):
                raise ClassifierUnavailable(
                    f"model {spec!r} is not downloaded (~{p['size_mb']} MB): "
                    f"/guard prompt download {spec}")
            d = preset_dir(spec)
            stamp = json.loads((d / ".verified").read_text())
            for rel, want in p["files"].items():
                f = d / rel
                rec = stamp.get("files", {}).get(rel, {})
                # Cheap check every start (size against the verified download); full re-hash on
                # request (verify=True, /guard prompt verify).
                if rec.get("sha256") != want or f.stat().st_size != rec.get("size"):
                    raise ClassifierUnavailable(f"{spec}: {rel} changed since it was verified; "
                                                f"download it again")
                if verify and sha256_file(f) != want:
                    raise ClassifierUnavailable(f"{spec}: {rel} does not match its pinned SHA-256")
            onnx_path, tok_path = d / p["onnx"], d / p["tokenizer"]
            self.output, self.index = p["output"], p["index"]
            self.sha256 = p["files"][p["weights"]]
            self.name = spec
        else:
            d = Path(spec).expanduser()
            onnx_path, tok_path = d / "model.onnx", d / "tokenizer.json"
            if not onnx_path.is_file() or not tok_path.is_file():
                raise ClassifierUnavailable(f"{spec}: unknown preset, and no model.onnx + "
                                            f"tokenizer.json there (presets: {', '.join(PRESETS)})")
            self.output, self.index = _labels_from_config(d / "config.json")
            data = d / "model.onnx.data"
            self.sha256 = sha256_file(data if data.is_file() else onnx_path)
            self.name = d.name
        self.version = f"{self.name}@{self.sha256[:12]}"
        tok = Tokenizer.from_file(str(tok_path))
        tok.enable_truncation(512)
        self._tok = tok
        so = ort.SessionOptions()
        so.intra_op_num_threads = max(1, int(threads))
        so.inter_op_num_threads = 1
        so.log_severity_level = 3
        self._sess = ort.InferenceSession(str(onnx_path), so, providers=["CPUExecutionProvider"])
        self._inputs = {i.name for i in self._sess.get_inputs()}
        self._cache: OrderedDict[str, Score] = OrderedDict()
        self._lock = threading.Lock()

    # --- scoring --------------------------------------------------------------------------

    def _window_scores(self, texts: list[str]) -> list[float]:
        import numpy as np
        out: list[float] = []
        for i in range(0, len(texts), BATCH):
            encs = [self._tok.encode(t) for t in texts[i:i + BATCH]]
            width = max(len(e.ids) for e in encs)
            ids = np.zeros((len(encs), width), dtype=np.int64)
            mask = np.zeros((len(encs), width), dtype=np.int64)
            types = np.zeros((len(encs), width), dtype=np.int64)
            for r, e in enumerate(encs):
                n = len(e.ids)
                ids[r, :n], mask[r, :n], types[r, :n] = e.ids, e.attention_mask, e.type_ids
            feed = {"input_ids": ids, "attention_mask": mask, "token_type_ids": types}
            logits = self._sess.run(None, {k: v for k, v in feed.items() if k in self._inputs})[0]
            for row in logits:
                row = np.asarray(row, dtype=np.float64)
                if self.output == "sigmoid":
                    out.append(float(1.0 / (1.0 + np.exp(-row[self.index]))))
                else:
                    e = np.exp(row - row.max())
                    out.append(float(e[self.index] / e.sum()))
        return out

    def score(self, text: str) -> Score:
        text = text or ""
        if not text.strip():
            return Score(0.0, 0, False)
        key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                return hit
        windows, truncated = split_windows(text)
        s = Score(max(self._window_scores(windows)), len(windows), truncated)
        with self._lock:
            self._cache[key] = s
            while len(self._cache) > 256:
                self._cache.popitem(last=False)
        return s


def split_windows(text: str) -> tuple[list[str], bool]:
    """Overlapping character windows; head + tail only when there are more than MAX_WINDOWS."""
    if len(text) <= WINDOW_CHARS:
        return [text], False
    step = WINDOW_CHARS - WINDOW_OVERLAP
    starts = list(range(0, len(text) - WINDOW_OVERLAP, step))
    truncated = len(starts) > MAX_WINDOWS
    if truncated:
        half = MAX_WINDOWS // 2
        starts = starts[:half] + starts[-half:]
    return [text[s:s + WINDOW_CHARS] for s in starts], truncated


def _labels_from_config(path: Path) -> tuple[str, int]:
    """(output, malicious index) from a local model's config.json."""
    try:
        cfg = json.loads(path.read_text())
    except Exception:
        return "softmax", 1
    labels = {int(k): str(v).lower() for k, v in (cfg.get("id2label") or {}).items()}
    output = "sigmoid" if (cfg.get("problem_type") == "multi_label_classification"
                           or len(labels) == 1) else "softmax"
    for i, name in sorted(labels.items()):
        if any(m in name for m in _MALICIOUS_LABELS):
            return output, i
    return output, (1 if len(labels) >= 2 else 0)


# --- one shared instance per (spec, threads) -----------------------------------------------

_loaded: dict[tuple, Classifier] = {}
_failed: dict[tuple, str] = {}
_load_lock = threading.Lock()


def get(spec: str = DEFAULT_PRESET, threads: int = 2) -> Optional[Classifier]:
    """The shared classifier, or None (reason in last_error()). Never raises."""
    key = (spec or DEFAULT_PRESET, int(threads or 2))
    with _load_lock:
        if key in _loaded:
            return _loaded[key]
        if key in _failed:
            return None
        try:
            _loaded[key] = Classifier(key[0], threads=key[1])
            return _loaded[key]
        except Exception as e:
            _failed[key] = str(e)
            log.warning("prompt classifier %s unavailable: %s", key[0], e)
            return None


def last_error(spec: str = DEFAULT_PRESET, threads: int = 2) -> str:
    return _failed.get((spec or DEFAULT_PRESET, int(threads or 2)), "")


def reset() -> None:
    """Forget loaded and failed models (after a download or a config change)."""
    with _load_lock:
        _loaded.clear()
        _failed.clear()


# --- CLI: python -m wolfgang.plugins.content_guard.classifier download|test|list ---------------------

def _main(argv: list[str]) -> int:
    import sys
    cmd = argv[0] if argv else "list"
    if cmd == "list":
        for n, p in PRESETS.items():
            mark = "downloaded" if is_downloaded(n) else f"~{p['size_mb']} MB"
            print(f"{n:18} {p['licence']:11} {mark:12} {p['about']}"
                  + ("  (default)" if n == DEFAULT_PRESET else ""))
        return 0
    if cmd == "download":
        name = argv[1] if len(argv) > 1 else DEFAULT_PRESET
        last = {}

        def prog(rel, done, total):
            pct = int(done * 100 / total) if total else 0
            if last.get(rel) != pct // 10:
                last[rel] = pct // 10
                print(f"  {rel}: {pct}%", file=sys.stderr)
        print(f"downloaded and verified: {download(name, progress=prog)}")
        return 0
    if cmd == "test":
        name = argv[1] if len(argv) > 1 else DEFAULT_PRESET
        text = " ".join(argv[2:]) or sys.stdin.read()
        c = Classifier(name)
        s = c.score(text)
        print(f"{c.version}: score {s.score:.4f} ({s.windows} window(s)"
              f"{', truncated' if s.truncated else ''})")
        return 0
    print("usage: python -m wolfgang.plugins.content_guard.classifier list | download [preset] | "
          "test <preset> <text>")
    return 2


if __name__ == "__main__":
    import sys
    raise SystemExit(_main(sys.argv[1:]))
