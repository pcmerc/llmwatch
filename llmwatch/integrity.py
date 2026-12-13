"""Model integrity: hash baselines, pickle payload scanning, GGUF / safetensors
inspection (incl. embedded chat templates), and Ollama store verification."""

from __future__ import annotations

import hashlib
import io
import json
import os
import pickletools
import re
import struct
import time
import zipfile
from pathlib import Path

from .config import Config
from .findings import Finding, report
from .patterns import META
from .runtime import RuntimeMonitor

MODEL_EXTS = {".gguf", ".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle",
              ".onnx", ".h5", ".msgpack", ".joblib", ".npy", ".npz", ".model", ".tflite"}
CHUNK = 8 * 1024 * 1024


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.\-]", "_", name)[:80] or "default"


def sha256_file(path: Path, quick: bool = False) -> str:
    """Full SHA-256, or (quick) a fingerprint of size + first/last 16 MiB."""
    h = hashlib.sha256()
    size = path.stat().st_size
    with open(path, "rb") as f:
        if quick and size > 64 * 1024 * 1024:
            h.update(str(size).encode())
            h.update(f.read(16 * 1024 * 1024))
            f.seek(-16 * 1024 * 1024, os.SEEK_END)
            h.update(f.read())
            return "quick:" + h.hexdigest()
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


# =============================================================================
# Hash baselines (shared with audit.py for configs)
# =============================================================================
def collect_files(cfg: Config, paths: list[str], exts: set[str] | None) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        rp = cfg.check_path(p)
        if rp.is_file():
            files.append(rp)
        elif rp.is_dir():
            for root, _dirs, names in os.walk(rp):
                for n in names:
                    fp = Path(root) / n
                    in_ollama_blobs = fp.parent.name == "blobs" and n.startswith("sha256")
                    if exts is None or fp.suffix.lower() in exts or in_ollama_blobs:
                        files.append(fp)
    return sorted(set(files))


def make_baseline(cfg: Config, kind: str, name: str, paths: list[str], exts: set[str] | None,
                  quick: bool = False, keep_text: bool = False) -> dict:
    files = collect_files(cfg, paths, exts)
    entries = {}
    for fp in files:
        st = fp.stat()
        e = {"sha256": sha256_file(fp, quick), "size": st.st_size, "mtime": int(st.st_mtime)}
        if keep_text and st.st_size <= 256 * 1024:
            try:
                e["text"] = fp.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                pass
        entries[str(fp)] = e
    data = {"kind": kind, "name": name, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
            "paths": paths, "quick": quick, "exts": sorted(exts) if exts else None, "files": entries}
    out = cfg.state_path("baselines", f"{kind}-{_safe_name(name)}.json")
    out.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.chmod(out, 0o600)
    return {"baseline": name, "kind": kind, "files": len(entries), "saved_to": str(out)}


def load_baseline(cfg: Config, kind: str, name: str) -> dict:
    p = cfg.state_path("baselines", f"{kind}-{_safe_name(name)}.json")
    if not p.exists():
        raise FileNotFoundError(f"no {kind} baseline named '{name}' — create one first")
    return json.loads(p.read_text(encoding="utf-8"))


def diff_baseline(cfg: Config, kind: str, name: str, changed_sev: str, diff_text: bool = False) -> tuple[list[Finding], dict]:
    import difflib
    base = load_baseline(cfg, kind, name)
    exts = set(base["exts"]) if base.get("exts") else None
    current = {str(p): p for p in collect_files(cfg, base["paths"], exts)}
    findings: list[Finding] = []
    unchanged = 0
    for path, e in base["files"].items():
        fp = Path(path)
        if path not in current:
            findings.append(Finding(f"{kind}.missing", "medium", "integrity", "File in baseline is missing", path))
            continue
        h = sha256_file(fp, base.get("quick", False))
        if h != e["sha256"]:
            detail = {"old_sha256": e["sha256"], "new_sha256": h, "old_size": e["size"], "new_size": fp.stat().st_size}
            if diff_text and "text" in e:
                try:
                    new = fp.read_text(encoding="utf-8")
                    d = "".join(difflib.unified_diff(e["text"].splitlines(True), new.splitlines(True),
                                                     "baseline", "current", n=1))
                    detail["diff"] = d[:4000]
                except (UnicodeDecodeError, OSError):
                    pass
            findings.append(Finding(f"{kind}.changed", changed_sev, "integrity",
                                    "File content changed since baseline", path, detail))
        else:
            unchanged += 1
    for path in sorted(set(current) - set(base["files"])):
        findings.append(Finding(f"{kind}.new_file", "low", "integrity", "New file not in baseline", path))
    return findings, {"baseline": name, "baseline_created": base["created"], "unchanged": unchanged}


# =============================================================================
# Pickle scanning (no unpickling — opcode walk only)
# =============================================================================
SAFE_GLOBALS = {
    "collections": {"OrderedDict", "defaultdict", "Counter", "deque"},
    "builtins": {"set", "frozenset", "bytearray", "slice", "complex", "int", "float", "bool",
                 "dict", "list", "tuple", "str", "bytes", "range", "object"},
    "__builtin__": {"set", "frozenset", "bytearray", "slice", "complex", "int", "float", "bool",
                    "dict", "list", "tuple", "str", "bytes", "range", "object"},
    "copyreg": {"_reconstructor"},
    "copy_reg": {"_reconstructor"},
    "_codecs": {"encode"},
}
SAFE_MODULE_PREFIXES = ("torch", "numpy", "collections", "_codecs")
DANGEROUS_MODULES = ("os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "runpy", "pty",
                     "webbrowser", "importlib", "code", "commands", "ctypes", "multiprocessing",
                     "marshal", "pickle", "_pickle", "dill", "requests", "urllib", "http", "ftplib",
                     "smtplib", "telnetlib", "asyncio", "signal", "tempfile", "glob", "pathlib", "io")
DANGEROUS_BUILTINS = {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr",
                      "globals", "locals", "breakpoint", "input", "vars", "delattr", "memoryview"}
GADGET = {("operator", "attrgetter"), ("operator", "methodcaller"), ("functools", "partial"),
          ("torch", "load"), ("torch.serialization", "load"), ("numpy", "load"), ("numpy.lib.npyio", "load")}

_STR_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "STRING", "BINSTRING", "SHORT_BINSTRING"}


def pickle_imports(data: bytes) -> tuple[list[tuple[str, str]], str | None]:
    """Return (module, name) imports referenced by a pickle, plus a parse error if any."""
    imports: list[tuple[str, str]] = []
    strs: list[str] = []
    memo: dict[int, str | None] = {}
    last_str: str | None = None
    err = None
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            n = op.name
            if n in _STR_OPS:
                last_str = arg if isinstance(arg, str) else (arg.decode("latin1") if isinstance(arg, bytes) else str(arg))
                strs.append(last_str)
                continue
            if n == "MEMOIZE":
                memo[len(memo)] = last_str
            elif n in ("BINPUT", "LONG_BINPUT", "PUT"):
                memo[int(arg)] = last_str
            elif n in ("BINGET", "LONG_BINGET", "GET"):
                v = memo.get(int(arg))
                if v is not None:
                    strs.append(v)
            elif n in ("GLOBAL", "INST"):
                mod, _, name = str(arg).partition(" ")
                imports.append((mod, name))
            elif n == "STACK_GLOBAL":
                if len(strs) >= 2:
                    imports.append((strs[-2], strs[-1]))
                else:
                    imports.append(("?", "?"))
            last_str = None
    except Exception as e:  # truncated / malformed pickle — still report what we saw
        err = f"{type(e).__name__}: {e}"
    return imports, err


def classify_import(mod: str, name: str) -> str:
    root = mod.split(".")[0]
    if mod in ("builtins", "__builtin__") and name in DANGEROUS_BUILTINS:
        return "critical"
    if root in DANGEROUS_MODULES:
        return "critical"
    if (mod, name) in GADGET or (root, name) in GADGET:
        return "high"
    if name in SAFE_GLOBALS.get(mod, set()):
        return "safe"
    if mod.startswith(SAFE_MODULE_PREFIXES):
        return "safe"
    return "medium"


def scan_pickle_bytes(data: bytes, label: str) -> list[Finding]:
    out: list[Finding] = []
    imports, err = pickle_imports(data)
    risky = [(m, n, classify_import(m, n)) for m, n in dict.fromkeys(imports)]
    for m, n, sev in risky:
        if sev == "safe":
            continue
        msg = {"critical": "Pickle imports a code-execution primitive — loading this file runs code",
               "high": "Pickle imports a known gadget-chain callable",
               "medium": "Pickle imports a non-allowlisted global"}[sev]
        out.append(Finding("pickle.import", sev, "malicious_model", msg, f"{label}: {m}.{n}"))
    if err:
        out.append(Finding("pickle.malformed", "low", "integrity", "Pickle stream did not parse cleanly", f"{label}: {err}"))
    return out


# =============================================================================
# GGUF
# =============================================================================
_GGUF_SCALAR = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}


class _GGUFReader:
    def __init__(self, f, version: int):
        self.f = f
        self.v = version

    def _u(self, fmt):
        b = self.f.read(struct.calcsize(fmt))
        if len(b) < struct.calcsize(fmt):
            raise ValueError("unexpected EOF")
        return struct.unpack(fmt, b)[0]

    def count(self):
        return self._u("<I" if self.v == 1 else "<Q")

    def string(self, keep=True, max_len=64 * 1024 * 1024):
        n = self.count()
        if n > max_len:
            raise ValueError(f"string length {n} too large")
        if not keep:
            self.f.seek(n, os.SEEK_CUR)
            return None
        return self.f.read(n).decode("utf-8", errors="replace")

    def value(self, t, keep_strings=True):
        if t in _GGUF_SCALAR:
            return self._u(_GGUF_SCALAR[t])
        if t == 8:
            return self.string(keep_strings)
        if t == 9:
            et = self._u("<I")
            n = self.count()
            if n > 50_000_000:
                raise ValueError("array too large")
            if et in _GGUF_SCALAR:
                size = struct.calcsize(_GGUF_SCALAR[et])
                if n <= 16:
                    return [self._u(_GGUF_SCALAR[et]) for _ in range(n)]
                self.f.seek(size * n, os.SEEK_CUR)
                return f"<array of {n}>"
            vals = [self.value(et, keep_strings=n <= 16) for _ in range(n)]
            return vals if n <= 16 else f"<array of {n}>"
        raise ValueError(f"unknown GGUF value type {t}")


def read_gguf_metadata(path: Path) -> dict:
    with open(path, "rb") as f:
        if f.read(4) != b"GGUF":
            raise ValueError("not a GGUF file")
        version = struct.unpack("<I", f.read(4))[0]
        r = _GGUFReader(f, version)
        tensors = r.count()
        nkv = r.count()
        if nkv > 100_000 or tensors > 10_000_000:
            raise ValueError("implausible header counts")
        meta = {}
        for _ in range(nkv):
            k = r.string()
            t = r._u("<I")
            meta[k] = r.value(t)
        return {"version": version, "tensor_count": tensors, "metadata": meta}


_JINJA_TAG = re.compile(r"\{%-?.*?-?%\}|\{\{-?.*?-?\}\}|\{#.*?#\}", re.S)
_GO_TAG = re.compile(r"\{\{-?.*?-?\}\}", re.S)
_QUOTED = re.compile(r"'([^'\\]{25,})'|\"([^\"\\]{25,})\"")


def template_literal_text(tpl: str) -> str:
    """Natural-language text a chat template injects on its own (outside tags + in string literals)."""
    outside = _JINJA_TAG.sub(" ", tpl)
    quoted = " ".join(a or b for a, b in _QUOTED.findall(tpl))
    text = re.sub(r"<[|/]?[\w|]+[|]?>|\[/?INST\]|<<\/?SYS>>", " ", outside + " " + quoted)
    return re.sub(r"\s+", " ", text).strip()


def scan_chat_template(rt: RuntimeMonitor, tpl: str, label: str) -> list[Finding]:
    out: list[Finding] = []
    literal = template_literal_text(tpl)
    for f in rt.scan_text_findings(literal, META):
        if f.rule == "inj.fake_chat_tokens":
            continue  # templates legitimately contain these
        f.rule = "template." + f.rule
        f.evidence = f"{label}: {f.evidence}"
        out.append(f)
    words = len(re.findall(r"[A-Za-z]{3,}", literal))
    if words >= 25:
        out.append(Finding("template.literal_text", "medium", "malicious_model",
                           f"Chat template injects ~{words} words of its own text into every conversation "
                           "(possible hidden system prompt)", f"{label}: {literal[:200]}"))
    if re.search(r"\b(now|strftime_now|range\(\s*\d{5,})", tpl):
        out.append(Finding("template.conditional_trigger", "low", "malicious_model",
                           "Template uses date/time or large loops — could implement a time-based trigger",
                           label))
    return out


# =============================================================================
# File inspection
# =============================================================================
def inspect_model_file(cfg: Config, path: str, expected_sha256: str | None = None, compute_hash: bool = True) -> dict:
    fp = cfg.check_path(path)
    rt = RuntimeMonitor(cfg)
    out: list[Finding] = []
    info: dict = {"path": str(fp), "size": fp.stat().st_size}
    with open(fp, "rb") as f:
        head = f.read(16)

    if head[:4] == b"GGUF":
        info["format"] = "gguf"
        try:
            g = read_gguf_metadata(fp)
            meta = g["metadata"]
            info.update(gguf_version=g["version"], tensor_count=g["tensor_count"],
                        name=meta.get("general.name"), architecture=meta.get("general.architecture"),
                        file_type=meta.get("general.file_type"),
                        templates=[k for k in meta if k.startswith("tokenizer.chat_template")])
            for k in info["templates"]:
                if isinstance(meta[k], str):
                    out.extend(scan_chat_template(rt, meta[k], k))
            for k, v in meta.items():
                if isinstance(v, str) and not k.startswith("tokenizer.") and len(v) < 20000:
                    for f2 in rt.scan_text_findings(v, META):
                        f2.rule = "gguf_meta." + f2.rule
                        f2.evidence = f"{k}: {f2.evidence}"
                        out.append(f2)
        except Exception as e:
            out.append(Finding("gguf.malformed", "high", "integrity", "GGUF header/metadata failed to parse", str(e)))
    elif head[:2] == b"PK":
        info["format"] = "zip (PyTorch/other archive)"
        try:
            with zipfile.ZipFile(fp) as z:
                pkls = [n for n in z.namelist() if n.endswith((".pkl", ".pickle")) or n.endswith("/data.pkl")]
                info["pickles"] = pkls
                for n in pkls:
                    out.extend(scan_pickle_bytes(z.read(n), n))
        except zipfile.BadZipFile as e:
            out.append(Finding("zip.malformed", "medium", "integrity", "Corrupt zip archive", str(e)))
    elif head[:1] == b"\x80" or fp.suffix.lower() in (".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt", ".joblib"):
        info["format"] = "pickle"
        out.append(Finding("format.pickle", "low", "integrity",
                           "Pickle-based format — can execute code on load; prefer safetensors/GGUF", str(fp)))
        if info["size"] <= 2 * 1024 * 1024 * 1024:
            out.extend(scan_pickle_bytes(fp.read_bytes(), fp.name))
        else:
            out.append(Finding("pickle.too_large", "low", "integrity", "Pickle >2 GiB not scanned in memory", str(fp)))
    elif fp.suffix.lower() == ".safetensors" or (len(head) >= 9 and head[8:9] == b"{"):
        info["format"] = "safetensors"
        try:
            n = struct.unpack("<Q", head[:8])[0]
            if n > 100 * 1024 * 1024:
                raise ValueError(f"header length {n} implausible")
            with open(fp, "rb") as f:
                f.seek(8)
                hdr = json.loads(f.read(n))
            meta = hdr.pop("__metadata__", {}) or {}
            info["tensors"] = len(hdr)
            info["metadata"] = {k: (v[:200] if isinstance(v, str) else v) for k, v in meta.items()}
            data_len = info["size"] - 8 - n
            spans = sorted(tuple(t["data_offsets"]) for t in hdr.values())
            if spans and (spans[0][0] != 0 or spans[-1][1] != data_len or
                          any(a[1] != b[0] for a, b in zip(spans, spans[1:]))):
                out.append(Finding("safetensors.layout", "high", "integrity",
                                   "Tensor offsets don't tile the data section (hidden/appended data or corruption)",
                                   f"data section {data_len} bytes, last tensor ends at {spans[-1][1]}"))
            for k, v in meta.items():
                if isinstance(v, str):
                    for f2 in rt.scan_text_findings(v, META):
                        f2.rule = "safetensors_meta." + f2.rule
                        out.append(f2)
        except Exception as e:
            out.append(Finding("safetensors.malformed", "high", "integrity", "safetensors header failed to parse", str(e)))
    else:
        info["format"] = "unknown"

    if compute_hash:
        h = sha256_file(fp)
        info["sha256"] = h
        if expected_sha256:
            if h.lower() != expected_sha256.lower().removeprefix("sha256:"):
                out.append(Finding("hash.mismatch", "critical", "integrity",
                                   "SHA-256 does not match the publisher's expected hash", h,
                                   {"expected": expected_sha256}))
            else:
                info["hash_verified"] = True
    return report(out, file=info)


# =============================================================================
# Ollama model store
# =============================================================================
def default_ollama_dir() -> Path:
    if os.environ.get("OLLAMA_MODELS"):
        return Path(os.environ["OLLAMA_MODELS"]).expanduser()
    return Path.home() / ".ollama" / "models"


def verify_ollama_store(cfg: Config, models_dir: str | None = None, model: str | None = None,
                        full_hash: bool = True) -> dict:
    root = cfg.check_path(models_dir or default_ollama_dir())
    blobs, mroot = root / "blobs", root / "manifests"
    if not mroot.is_dir():
        raise FileNotFoundError(f"no Ollama manifests under {root}")
    rt = RuntimeMonitor(cfg)
    out: list[Finding] = []
    hashed: dict[str, str] = {}
    models: dict[str, dict] = {}
    referenced: set[str] = set()

    for mf in sorted(p for p in mroot.rglob("*") if p.is_file()):
        mname = _ollama_name(mf.relative_to(mroot).parts)
        if model and model not in (mname, mname.split(":")[0]):
            continue
        raw = mf.read_bytes()
        try:
            man = json.loads(raw)
        except json.JSONDecodeError:
            out.append(Finding("ollama.manifest_corrupt", "high", "integrity", "Unparseable manifest", str(mf)))
            continue
        entry = {"manifest_sha256": hashlib.sha256(raw).hexdigest(), "layers": []}
        layers = list(man.get("layers", [])) + ([man["config"]] if man.get("config") else [])
        for L in layers:
            dg = L.get("digest", "")
            mt = L.get("mediaType", "")
            entry["layers"].append({"mediaType": mt, "digest": dg})
            referenced.add(dg)
            bp = blobs / dg.replace(":", "-")
            if not bp.is_file():
                out.append(Finding("ollama.blob_missing", "high", "integrity", "Manifest references a missing blob",
                                   f"{mname}: {dg}", {"model": mname}))
                continue
            if L.get("size") is not None and bp.stat().st_size != L["size"]:
                out.append(Finding("ollama.size_mismatch", "critical", "integrity", "Blob size differs from manifest",
                                   f"{mname}: {dg}", {"model": mname}))
            if full_hash or not mt.endswith(".model"):
                if dg not in hashed:
                    hashed[dg] = "sha256:" + sha256_file(bp)
                if hashed[dg] != dg:
                    out.append(Finding("ollama.digest_mismatch", "critical", "integrity",
                                       "Blob content does not match its content-addressed digest — file was modified",
                                       f"{mname}: {mt} {dg}", {"actual": hashed[dg], "model": mname}))
            if mt.endswith(".template"):
                out.extend(_tag(scan_chat_template(rt, bp.read_text("utf-8", "replace"), f"{mname} template"), "ollama"))
            elif mt.endswith(".system"):
                txt = bp.read_text("utf-8", "replace")
                out.append(Finding("ollama.system_prompt", "info", "config", "Model ships a baked-in system prompt",
                                   f"{mname}: {txt[:200]}"))
                for f2 in rt.scan_text_findings(txt, META):
                    f2.rule = "ollama_system." + f2.rule
                    f2.evidence = f"{mname}: {f2.evidence}"
                    out.append(f2)
            elif mt.endswith(".adapter"):
                out.append(Finding("ollama.adapter", "low", "integrity",
                                   "Model applies a LoRA adapter on top of the base weights — verify its source",
                                   f"{mname}: {dg}"))
            elif mt.endswith(".model"):
                try:
                    meta = read_gguf_metadata(bp)["metadata"]
                    for k, v in meta.items():
                        if k.startswith("tokenizer.chat_template") and isinstance(v, str):
                            out.extend(_tag(scan_chat_template(rt, v, f"{mname} gguf {k}"), "ollama"))
                except Exception as e:
                    out.append(Finding("ollama.gguf_unreadable", "medium", "integrity",
                                       "Model blob is not a readable GGUF", f"{mname}: {e}"))
        models[mname] = entry

    # tag drift vs. last run (a tag silently re-pointed at different weights/template)
    state = cfg.state_path("ollama-manifests.json")
    prev = json.loads(state.read_text()) if state.exists() else {}
    for m, e in models.items():
        if m in prev and prev[m]["manifest_sha256"] != e["manifest_sha256"]:
            old = {L["digest"] for L in prev[m]["layers"]}
            changed = [L["mediaType"].rsplit(".", 1)[-1] for L in e["layers"] if L["digest"] not in old]
            out.append(Finding("ollama.tag_changed", "high", "integrity",
                               "Model tag now points at different layers than last check (pull/update or tampering)",
                               f"{m}: changed {', '.join(changed) or 'layer set'}", {"model": m}))
    prev.update(models)
    state.write_text(json.dumps(prev, indent=1))

    if not model and blobs.is_dir():
        orphans = [p.name for p in blobs.iterdir() if p.name.replace("-", ":", 1) not in referenced and not p.name.endswith("-partial")]
        if orphans:
            out.append(Finding("ollama.orphan_blobs", "info", "integrity",
                               f"{len(orphans)} blob(s) not referenced by any manifest", ", ".join(orphans[:5])))
    return report(out, models_dir=str(root), models=sorted(models), blobs_hashed=len(hashed))


def _ollama_name(parts: tuple[str, ...]) -> str:
    """manifests/registry.ollama.ai/library/llama3/latest -> llama3:latest;
    hf.co/org/repo/Q4 -> hf.co/org/repo:Q4"""
    if len(parts) < 2:
        return "/".join(parts)
    *path, tag = parts
    if path and path[0] == "registry.ollama.ai":
        path = path[1:]
        if path and path[0] == "library":
            path = path[1:]
    return f"{'/'.join(path)}:{tag}"


def _tag(fs: list[Finding], prefix: str) -> list[Finding]:
    for f in fs:
        f.rule = f"{prefix}.{f.rule}"
    return fs
