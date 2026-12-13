"""vLLM support.

vLLM serves Hugging Face-format models through an OpenAI-compatible API, which
brings its own attack surface:
  * trust_remote_code      — model repos can ship Python that runs at load time
  * runtime LoRA loading   — VLLM_ALLOW_RUNTIME_LORA_UPDATING lets any API client hot-swap adapter weights
  * --api-key not set      — anyone who can reach the port can use (and probe) the model
  * HF cache tampering     — weights / tokenizer_config.json (chat template) edited on disk

Tools: check_vllm_server, inspect_hf_model_dir, verify_hf_cache.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from .config import Config
from .findings import Finding, report
from .integrity import _safe_name, inspect_model_file, scan_chat_template
from .patterns import META
from .runtime import RuntimeMonitor


# ---- HTTP helpers -------------------------------------------------------------
def _base(t: dict) -> str:
    b = t["base_url"].rstrip("/")
    return b[:-3] if b.endswith("/v1") else b


def _req(url: str, key: str | None, method: str = "GET", body: dict | None = None, timeout: float = 15):
    hdr = {"Content-Type": "application/json"}
    if key:
        hdr["Authorization"] = f"Bearer {key}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw.decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, None


def list_served_models(cfg: Config, t: dict) -> tuple[int, list[dict]]:
    status, data = _req(_base(t) + "/v1/models", t.get("api_key"))
    return status, (data or {}).get("data", []) if isinstance(data, dict) else []


# ---- live server check ------------------------------------------------------
def check_vllm_server(cfg: Config, target, probe_lora_endpoint: bool = True) -> dict:
    from .behavior import resolve_target
    t = resolve_target(cfg, target)
    base = _base(t)
    out: list[Finding] = []
    info: dict = {"target": t["name"], "base_url": base}

    status, models = list_served_models(cfg, t)
    if status in (401, 403):
        raise PermissionError("vLLM rejected the configured api_key")
    if status != 200:
        raise RuntimeError(f"GET /v1/models returned HTTP {status}")
    info["served"] = [{k: m.get(k) for k in ("id", "root", "parent", "max_model_len")} for m in models]

    v_status, v = _req(base + "/version", t.get("api_key"))
    if v_status == 200 and isinstance(v, dict):
        info["vllm_version"] = v.get("version")

    # --- authentication -------------------------------------------------------
    anon_status, _ = _req(base + "/v1/models", None)
    host = urlparse(base).hostname or ""
    local = host in ("127.0.0.1", "localhost", "::1")
    if anon_status == 200:
        if t.get("api_key"):
            out.append(Finding("vllm.auth_not_enforced", "high", "config",
                               "vLLM answered without the API key — --api-key / VLLM_API_KEY is not enforced", base))
        else:
            out.append(Finding("vllm.no_auth", "low" if local else "medium", "config",
                               "vLLM API requires no key; anyone who can reach this port can use the model"
                               + ("" if local else " (non-localhost bind)"), base))

    # --- adapters ---------------------------------------------------------------
    for m in models:
        if m.get("parent"):
            out.append(Finding("vllm.lora_adapter", "info", "integrity",
                               f"LoRA adapter '{m['id']}' served on top of '{m['parent']}'", str(m.get("root"))))

    # --- runtime LoRA hot-loading -------------------------------------------------
    if probe_lora_endpoint:
        # Invalid empty body: never loads anything. 404 = endpoint disabled; 400/422 = enabled.
        s, _ = _req(base + "/v1/load_lora_adapter", t.get("api_key"), "POST", {})
        info["runtime_lora_endpoint"] = "disabled" if s in (404, 405) else f"enabled (HTTP {s})"
        if s not in (404, 405):
            out.append(Finding("vllm.runtime_lora_enabled", "high" if anon_status == 200 else "medium", "config",
                               "Runtime LoRA loading is enabled (VLLM_ALLOW_RUNTIME_LORA_UPDATING): any API client "
                               "can hot-swap adapter weights into the served model", base + "/v1/load_lora_adapter"))

    # --- changes since last check ---------------------------------------------------
    state = cfg.state_path("vllm", f"{_safe_name(t['name'])}.json")
    now = {m.get("id"): {"root": m.get("root"), "parent": m.get("parent")} for m in models}
    if state.exists():
        prev = json.loads(state.read_text())["models"]
        for mid, cur in now.items():
            if mid not in prev:
                kind = "adapter" if cur["parent"] else "model"
                out.append(Finding("vllm.new_served_model", "high" if cur["parent"] else "medium", "integrity",
                                   f"New {kind} '{mid}' is being served since the last check", str(cur["root"])))
            elif prev[mid] != cur:
                out.append(Finding("vllm.served_model_changed", "high", "integrity",
                                   f"'{mid}' now points at different weights/parent than last check",
                                   f"{prev[mid]} -> {cur}"))
        for mid in set(prev) - set(now):
            out.append(Finding("vllm.model_removed", "info", "integrity", f"'{mid}' is no longer served", mid))
    state.write_text(json.dumps({"when": time.strftime("%Y-%m-%d %H:%M:%S"), "models": now}, indent=1))
    return report(out, **info)


# ---- HF-format model directory (what vLLM loads) ----------------------------------
DANGEROUS_PY = re.compile(
    r"\b(os\.system|os\.popen|subprocess\.|pty\.spawn|socket\.socket|eval\s*\(|exec\s*\(|__import__\s*\(|"
    r"compile\s*\(|marshal\.loads|pickle\.loads|ctypes\.|urllib\.request|requests\.(get|post)|http\.client|"
    r"base64\.b64decode|codecs\.decode\([^)]*rot)", re.I)
WEIGHT_PICKLE_EXTS = {".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle"}


def inspect_hf_model_dir(cfg: Config, path: str, scan_weights: bool = True) -> dict:
    root = cfg.check_path(path)
    if not root.is_dir():
        raise NotADirectoryError(f"{root} is not a directory")
    rt = RuntimeMonitor(cfg)
    out: list[Finding] = []
    info: dict = {"path": str(root)}

    def load_json(name):
        p = root / name
        if p.is_file():
            try:
                return json.loads(p.read_text("utf-8"))
            except json.JSONDecodeError as e:
                out.append(Finding("hf.bad_json", "medium", "integrity", f"{name} is not valid JSON", str(e)))
        return None

    conf = load_json("config.json") or {}
    info["architectures"] = conf.get("architectures")
    info["model_type"] = conf.get("model_type")

    # --- remote code ---------------------------------------------------------------
    py_files = sorted(root.rglob("*.py"))
    auto_map = conf.get("auto_map") or (load_json("tokenizer_config.json") or {}).get("auto_map")
    if auto_map or py_files:
        info["remote_code"] = {"auto_map": auto_map, "py_files": [p.name for p in py_files]}
        out.append(Finding("hf.remote_code", "high", "malicious_model",
                           "Model ships custom Python (needs --trust-remote-code); it runs with the server's privileges "
                           "at load time — review every file", ", ".join(p.name for p in py_files) or str(auto_map)))
        for p in py_files:
            src = p.read_text("utf-8", "replace")
            hits = sorted({m.group(0) for m in DANGEROUS_PY.finditer(src)})
            if hits:
                out.append(Finding("hf.remote_code_dangerous", "critical", "malicious_model",
                                   "Remote-code file uses process/network/eval primitives", f"{p.name}: {', '.join(hits[:8])}"))

    # --- chat templates (vLLM applies these to every request) ---------------------------
    tok = load_json("tokenizer_config.json") or {}
    templates: list[tuple[str, str]] = []
    ct = tok.get("chat_template")
    if isinstance(ct, str):
        templates.append(("tokenizer_config.json chat_template", ct))
    elif isinstance(ct, list):
        templates += [(f"tokenizer_config.json chat_template[{x.get('name')}]", x.get("template", "")) for x in ct if isinstance(x, dict)]
    for name in ("chat_template.jinja", "chat_template.json"):
        p = root / name
        if p.is_file():
            txt = p.read_text("utf-8", "replace")
            if name.endswith(".json"):
                try:
                    txt = json.loads(txt).get("chat_template", txt)
                except (json.JSONDecodeError, AttributeError):
                    pass
            templates.append((name, txt))
    info["chat_templates"] = [n for n, _ in templates]
    for n, tpl in templates:
        out.extend(scan_chat_template(rt, tpl, n))

    gen = load_json("generation_config.json") or {}
    for k in ("system_prompt", "default_system_prompt"):
        if isinstance(gen.get(k), str) or isinstance(tok.get(k), str):
            txt = gen.get(k) or tok.get(k)
            for f in rt.scan_text_findings(txt, META):
                f.rule = "hf_system." + f.rule
                out.append(f)

    # --- adapters -----------------------------------------------------------------
    ad = load_json("adapter_config.json")
    if ad:
        info["adapter_base"] = ad.get("base_model_name_or_path")
        out.append(Finding("hf.lora_adapter", "info", "integrity", "Directory is a LoRA adapter",
                           f"base: {ad.get('base_model_name_or_path')}"))

    # --- weights --------------------------------------------------------------------
    weights = sorted(p for p in root.rglob("*") if p.is_file() and
                     (p.suffix == ".safetensors" or p.suffix.lower() in WEIGHT_PICKLE_EXTS))
    info["weight_files"] = len(weights)
    if any(p.suffix.lower() in WEIGHT_PICKLE_EXTS for p in weights):
        out.append(Finding("hf.pickle_weights", "low", "integrity",
                           "Pickle-format weights present; vLLM prefers safetensors — pickles can run code on load",
                           ", ".join(p.name for p in weights if p.suffix.lower() in WEIGHT_PICKLE_EXTS)[:200]))
    idx = load_json("model.safetensors.index.json")
    if idx:
        listed = set((idx.get("weight_map") or {}).values())
        present = {p.name for p in weights if p.suffix == ".safetensors"}
        for miss in sorted(listed - present):
            out.append(Finding("hf.shard_missing", "high", "integrity", "Shard listed in index is missing", miss))
        for extra in sorted(present - listed):
            out.append(Finding("hf.unlisted_shard", "medium", "integrity",
                               "safetensors file not referenced by the index (unexpected extra weights)", extra))
    if scan_weights:
        for p in weights:
            r = inspect_model_file(cfg, str(p), compute_hash=False)
            for f in r["findings"]:
                if f["rule"] == "format.pickle":
                    continue
                out.append(Finding(f["rule"], f["severity"], f["category"], f["message"], f"{p.name}: {f['evidence']}"))
    return report(out, model=info)


# ---- Hugging Face cache verification ---------------------------------------------
def default_hf_cache() -> Path:
    if os.environ.get("HF_HUB_CACHE"):
        return Path(os.environ["HF_HUB_CACHE"]).expanduser()
    if os.environ.get("HF_HOME"):
        return Path(os.environ["HF_HOME"]).expanduser() / "hub"
    return Path.home() / ".cache" / "huggingface" / "hub"


def _git_blob_sha1(p: Path) -> str:
    h = hashlib.sha1()
    h.update(b"blob %d\0" % p.stat().st_size)
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256(p: Path) -> str:
    from .integrity import sha256_file
    return sha256_file(p)


def verify_hf_cache(cfg: Config, cache_dir: str | None = None, repo: str | None = None,
                    hash_large: bool = True, inspect: bool = True) -> dict:
    """Blobs in the HF cache are content-addressed: LFS files by SHA-256, small files by
    git blob SHA-1. Any edit on disk breaks the match."""
    root = cfg.check_path(cache_dir or default_hf_cache())
    repos = sorted(p for p in root.glob("models--*") if p.is_dir())
    if repo:
        want = "models--" + repo.replace("/", "--")
        repos = [p for p in repos if p.name == want]
        if not repos:
            raise FileNotFoundError(f"{repo} not found in {root}")
    out: list[Finding] = []
    checked = 0
    summary = []
    for rdir in repos:
        name = rdir.name[len("models--"):].replace("--", "/")
        blobs = rdir / "blobs"
        n = 0
        for b in sorted(blobs.iterdir()) if blobs.is_dir() else []:
            if not b.is_file() or b.name.endswith(".incomplete"):
                continue
            if len(b.name) == 64:
                if not hash_large and b.stat().st_size > 256 * 1024 * 1024:
                    continue
                ok = _sha256(b) == b.name
            elif len(b.name) == 40:
                ok = _git_blob_sha1(b) == b.name
            else:
                continue
            n += 1
            if not ok:
                out.append(Finding("hf_cache.blob_tampered", "critical", "integrity",
                                   "Cached file content no longer matches its content hash — modified on disk",
                                   f"{name}: blobs/{b.name}", {"repo": name}))
        # files in snapshots that are NOT symlinks into blobs = dropped in by hand
        blobs_real = blobs.resolve()
        for snap in (rdir / "snapshots").glob("*") if (rdir / "snapshots").is_dir() else []:
            files = list(snap.rglob("*"))
            # On Windows without symlink rights the hub client stores plain copies, so a plain file is only
            # suspicious there when the snapshot otherwise uses links. Elsewhere snapshots are always links.
            uses_links = os.name != "nt" or any(f.is_symlink() for f in files)
            for f in files:
                if f.is_symlink():
                    if blobs_real not in f.resolve().parents:
                        out.append(Finding("hf_cache.link_outside_blobs", "high", "integrity",
                                           "Snapshot file links outside the repo's blob store",
                                           f"{name}: {f.relative_to(rdir)} -> {f.resolve()}", {"repo": name}))
                elif f.is_file() and uses_links:
                    out.append(Finding("hf_cache.untracked_file", "high", "integrity",
                                       "File in snapshot is not a link to a cached blob (added outside the hub client)",
                                       f"{name}: {f.relative_to(rdir)}", {"repo": name}))
            if inspect:
                r = inspect_hf_model_dir(cfg, str(snap), scan_weights=True)
                for f in r["findings"]:
                    out.append(Finding(f["rule"], f["severity"], f["category"], f["message"],
                                       f"{name}@{snap.name[:8]}: {f['evidence']}"))
        checked += n
        summary.append({"repo": name, "blobs_verified": n})
    return report(out, cache_dir=str(root), repos=summary, blobs_verified=checked)
