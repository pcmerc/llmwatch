"""llmwatch watching itself.

llmwatch is a high-value target: whoever can edit its code or config can blind
it. On first run it records SHA-256 hashes of its own package files and its
config (trust on first use). Every server start, and verify_self, compares
against that baseline. After a deliberate upgrade or config edit, accept the new
state from a shell on the host:  python -m llmwatch self-accept
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import time
from pathlib import Path

from .findings import Finding, report

PKG = Path(__file__).resolve().parent
EXTS = {".py", ".json", ".jsonl", ".html", ".js", ".css"}


def _hash(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def snapshot(cfg) -> dict:
    files = {str(p.relative_to(PKG)): _hash(p) for p in sorted(PKG.rglob("*"))
             if p.is_file() and p.suffix in EXTS and "__pycache__" not in p.parts}
    conf = {str(cfg.path): _hash(cfg.path)} if cfg.path and Path(cfg.path).exists() else {}
    return {"created": time.strftime("%Y-%m-%d %H:%M:%S"), "package": str(PKG), "files": files, "config": conf}


def accept(cfg) -> dict:
    snap = snapshot(cfg)
    p = cfg.state_path("self-baseline.json")
    p.write_text(json.dumps(snap, indent=1))
    os.chmod(p, 0o600)
    return {"accepted": True, "files": len(snap["files"]), "config": list(snap["config"])}


def permission_findings(cfg) -> list[Finding]:
    out = []
    if os.name != "posix":
        return out
    sd = cfg.state_dir
    try:
        if stat.S_IMODE(sd.stat().st_mode) & 0o077:
            out.append(Finding("self.state_dir_permissions", "medium", "self",
                               "State directory is readable by other users (chmod 700 it)", str(sd)))
    except OSError:
        pass
    if cfg.path and Path(cfg.path).exists():
        mode = stat.S_IMODE(Path(cfg.path).stat().st_mode)
        if mode & 0o004:
            out.append(Finding("self.config_world_readable", "high" if _has_secrets(cfg) else "low", "self",
                               "Config file is world-readable" + (" and contains secrets" if _has_secrets(cfg) else ""),
                               str(cfg.path)))
    return out


def _has_secrets(cfg) -> bool:
    s = cfg["server"]
    plain = [t.get("token", "") for t in s.get("tokens") or [] if not str(t.get("token", "")).startswith("sha256:")]
    return bool(s.get("http_token") or any(plain) or cfg["history"]["mysql"].get("password"))


def verify(cfg) -> dict:
    p = cfg.state_path("self-baseline.json")
    out: list[Finding] = []
    if not p.exists():
        accept(cfg)
        return report(permission_findings(cfg), baseline="created (trust on first use)")
    base = json.loads(p.read_text())
    now = snapshot(cfg)
    if base.get("package") != now["package"]:
        out.append(Finding("self.package_moved", "medium", "self", "llmwatch is running from a different location "
                           "than when its baseline was taken", f"{base.get('package')} -> {now['package']}"))
    changed = [f for f, h in now["files"].items() if f in base["files"] and base["files"][f] != h]
    added = sorted(set(now["files"]) - set(base["files"]))
    removed = sorted(set(base["files"]) - set(now["files"]))
    if changed or added or removed:
        out.append(Finding("self.code_changed", "high", "self",
                           "llmwatch's own code changed since its baseline — expected after an upgrade "
                           "(then run `python -m llmwatch self-accept`), otherwise investigate",
                           ", ".join((changed + added + removed)[:10]),
                           {"changed": changed, "added": added, "removed": removed}))
    for path, h in now["config"].items():
        if base["config"].get(path) not in (None, h):
            out.append(Finding("self.config_changed", "medium", "self",
                               "llmwatch config changed since the accepted baseline (run self-accept if intended)", path))
    out += permission_findings(cfg)
    return report(out, baseline=base["created"], files=len(now["files"]))


def verify_self_on_start(app) -> None:
    try:
        r = verify(app.cfg)
        if r["findings"]:
            app.alerter.emit("verify_self", r, {"when": "startup"})
    except Exception as e:  # never stop the server over this
        print(f"[llmwatch] self-check failed: {e}", file=sys.stderr)
