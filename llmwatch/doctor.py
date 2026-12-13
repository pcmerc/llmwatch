"""`doctor`: check the real deployment, not the tests.

Each check returns ok / warn / fail with a one-line detail. Fails become medium
or high findings so a scheduled `doctor` raises alerts; warns are low.
"""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import time
import urllib.request
from pathlib import Path

from .auth import Authenticator
from .findings import Finding, report

PLACEHOLDERS = ("OLLAMA-HOST", "VLLM-HOST", "TGW-HOST", "SYSLOG-HOST", "LLMWATCH-HOST", "CHANGE-ME", "GENERATE",
                "SAME-AS", "REPLACE-ME")


def _walk(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _walk(v, f"{path}.{k}" if path else k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, f"{path}[{i}]")
    else:
        yield path, o


def _probe(t: dict, timeout: float = 5) -> tuple[bool, str, list[str]]:
    base = t["base_url"].rstrip("/")
    if t["kind"] == "ollama":
        url = base + "/api/tags"
    else:
        url = (base if base.endswith("/v1") else base + "/v1") + "/models"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {t['api_key']}"} if t.get("api_key") else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read())
        names = [m.get("name") or m.get("model") for m in d.get("models", [])] if t["kind"] == "ollama" \
            else [m.get("id") for m in d.get("data", [])]
        return True, f"reachable ({len(names)} models)", [n for n in names if n]
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"[:160], []


class Doctor:
    def __init__(self, app):
        self.app = app
        self.cfg = app.cfg
        self.checks: list[dict] = []

    def add(self, name: str, status: str, detail: str = "", severity: str | None = None):
        self.checks.append({"check": name, "status": status, "detail": detail,
                            "severity": severity or {"fail": "medium", "warn": "low"}.get(status)})

    def run(self, probe_network: bool = True) -> dict:
        c = self.cfg
        # ---- config ------------------------------------------------------------------
        ph = [p for p, v in _walk(c.data) if isinstance(v, str) and any(x in v.upper() for x in PLACEHOLDERS)]
        self.add("config placeholders", "fail" if ph else "ok", ", ".join(ph[:8]) or "none left", "high" if ph else None)
        auth = self.app.auth or Authenticator(c)
        roles = auth.roles()
        if auth.problems:
            self.add("tokens", "fail", "; ".join(auth.problems), "high")
        elif not auth.configured:
            self.add("tokens", "warn", "no HTTP tokens configured (HTTP transport and admin page unavailable)")
        elif roles <= {"admin"}:
            self.add("tokens", "warn", "only admin-role tokens: give the lounge, agents and cron scoped tokens "
                                       "(python -m llmwatch token new --role lounge|agent|checks)")
        else:
            self.add("tokens", "ok", "roles: " + ", ".join(sorted(roles)))
        plain = [t.get("name") for t in c["server"].get("tokens") or [] if not str(t.get("token", "")).startswith("sha256:")]
        if plain:
            self.add("tokens stored hashed", "warn", "plain-text tokens in config: " + ", ".join(map(str, plain)))
        host = c["server"].get("http_host", "127.0.0.1")
        self.add("http bind", "warn" if host in ("0.0.0.0", "::") else "ok",
                 f"{host} — bind to localhost/LAN and put HTTPS in front" if host in ("0.0.0.0", "::") else host)
        from .admin import parse_networks
        tp = c["server"].get("trusted_proxies") or []
        bad_tp = parse_networks(tp)[1]
        if bad_tp:
            self.add("trusted proxies", "fail", "; ".join(bad_tp), "medium")
        elif tp:
            self.add("trusted proxies", "ok", ", ".join(map(str, tp)))
        else:
            self.add("trusted proxies", "ok", "none (behind a reverse proxy, list it so login rate limits are per client)")
        missing_roots = [r for r in c.get("allowed_roots") or [] if not Path(r).expanduser().exists()]
        self.add("allowed_roots", "warn" if missing_roots else "ok",
                 ("missing: " + ", ".join(missing_roots)) if missing_roots else f"{len(c.get('allowed_roots') or [])} roots")

        # ---- self ---------------------------------------------------------------------
        from . import selfcheck
        sv = selfcheck.verify(c)
        bad = [f for f in sv["findings"] if f["severity"] in ("medium", "high", "critical")]
        self.add("self integrity", "fail" if bad else "ok", "; ".join(f["message"][:90] for f in bad) or sv["baseline"],
                 "high" if any(f["severity"] in ("high", "critical") for f in bad) else None)
        lv = self.app.alerter.verify()
        broken = [f["rule"] for f in lv["findings"] if f["severity"] in ("high", "critical")]
        self.add("alert log chain", "fail" if broken else "ok", ", ".join(broken) or f"{lv['entries']} entries",
                 "high" if broken else None)

        # ---- targets & guard ------------------------------------------------------------
        targets = c["targets"] or {}
        if not targets:
            self.add("targets", "warn", "no model endpoints configured (behavior tests and retests can't run)")
        for name, t in targets.items():
            if not probe_network:
                break
            ok, det, names = _probe({**t, "kind": t.get("kind", "openai")})
            want = t.get("model")
            if ok and want and names and not any(want == n or want == n.split(":")[0] or f"{want}:latest" == n for n in names):
                self.add(f"target {name}", "warn", f"reachable, but model {want!r} not served")
            else:
                self.add(f"target {name}", "ok" if ok else "fail", det)
        g = c.get("guard") or {}
        if not g.get("enabled"):
            self.add("guard model", "warn", "disabled — reworded/non-pattern attacks rely on it")
        elif not g.get("models"):
            self.add("guard model", "fail", "enabled but no models listed")
        elif probe_network:
            for m in g["models"]:
                tgt = m["target"] if isinstance(m["target"], dict) else targets.get(m["target"])
                if not tgt:
                    self.add(f"guard {m['target']}", "fail", "target not defined")
                    continue
                ok, det, _ = _probe({**tgt, "kind": tgt.get("kind", "openai")})
                self.add(f"guard {m['target'] if isinstance(m['target'], str) else 'inline'}", "ok" if ok else "fail", det)

        # ---- OCR -----------------------------------------------------------------------
        tess = self.app.images.tesseract
        if not tess:
            self.add("ocr", "warn", "Tesseract not installed: text inside images isn't checked")
        else:
            try:
                out = subprocess.run([tess, "--list-langs"], capture_output=True, text=True, timeout=10).stdout
                have = set(out.split()[1:]) if out else set()
                want = set(self.app.images.langs.split("+"))
                miss = sorted(want - have)
                self.add("ocr", "fail" if miss else "ok", ("missing languages: " + "+".join(miss)) if miss
                         else f"tesseract with {'+'.join(sorted(want))}")
            except Exception as e:
                self.add("ocr", "fail", f"tesseract failed: {e}"[:160])
        try:
            import PIL  # noqa: F401
        except ImportError:
            self.add("pillow", "warn", "Pillow not installed: hidden-text and EXIF checks skipped")

        # ---- alert delivery ---------------------------------------------------------------
        a = c["alerts"]
        sl = a.get("syslog") or {}
        if not sl.get("host"):
            self.add("syslog", "warn", "no off-host copy of alerts")
        elif probe_network and sl.get("protocol", "udp") in ("tcp", "tls"):
            port = int(sl.get("port") or (6514 if sl.get("protocol") == "tls" else 514))
            try:
                s = socket.create_connection((sl["host"], port), timeout=5)
                if sl.get("protocol") == "tls":
                    s = ssl.create_default_context(cafile=sl.get("ca_file")).wrap_socket(s, server_hostname=sl["host"])
                s.close()
                self.add("syslog", "ok", f"{sl['protocol']}://{sl['host']}:{port} connects")
            except Exception as e:
                self.add("syslog", "fail", f"{sl.get('protocol')}://{sl['host']}:{port}: {e}"[:160], "high")
        elif probe_network:
            try:
                socket.getaddrinfo(sl["host"], None)
                self.add("syslog", "ok", f"udp://{sl['host']} resolves (UDP delivery can't be confirmed; prefer tcp/tls)")
            except OSError as e:
                self.add("syslog", "fail", f"{sl['host']}: {e}", "high")
        self.add("webhook", "ok" if a.get("webhook_url") else "warn",
                 "configured" if a.get("webhook_url") else "no webhook: high alerts won't notify anyone")

        # ---- egress agents ------------------------------------------------------------------
        es = self.app.egress.status()
        silent = [f["detail"].get("host") for f in es["findings"]]
        exp = (c.get("egress") or {}).get("expected_hosts") or []
        if silent:
            self.add("egress agents", "fail", "silent/missing: " + ", ".join(map(str, silent)), "high")
        elif not exp and not es["hosts"]:
            self.add("egress agents", "warn", "no agents reporting and none expected")
        else:
            self.add("egress agents", "ok", f"{len(es['hosts'])} reporting")

        # ---- history DB -----------------------------------------------------------------------
        m = c["history"]["mysql"]
        if m.get("user") and m.get("database") and probe_network:
            try:
                from .audit import _rows_from_mysql
                _rows_from_mysql(c, 1)
                self.add("mysql history", "ok", f"{m['host']}/{m['database']}")
            except Exception as e:
                self.add("mysql history", "fail", f"{type(e).__name__}: {e}"[:160])

        # ---- drills & retention ---------------------------------------------------------------
        with self.app.store.conn() as con:
            row = con.execute("SELECT v FROM meta WHERE k = 'last_drill'").fetchone()
            prune = con.execute("SELECT v FROM meta WHERE k = 'last_prune'").fetchone()
        if not row:
            self.add("fire drill", "warn", "never run (python -m llmwatch call fire_drill '{}')")
        else:
            d = json.loads(row["v"])
            age_h = (time.time() - d["ts"]) / 3600
            if not d["ok"]:
                self.add("fire drill", "fail", f"last drill {d['id']} FAILED ({age_h:.0f} h ago)", "high")
            else:
                self.add("fire drill", "warn" if age_h > 48 else "ok", f"last passed {age_h:.0f} h ago ({d['mode']})")
        self.add("retention", "ok" if prune else "warn",
                 f"last prune {time.strftime('%Y-%m-%d %H:%M', time.localtime(float(json.loads(prune['v'])['ts'])))}"
                 if prune else "never pruned yet (runs daily in the server; or python -m llmwatch prune)")
        enabled = [k for k, v in (c.get("responses") or {}).items() if (v or {}).get("enabled")]
        self.add("responses", "ok", ("enabled: " + ", ".join(enabled)) if enabled else "log + alert only")

        fs = [Finding(f"doctor.{x['check'].replace(' ', '_')}", x["severity"], "deployment", f"{x['check']}: {x['detail']}")
              for x in self.checks if x["status"] in ("warn", "fail")]
        summary = {s: sum(x["status"] == s for x in self.checks) for s in ("ok", "warn", "fail")}
        return report(fs, summary=summary, checks=self.checks)


def tesseract_available() -> bool:
    return bool(shutil.which("tesseract"))
