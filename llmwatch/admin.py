"""Admin page served by llmwatch's HTTP transport at /admin.

Security:
  * login with an admin-role token -> random session cookie (HttpOnly,
    SameSite=Strict, Path=/admin, 8 h; Secure when behind HTTPS or admin.secure_cookie)
  * failed logins rate-limited per client IP. Behind a reverse proxy, list it in
    server.trusted_proxies: only then is X-Forwarded-For used for the client IP
    and X-Forwarded-Host for the same-origin check (otherwise every visitor
    would share the proxy's IP and one attacker could lock everyone out)
  * every state-changing call needs the per-session CSRF token header and a
    same-origin Origin header
  * strict CSP (no inline script/style); the page renders everything with
    textContent — alert text is attacker-controlled
  * viewing never emits alerts or triggers retests (quiet tool calls)
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import secrets
import threading
import time
from importlib import resources
from urllib.parse import parse_qs, urlparse

SESSION_S = 8 * 3600
COOKIE = "lw_session"
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


def parse_networks(entries) -> tuple[list, list[str]]:
    nets, problems = [], []
    for e in entries:
        try:
            nets.append(ipaddress.ip_network(str(e).strip(), strict=False))
        except ValueError:
            problems.append(f"server.trusted_proxies: {e!r} is not an IP address or CIDR")
    return nets, problems


class Admin:
    def __init__(self, app, auth):
        self.app = app
        self.auth = auth
        a = app.cfg.get("admin") or {}
        self.enabled = a.get("enabled", True)
        self.secure_cookie = a.get("secure_cookie")
        self.trusted_proxies, self.problems = parse_networks((app.cfg.get("server") or {}).get("trusted_proxies") or [])
        self.sessions: dict[str, dict] = {}
        self.fails: dict[str, list[float]] = {}
        self.lock = threading.Lock()

    # -- client identity behind proxies ----------------------------------------------------
    def _trusted(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip.split("%", 1)[0])
        except ValueError:
            return False
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        return any(a in n for n in self.trusted_proxies)

    def from_proxy(self, handler) -> bool:
        return self._trusted(handler.client_address[0])

    def client_ip(self, handler) -> str:
        """The peer address, or — when the peer is a trusted proxy — the right-most
        X-Forwarded-For entry that isn't itself a trusted proxy. Entries left of that
        are client-supplied and ignored."""
        peer = handler.client_address[0]
        if not self._trusted(peer):
            return peer
        hops = [h.strip() for v in handler.headers.get_all("X-Forwarded-For") or [] for h in v.split(",")]
        for h in reversed([h for h in hops if h]):
            try:
                ipaddress.ip_address(h.split("%", 1)[0])
            except ValueError:
                return peer      # malformed chain: don't guess
            if not self._trusted(h):
                return h
        return peer

    # -- static ------------------------------------------------------------------------
    @staticmethod
    def static(name: str) -> bytes:
        return resources.files("llmwatch.admin_static").joinpath(name).read_bytes()

    # -- sessions ------------------------------------------------------------------------
    def session(self, handler) -> dict | None:
        cookie = handler.headers.get("Cookie", "")
        sid = next((c.split("=", 1)[1] for c in (x.strip() for x in cookie.split(";")) if c.startswith(COOKIE + "=")), None)
        if not sid:
            return None
        with self.lock:
            s = self.sessions.get(sid)
            if not s or s["exp"] < time.time():
                self.sessions.pop(sid, None)
                return None
            return {**s, "sid": sid}

    def _rate_limited(self, ip: str) -> bool:
        now = time.time()
        with self.lock:
            recent = [t for t in self.fails.get(ip, []) if now - t < 300]
            self.fails[ip] = recent
            return len(recent) >= 5

    def login(self, handler, body: bytes):
        ip = self.client_ip(handler)
        if self._rate_limited(ip):
            return self._send(handler, 429, b"Too many attempts; wait 5 minutes.", "text/plain")
        tok = (parse_qs(body.decode("utf-8", "replace")).get("token") or [""])[0]
        who = self.auth.identify(tok.strip())
        if not who or not who.is_admin:
            with self.lock:
                self.fails.setdefault(ip, []).append(time.time())
            return self._redirect(handler, "/admin?failed=1")
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        with self.lock:
            now = time.time()
            self.sessions = {k: v for k, v in self.sessions.items() if v["exp"] > now}
            self.sessions[sid] = {"exp": now + SESSION_S, "csrf": csrf, "who": who.name}
        # X-Forwarded-Proto is honored from anyone: a forged "https" can only add the Secure flag
        secure = self.secure_cookie if self.secure_cookie is not None else \
            handler.headers.get("X-Forwarded-Proto", "").lower() == "https"
        cookie = f"{COOKIE}={sid}; HttpOnly; SameSite=Strict; Path=/admin; Max-Age={SESSION_S}" + ("; Secure" if secure else "")
        self._redirect(handler, "/admin", {"Set-Cookie": cookie})

    def logout(self, handler):
        s = self.session(handler)
        if s and self._csrf_ok(handler, s):
            with self.lock:
                self.sessions.pop(s["sid"], None)
        self._redirect(handler, "/admin", {"Set-Cookie": f"{COOKIE}=; Max-Age=0; Path=/admin; HttpOnly; SameSite=Strict"})

    def _csrf_ok(self, handler, s) -> bool:
        origin = handler.headers.get("Origin")
        host = handler.headers.get("Host", "")
        if self.from_proxy(handler):
            host = (handler.headers.get("X-Forwarded-Host") or "").split(",")[0].strip() or host
        if origin and urlparse(origin).netloc != host:
            return False
        return hmac.compare_digest((handler.headers.get("X-LW-CSRF") or "").encode(), s["csrf"].encode())

    # -- HTTP plumbing ---------------------------------------------------------------------
    @staticmethod
    def _send(handler, code: int, body: bytes, ctype: str, extra: dict | None = None):
        handler.send_response(code)
        for k, v in {**HEADERS, **(extra or {})}.items():
            handler.send_header(k, v)
        handler.send_header("Content-Type", ctype)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _redirect(self, handler, to: str, extra: dict | None = None):
        handler.send_response(303)
        for k, v in {**HEADERS, "Location": to, **(extra or {})}.items():
            handler.send_header(k, v)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    def _json(self, handler, obj, code=200):
        self._send(handler, code, json.dumps(obj, default=str, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    # -- routes --------------------------------------------------------------------------------
    def get(self, handler, path: str, query: dict):
        if not self.enabled:
            return self._send(handler, 404, b"not found", "text/plain")
        if path in ("/admin/app.js", "/admin/app.css", "/admin/theme.js"):
            return self._send(handler, 200, self.static(path.rsplit("/", 1)[1]),
                              "text/javascript" if path.endswith(".js") else "text/css")
        s = self.session(handler)
        if path in ("/admin", "/admin/"):
            return self._send(handler, 200, self.static("index.html" if s else "login.html"), "text/html; charset=utf-8")
        if not s:
            return self._json(handler, {"error": "not logged in"}, 401)
        if path == "/admin/api/session":
            return self._json(handler, {"csrf": s["csrf"], "expires": int(s["exp"])})
        if path.startswith("/admin/api/"):
            view = path[len("/admin/api/"):]
            try:
                return self._json(handler, self.view(view, query))
            except (KeyError, ValueError, FileNotFoundError) as e:
                return self._json(handler, {"error": str(e)}, 400)
        self._send(handler, 404, b"not found", "text/plain")

    def post(self, handler, path: str, body: bytes):
        if not self.enabled:
            return self._send(handler, 404, b"not found", "text/plain")
        if path == "/admin/login":
            return self.login(handler, body)
        s = self.session(handler)
        if not s:
            return self._json(handler, {"error": "not logged in"}, 401)
        if not self._csrf_ok(handler, s):
            return self._json(handler, {"error": "bad CSRF token or origin"}, 403)
        if path == "/admin/logout":
            return self.logout(handler)
        if path == "/admin/api/action":
            try:
                a = json.loads(body or b"{}")
                return self._json(handler, self.action(a))
            except (KeyError, ValueError, json.JSONDecodeError) as e:
                return self._json(handler, {"error": str(e)}, 400)
        self._send(handler, 404, b"not found", "text/plain")

    # -- data ------------------------------------------------------------------------------------
    def q(self, tool: str, args: dict | None = None):
        return self.app.call(tool, args or {}, quiet=True)

    def view(self, name: str, query: dict):
        arg = lambda k, d=None: (query.get(k) or [d])[0]  # noqa: E731
        if name == "overview":
            alerts = self.q("recent_alerts", {"limit": 500, "min_severity": "low"})["alerts"]
            day_ago = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - 86400))
            counts: dict[str, int] = {}
            for a in alerts:
                if a.get("ts", "") >= day_ago:
                    counts[a.get("verdict", "info")] = counts.get(a.get("verdict", "info"), 0) + 1
            log = self.q("verify_alert_log")
            eg = self.q("egress_status")
            return {"alerts_24h": counts,
                    "paused_bots": len(self.q("list_paused_bots")["paused"]),
                    "held_messages": len(self.q("list_holds")["holds"]),
                    "spreading": len(self.q("propagation_summary", {"hours": 24})["spreading"]),
                    "silent_agents": sum(1 for f in eg["findings"] if f["rule"] in ("egress.agent_silent", "egress.agent_missing")),
                    "log_ok": log["verdict"] in ("none", "info"), "log_entries": log["entries"],
                    "recent": alerts[:8]}
        if name == "alerts":
            return self.q("recent_alerts", {"limit": int(arg("limit", 200)), "min_severity": arg("min_severity", "low"),
                                            **({"detector": arg("detector")} if arg("detector") else {})})
        if name == "propagation":
            return self.q("propagation_summary", {"hours": float(arg("hours", 24))})
        if name == "trace":
            return self.q("trace_injection", {"message_id": arg("message_id", "")})
        if name == "bots":
            return {"anomalies": self.q("check_bot_anomalies"), "paused": self.q("list_paused_bots")["paused"]}
        if name == "holds":
            return self.q("list_holds", {"status": arg("status", "held")})
        if name == "retests":
            return self.q("retest_status", {"limit": 50})
        if name == "egress":
            return self.q("egress_status")
        if name == "rules":
            return {"report": self.q("rule_report", {"days": float(arg("days", 30))}),
                    "suppressions": self.q("list_suppressions")["suppressions"]}
        if name == "integrity":
            return {"log": self.q("verify_alert_log"), "canaries": self.q("list_canaries")["canaries"]}
        raise KeyError(f"unknown view {name!r}")

    def action(self, a: dict):
        kind = a.get("action")
        if kind in ("release_hold", "drop_hold"):
            return self.q("release_hold", {"message_id": str(a["message_id"]),
                                           "decision": "release" if kind == "release_hold" else "drop"})
        if kind == "resume_bot":
            return self.q("resume_bot", {"bot": str(a["bot"])})
        if kind in ("mark_fp", "mark_tp"):
            return self.q("mark_alert", {"seq": int(a["seq"]), "verdict": kind[-2:], "note": str(a.get("note", ""))[:300],
                                         "suppress_days": float(a.get("suppress_days") or 0),
                                         "scope": a.get("scope", "subject")})
        if kind == "remove_suppression":
            return self.q("remove_suppression", {"id": int(a["id"])})
        if kind == "send_digest":
            return self.q("send_digest", {"force": True})
        raise ValueError(f"unknown action {kind!r}")
