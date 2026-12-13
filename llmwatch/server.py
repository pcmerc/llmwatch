"""Dependency-free MCP server (JSON-RPC 2.0) with two transports:

  stdio : python -m llmwatch.server            (for MCP clients that spawn servers)
  http  : python -m llmwatch.server --http     (Streamable-HTTP-compatible POST /mcp,
                                                JSON responses, bearer-token auth)
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import __version__
from .auth import ADMIN_LOCAL, Authenticator, Principal
from .config import Config
from .tools import LLMWatch

MAX_BODY = 10 * 1024 * 1024       # /mcp and /gateway request bodies
MAX_ADMIN_BODY = 64 * 1024         # /admin form and action bodies
SUPPORTED_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
INSTRUCTIONS = (
    "llmwatch detects compromised LLM deployments. Call scan_message on content before a model reads it "
    "(direction=inbound) and on its replies (outbound); call scan_tool_call before executing a model's tool call. "
    "Integrity, behavior and audit tools are for scheduled checks. Results are advisory: llmwatch logs and alerts, "
    "it never blocks."
)


DEFAULT_MAX_BATCH = 100


class MCPHandler:
    def __init__(self, app: LLMWatch):
        self.app = app
        self.max_batch = int((app.cfg.get("server") or {}).get("max_batch") or DEFAULT_MAX_BATCH)

    def handle(self, msg, principal: Principal = ADMIN_LOCAL):
        """Return a response dict, a list (batch), or None for notifications."""
        if isinstance(msg, list):
            # JSON-RPC 2.0: an empty batch is invalid; batch members are never batches themselves.
            if not msg:
                return _err(None, -32600, "Invalid Request: empty batch")
            if len(msg) > self.max_batch:
                return _err(None, -32600, f"Invalid Request: batch larger than {self.max_batch}")
            res = [_err(None, -32600, "Invalid Request") if isinstance(m, list) else self.handle(m, principal)
                   for m in msg]
            res = [r for r in res if r is not None]
            return res or None
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _err(None, -32600, "Invalid Request")
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if method is None:          # a response from the client; we never send requests
            return None
        is_notif = "id" not in msg
        try:
            result = self._dispatch(method, params, principal)
        except _RPCError as e:
            return None if is_notif else _err(mid, e.code, e.message)
        except Exception as e:  # pragma: no cover
            traceback.print_exc(file=sys.stderr)
            return None if is_notif else _err(mid, -32603, f"Internal error: {e}")
        return None if is_notif else {"jsonrpc": "2.0", "id": mid, "result": result}

    def _dispatch(self, method: str, params: dict, principal: Principal = ADMIN_LOCAL):
        if method == "initialize":
            req = params.get("protocolVersion")
            return {
                "protocolVersion": req if req in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "llmwatch", "version": __version__},
                "instructions": INSTRUCTIONS,
            }
        if method.startswith("notifications/"):
            return {}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": [t for t in self.app.list() if principal.may_call(t["name"])]}
        if method == "tools/call":
            name = params.get("name")
            if name not in self.app.tools or not principal.may_call(name):
                # same answer for "doesn't exist" and "not allowed": don't reveal other roles' tools
                raise _RPCError(-32602, f"Unknown tool: {name}")
            args = dict(params.get("arguments") or {})
            if principal.host and "host" in self.app.tools[name]["inputSchema"].get("properties", {}):
                if args.get("host") not in (None, principal.host):
                    return {"content": [{"type": "text", "text": f"PermissionError: token is bound to host "
                                                                 f"{principal.host!r}"}], "isError": True}
                args["host"] = principal.host
            try:
                res = self.app.call(name, args)
                return {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=1)}],
                        "structuredContent": res, "isError": False}
            except (PermissionError, FileNotFoundError, ValueError, KeyError, RuntimeError, OSError, TypeError) as e:
                return {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}], "isError": True}
        if method in ("resources/list", "prompts/list"):
            return {method.split("/")[0]: []}
        raise _RPCError(-32601, f"Method not found: {method}")


class _RPCError(Exception):
    def __init__(self, code, message):
        self.code, self.message = code, message


def _err(mid, code, message):
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


# ---- stdio ---------------------------------------------------------------------
def serve_stdio(handler: MCPHandler, principal: Principal = ADMIN_LOCAL):
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            resp = _err(None, -32700, "Parse error")
        else:
            resp = handler.handle(msg, principal)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


# ---- http ----------------------------------------------------------------------
def make_http_server(handler: MCPHandler, cfg: Config) -> ThreadingHTTPServer:
    scfg = cfg["server"]
    auth = Authenticator(cfg)
    for p in auth.problems:
        print(f"[llmwatch] token config: {p}", file=sys.stderr)
    if not auth.configured:
        raise SystemExit("HTTP transport needs at least one token: server.tokens (scoped) or server.http_token "
                         "(24+ random chars). Create one with: python -m llmwatch token new --role admin")
    host, port = scfg.get("http_host", "127.0.0.1"), int(scfg.get("http_port", 8765))
    allowed_origins = set(scfg.get("allowed_origins") or [])
    from .admin import Admin
    admin = Admin(handler.app, auth)
    for p in admin.problems:
        print(f"[llmwatch] {p} (ignored)", file=sys.stderr)
    handler.app.auth = auth

    class H(BaseHTTPRequestHandler):
        server_version = "llmwatch"

        def log_message(self, fmt, *a):
            print(f"[llmwatch-http] {self.address_string()} {fmt % a}", file=sys.stderr)

        def _send(self, code, body=None):
            data = b"" if body is None else json.dumps(body).encode()
            self.send_response(code)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self, limit: int):
            """Read the request body. Returns bytes, or None after sending 400/413."""
            raw = (self.headers.get("Content-Length") or "").strip()
            if not raw:
                return b""
            # ASCII digits only: rejects negatives (read-until-EOF), "+5", "1_0", and non-ASCII digits
            if not (raw.isascii() and raw.isdigit()):
                self.close_connection = True
                self._send(400, {"error": "bad Content-Length"})
                return None
            n = int(raw)
            if n > limit:
                self.close_connection = True
                self._send(413, {"error": "too large"})
                return None
            return self.rfile.read(n) if n else b""

        def _principal(self):
            p = auth.from_header(self.headers.get("Authorization"))
            origin = self.headers.get("Origin")
            if p and origin:  # DNS-rebinding protection
                o = urlparse(origin).hostname or ""
                if not (origin in allowed_origins or o in ("localhost", "127.0.0.1", "::1")):
                    return None
            return p

        def _gateway(self, method):
            path = urlparse(self.path).path
            parts = path.strip("/").split("/")
            if len(parts) != 3 or parts[2] != "mcp":
                return self._send(404, {"error": "not found"})
            p = self._principal()
            if p is None or p.role not in ("gateway", "admin"):
                return self._send(401, {"error": "unauthorized"})
            body = self._body(MAX_BODY)
            if body is None:
                return
            from .gateway import proxy_http
            try:
                code, hdrs, raw = proxy_http(handler.app, parts[1], method, body,
                                             {k.lower(): v for k, v in self.headers.items()})
            except KeyError as e:
                return self._send(404, {"error": str(e)})
            except Exception as e:
                return self._send(502, {"error": f"upstream: {type(e).__name__}: {e}"[:300]})
            self.send_response(code)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            path = urlparse(self.path).path
            if path.startswith("/gateway/"):
                return self._gateway("POST")
            if path.startswith("/admin"):
                body = self._body(MAX_ADMIN_BODY)
                if body is None:
                    return
                return admin.post(self, path, body)
            if path != "/mcp":
                return self._send(404, {"error": "not found"})
            principal = self._principal()
            if principal is None:
                return self._send(401, {"error": "unauthorized"})
            if principal.role in ("metrics",):
                return self._send(403, {"error": f"role {principal.role!r} cannot use /mcp"})
            body = self._body(MAX_BODY)
            if body is None:
                return
            try:
                msg = json.loads(body)
            except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
                return self._send(400, _err(None, -32700, "Parse error"))
            resp = handler.handle(msg, principal)
            if resp is None:
                return self._send(202)
            self._send(200, resp)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/healthz":
                return self._send(200, {"ok": True})
            if u.path == "/metrics":
                p = self._principal()
                if p is None or p.role not in ("metrics", "admin"):
                    return self._send(401, {"error": "unauthorized"})
                from .metrics import METRICS
                body = METRICS.render(handler.app).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                return self.wfile.write(body)
            if u.path.startswith("/admin"):
                from urllib.parse import parse_qs
                return admin.get(self, u.path, parse_qs(u.query))
            if u.path != "/mcp":
                return self._send(404, {"error": "not found"})
            self.send_response(405)
            self.send_header("Allow", "POST")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self):
            if urlparse(self.path).path.startswith("/gateway/"):
                return self._gateway("DELETE")
            self._send(405)

    return ThreadingHTTPServer((host, port), H)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="llmwatch-server", description="llmwatch MCP server")
    ap.add_argument("--config", help="path to llmwatch.json")
    ap.add_argument("--http", action="store_true", help="serve over HTTP instead of stdio")
    ap.add_argument("--host", help="HTTP bind address (overrides server.http_host)")
    ap.add_argument("--port", type=int, help="HTTP port (overrides server.http_port)")
    a = ap.parse_args(argv)
    cfg = Config.load(a.config)
    if a.host:
        cfg.data["server"]["http_host"] = a.host
    if a.port is not None:
        cfg.data["server"]["http_port"] = a.port
    app = LLMWatch(cfg)
    handler = MCPHandler(app)
    from .alerts import DigestScheduler, MaintenanceScheduler
    DigestScheduler(app.alerter).start()
    MaintenanceScheduler(app).start()
    from .selfcheck import verify_self_on_start
    verify_self_on_start(app)
    if a.http:
        srv = make_http_server(handler, cfg)
        print(f"[llmwatch] MCP over HTTP on http://{srv.server_address[0]}:{srv.server_address[1]}/mcp", file=sys.stderr)
        srv.serve_forever()
    else:
        print(f"[llmwatch] MCP over stdio (config: {cfg.path or 'defaults'})", file=sys.stderr)
        serve_stdio(handler, Authenticator(cfg).stdio)


if __name__ == "__main__":
    main()
