"""HTTP hardening: Content-Length parsing, JSON-RPC batch limits, and trusted-proxy handling
for the admin login rate limit and same-origin check."""

import http.cookiejar
import json
import socket
import threading
import urllib.error
import urllib.request

import pytest

from llmwatch.config import Config
from llmwatch.server import MCPHandler, make_http_server
from llmwatch.tools import LLMWatch

TOKEN = "admin-token-" + "h" * 24


def start(tmp_path, **server):
    cfg = Config({"state_dir": str(tmp_path / "s"),
                  "server": {"http_host": "127.0.0.1", "http_port": 0, "http_token": TOKEN, **server}})
    srv = make_http_server(MCPHandler(LLMWatch(cfg)), cfg)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture
def plain(tmp_path):
    srv, base = start(tmp_path, max_batch=3)
    yield srv, base
    srv.shutdown()


@pytest.fixture
def proxied(tmp_path):
    srv, base = start(tmp_path, trusted_proxies=["127.0.0.1/32", "10.0.0.0/8"])
    yield srv, base
    srv.shutdown()


def raw_request(srv, head: str, body: bytes = b"") -> int:
    """Send a hand-written request and return the status code; times out instead of hanging."""
    with socket.create_connection(srv.server_address, timeout=5) as s:
        s.sendall(head.encode() + b"\r\n\r\n" + body)
        return int(s.recv(4096).split(b" ", 2)[1])


def mcp(base, payload, raw=None):
    data = raw if raw is not None else json.dumps(payload).encode()
    r = urllib.request.Request(base + "/mcp", data=data, method="POST",
                               headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, None


# ---- Content-Length ---------------------------------------------------------------------------
@pytest.mark.parametrize("cl", ["-1", "abc", "+5", "1_0", "²", "5, 5"])
@pytest.mark.parametrize("path", ["/mcp", "/admin/login", "/gateway/x/mcp"])
def test_bad_content_length_rejected_without_hanging(plain, cl, path):
    srv, _ = plain
    head = (f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\n"
            f"Content-Length: {cl}")
    assert raw_request(srv, head) == 400


def test_oversized_body_rejected(plain):
    srv, _ = plain
    head = f"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: {11 * 1024 * 1024}"
    assert raw_request(srv, head) == 413
    head = f"POST /admin/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {65 * 1024}"
    assert raw_request(srv, head) == 413


def test_valid_request_still_works(plain):
    _, base = plain
    code, data = mcp(base, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert code == 200 and data["result"] == {}


# ---- JSON-RPC batches ------------------------------------------------------------------------
def test_batch_limits(plain):
    _, base = plain
    ping = lambda i: {"jsonrpc": "2.0", "id": i, "method": "ping"}  # noqa: E731
    code, data = mcp(base, [ping(i) for i in range(3)])
    assert code == 200 and [r["id"] for r in data] == [0, 1, 2]
    code, data = mcp(base, [ping(i) for i in range(4)])
    assert data["error"]["code"] == -32600 and "batch" in data["error"]["message"]
    code, data = mcp(base, [])
    assert data["error"]["code"] == -32600
    # nested batches are not expanded (no 3 x 3 x ... amplification)
    code, data = mcp(base, [[ping(1), ping(2)], ping(3)])
    assert data[0]["error"]["code"] == -32600 and data[1]["id"] == 3


def test_deeply_nested_json_is_a_parse_error(plain):
    _, base = plain
    code, _ = mcp(base, None, raw=b"[" * 200000)
    assert code == 400
    code, data = mcp(base, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert code == 200


# ---- admin behind a proxy ---------------------------------------------------------------------
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def login(base, token, xff=None, opener=None):
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if xff:
        h["X-Forwarded-For"] = xff
    r = urllib.request.Request(base + "/admin/login", data=f"token={token}".encode(), headers=h, method="POST")
    try:
        (opener or urllib.request.build_opener(NoRedirect)).open(r)
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location")
    raise AssertionError("expected a redirect or error")


def test_untrusted_peer_cannot_dodge_rate_limit_with_xff(plain):
    _, base = plain
    for i in range(5):
        assert login(base, "wrong", xff=f"203.0.113.{i}") == (303, "/admin?failed=1")
    assert login(base, "wrong", xff="203.0.113.99")[0] == 429


def test_trusted_proxy_rate_limits_per_client(proxied):
    _, base = proxied
    for _ in range(5):
        assert login(base, "wrong", xff="198.51.100.7")[0] == 303
    assert login(base, "wrong", xff="198.51.100.7")[0] == 429
    # another visitor behind the same proxy is not locked out
    assert login(base, TOKEN, xff="198.51.100.8") == (303, "/admin")
    # a client-forged left-most entry is ignored; the right-most untrusted hop counts
    assert login(base, "wrong", xff="198.51.100.8, 198.51.100.7")[0] == 429
    # internal proxy hops (10/8 is trusted) are skipped
    assert login(base, "wrong", xff="198.51.100.7, 10.1.2.3")[0] == 429


def _session(base, xff=None):
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)
    assert login(base, TOKEN, xff=xff, opener=op) == (303, "/admin")
    with op.open(base + "/admin/api/session") as r:
        return op, json.loads(r.read())["csrf"]


def _action(op, base, csrf, headers):
    r = urllib.request.Request(base + "/admin/api/action", data=b'{"action":"nope"}', method="POST",
                               headers={"X-LW-CSRF": csrf, "Content-Type": "application/json", **headers})
    try:
        op.open(r)
    except urllib.error.HTTPError as e:
        return e.code
    return 200


def test_forwarded_host_ignored_from_untrusted_peer(plain):
    _, base = plain
    op, csrf = _session(base)
    evil = {"Origin": "https://evil.test", "X-Forwarded-Host": "evil.test"}
    assert _action(op, base, csrf, evil) == 403
    assert _action(op, base, csrf, {"Origin": base}) == 400   # passed CSRF, unknown action


def test_forwarded_host_honored_from_trusted_proxy(proxied):
    _, base = proxied
    op, csrf = _session(base)
    assert _action(op, base, csrf, {"Origin": "https://admin.example", "X-Forwarded-Host": "admin.example"}) == 400
    assert _action(op, base, csrf, {"Origin": "https://evil.test", "X-Forwarded-Host": "admin.example"}) == 403


def test_doctor_flags_bad_trusted_proxy(tmp_path):
    from llmwatch.doctor import Doctor
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"), "server": {"trusted_proxies": ["not-an-ip"]}}))
    checks = {c["check"]: c for c in Doctor(app).run(probe_network=False)["checks"]}
    assert checks["trusted proxies"]["status"] == "fail"
