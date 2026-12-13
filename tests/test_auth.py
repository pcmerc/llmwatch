import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from llmwatch.auth import Authenticator, hash_token
from llmwatch.config import Config
from llmwatch.server import MCPHandler, make_http_server
from llmwatch.tools import LLMWatch

ROOT = Path(__file__).resolve().parents[1]
T = {r: f"lw_{r}_" + "k" * 30 for r in ("lounge", "agent", "checks", "admin", "metrics")}


@pytest.fixture
def srv(tmp_path):
    cfg = Config({"state_dir": str(tmp_path / "s"), "server": {"http_host": "127.0.0.1", "http_port": 0, "tokens": [
        {"name": "lounge-backend", "role": "lounge", "token": hash_token(T["lounge"])},
        {"name": "vllm-host", "role": "agent", "token": hash_token(T["agent"]), "host": "vllm-host"},
        {"name": "cron", "role": "checks", "token": T["checks"]},                       # plain text works too
        {"name": "me", "role": "admin", "token": hash_token(T["admin"])},
        {"name": "prom", "role": "metrics", "token": hash_token(T["metrics"])},
        {"name": "bad", "role": "lounge", "token": "CHANGE-ME"}]}})
    app = LLMWatch(cfg)
    s = make_http_server(MCPHandler(app), cfg)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield app, f"http://127.0.0.1:{s.server_address[1]}/mcp"
    s.shutdown()


def rpc(url, tok, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    r = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, None


def tools(url, tok):
    return {t["name"] for t in rpc(url, tok, "tools/list")[1]["result"]["tools"]}


def test_roles_see_only_their_tools(srv):
    app, url = srv
    assert tools(url, T["lounge"]) == {"record_message", "scan_message", "scan_tool_call", "scan_image",
                                      "preflight_context", "audit_command"}
    assert tools(url, T["agent"]) == {"report_egress", "report_container_event"}
    assert "release_hold" not in tools(url, T["checks"]) and "verify_ollama_store" in tools(url, T["checks"])
    assert tools(url, T["admin"]) == set(app.tools)
    assert rpc(url, T["metrics"], "tools/list")[0] == 403
    assert rpc(url, "CHANGE-ME", "tools/list")[0] == 401                  # placeholder token never accepted


def test_forbidden_call_looks_like_unknown_tool(srv):
    _, url = srv
    _, r = rpc(url, T["lounge"], "tools/call", {"name": "release_hold", "arguments": {"message_id": "x", "decision": "drop"}})
    assert r["error"]["code"] == -32602 and "Unknown tool" in r["error"]["message"]
    _, r = rpc(url, T["lounge"], "tools/call", {"name": "scan_message", "arguments": {"text": "hi"}})
    assert r["result"]["isError"] is False


def test_agent_bound_to_host(srv):
    app, url = srv
    _, r = rpc(url, T["agent"], "tools/call", {"name": "report_egress", "arguments": {"host": "tgw-host", "connections": []}})
    assert r["result"]["isError"] and "bound to host" in r["result"]["content"][0]["text"]
    _, r = rpc(url, T["agent"], "tools/call", {"name": "report_egress", "arguments": {"connections": []}})
    assert r["result"]["structuredContent"]["host"] == "vllm-host"        # filled in from the token


def test_admin_login_requires_admin_role(srv):
    _, url = srv
    base = url[:-4]
    for tok, ok in ((T["lounge"], False), (T["admin"], True)):
        req = urllib.request.Request(base + "/admin/login", data=f"token={tok}".encode(), method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})

        class NR(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            urllib.request.build_opener(NR).open(req)
        except urllib.error.HTTPError as e:
            assert ("failed" not in e.headers["Location"]) == ok


def test_legacy_token_is_admin_and_problems_reported(tmp_path):
    a = Authenticator(Config({"state_dir": str(tmp_path / "s"), "server": {"http_token": "x" * 30,
                                                                          "tokens": [{"role": "root", "token": "y" * 30}]}}))
    assert a.identify("x" * 30).role == "admin" and a.identify("y" * 30) is None
    assert any("unknown role" in p for p in a.problems)


def test_token_cli_and_self_accept(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    out = subprocess.run([sys.executable, "-m", "llmwatch", "token", "new", "--role", "agent", "--name", "sd",
                          "--host", "sd-host"], capture_output=True, text=True, cwd=ROOT, env=env).stdout
    tok = out.split("\n")[1].strip()
    entry = json.loads(out.strip().splitlines()[-1])
    assert entry["token"] == hash_token(tok) and entry["host"] == "sd-host" and tok.startswith("lw_")


def test_self_integrity(tmp_path):
    from llmwatch import selfcheck
    conf = tmp_path / "c.json"
    conf.write_text(json.dumps({"state_dir": str(tmp_path / "s")}))
    os.chmod(conf, 0o600)
    cfg = Config.load(str(conf))
    assert selfcheck.verify(cfg)["baseline"].startswith("created")
    assert selfcheck.verify(cfg)["verdict"] == "none"
    conf.write_text(json.dumps({"state_dir": str(tmp_path / "s"), "alerts": {"min_severity": "critical"}}))
    r = selfcheck.verify(cfg)
    assert [f["rule"] for f in r["findings"]] == ["self.config_changed"]
    selfcheck.accept(cfg)
    assert selfcheck.verify(cfg)["verdict"] == "none"
    base = json.loads((tmp_path / "s" / "self-baseline.json").read_text())
    base["files"]["runtime.py"] = "0" * 64                            # simulate tampered code
    (tmp_path / "s" / "self-baseline.json").write_text(json.dumps(base))
    r = selfcheck.verify(cfg)
    assert r["findings"][0]["rule"] == "self.code_changed" and "runtime.py" in r["findings"][0]["detail"]["changed"]
