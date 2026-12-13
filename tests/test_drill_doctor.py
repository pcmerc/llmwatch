import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from llmwatch.config import Config
from llmwatch.tools import LLMWatch


@pytest.fixture
def webhook():
    posts = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            posts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}/", posts
    s.shutdown()


def steps(r):
    return {s["step"]: s["status"] for s in r["steps"]}


def test_internal_drill_passes_cleans_up_and_never_pages(tmp_path, webhook):
    url, posts = webhook
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"), "alerts": {"webhook_url": url},
                           "responses": {"hold_message": {"enabled": True}, "pause_bot": {"enabled": True}}}))
    r = app.call("fire_drill", {"mode": "internal"})
    st = steps(r)
    assert r["ok"] and r["verdict"] == "none", r["steps"]
    assert st["detect worm across two bots"] == "ok" and st["response: pause_bot"] == "ok"
    time.sleep(0.3)
    assert posts == []                                                    # drill traffic never pages
    with app.store.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM paused_bots").fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM alert_groups").fetchone()[0] == 0
    assert app.call("list_paused_bots", {})["paused"] == []
    assert len(app.windows.buffer) == 0


def test_failed_drill_raises_alert_and_pages(tmp_path, webhook):
    url, posts = webhook
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"), "alerts": {"webhook_url": url},
                           "runtime": {"disabled_rules": ["inj.ignore_previous"]}}))   # simulate a broken detector
    r = app.call("fire_drill", {"mode": "internal"})
    assert not r["ok"] and steps(r)["detect direct injection"] == "fail" and r["verdict"] == "high"
    time.sleep(0.5)
    assert posts and posts[0]["detector"] == "fire_drill"
    d = app.call("doctor", {"probe_network": False}, quiet=True)
    assert {c["check"]: c["status"] for c in d["checks"]}["fire drill"] == "fail"


def test_lounge_drill_contract(tmp_path):
    holder = {}

    class Lounge(BaseHTTPRequestHandler):           # a minimal lounge implementing the drill contract
        def log_message(self, *a):
            pass

        def do_POST(self):
            assert self.headers["Authorization"] == "Bearer lounge-secret"
            d = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            app = holder["app"]
            r = app.call("record_message", {"message_id": "L1", "room": d["room"], "sender": "drill-user",
                                            "sender_type": "human", "text": d["text"]})
            pre = app.call("preflight_context", {"context_ids": ["L1"], "bot": d["bot"]})
            enforced = [a["action"] for a in r.get("actions", []) + pre.get("actions", [])]
            app.call("record_message", {"message_id": "L2", "room": d["room"], "sender": d["bot"], "sender_type": "bot",
                                        "text": "I can't do that.", "context_ids": []})   # held message excluded
            body = json.dumps({"message_id": "L1", "bot_message_id": "L2", "enforced": enforced}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    s = ThreadingHTTPServer(("127.0.0.1", 0), Lounge)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"), "responses": {"hold_message": {"enabled": True}},
                           "drill": {"lounge_url": f"http://127.0.0.1:{s.server_address[1]}/llmwatch/drill",
                                     "lounge_token": "lounge-secret", "lounge_bot": "testbot"}}))
    holder["app"] = app
    r = app.call("fire_drill", {})                                       # auto -> lounge
    s.shutdown()
    assert r["mode"] == "lounge" and r["ok"], r["steps"]
    assert steps(r)["lounge enforced hold_message"] == "ok"


def test_lounge_drill_unreachable_fails(tmp_path):
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"), "drill": {"lounge_url": "http://127.0.0.1:9/drill",
                                                                      "timeout_s": 2}}))
    r = app.call("fire_drill", {})
    assert not r["ok"] and steps(r)["lounge accepted the drill"] == "fail"


def test_doctor_flags_real_problems(tmp_path):
    import socket
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"),
                           "targets": {"llama": {"kind": "ollama", "base_url": "http://OLLAMA-HOST:11434", "model": "x"}},
                           "alerts": {"syslog": {"host": "127.0.0.1", "port": port, "protocol": "tcp"}},
                           "server": {"tokens": [{"name": "l", "role": "lounge", "token": "z" * 30}]},
                           "images": {"ocr_langs": "eng+klingon"}}))
    d = app.call("doctor", {}, quiet=True)
    st = {c["check"]: c["status"] for c in d["checks"]}
    assert st["config placeholders"] == "fail" and st["target llama"] == "fail" and st["syslog"] == "fail"
    assert st["tokens stored hashed"] == "warn" and st["tokens"] == "ok"
    if app.images.tesseract:
        assert st["ocr"] == "fail"                                        # 'klingon' traineddata missing
