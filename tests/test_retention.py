import gzip
import json
import time

import pytest

from llmwatch.config import Config
from llmwatch.retention import prune, rotate_alert_log
from llmwatch.tools import LLMWatch


def res(sev="high"):
    return {"verdict": sev, "findings": [{"rule": "x.y", "severity": sev, "category": "c", "message": "m", "evidence": ""}]}


@pytest.fixture
def app(tmp_path):
    return LLMWatch(Config({"state_dir": str(tmp_path / "s")}))


def emit_at(app, monkeypatch, stamp, n):
    real = time.strftime
    monkeypatch.setattr("llmwatch.alerts.time.strftime",
                        lambda fmt, *a: stamp if fmt == "%Y-%m-%dT%H:%M:%S%z" else real(fmt, *a))
    for _ in range(n):
        app.alerter.emit("t", res(), {})
    monkeypatch.setattr("llmwatch.alerts.time.strftime", real)


def rules(r):
    return {f["rule"] for f in r["findings"]}


def test_archive_keeps_chain_verifiable(app, monkeypatch):
    emit_at(app, monkeypatch, "2026-01-01T00:00:00+0000", 3)
    emit_at(app, monkeypatch, "2026-06-01T00:00:00+0000", 2)
    out = rotate_alert_log(app, cutoff=time.mktime((2026, 3, 1, 0, 0, 0, 0, 0, -1)))
    assert out["archived"] == 3 and out["through_seq"] == 3
    v = app.call("verify_alert_log", {"include_archives": True})
    assert v["verdict"] in ("none", "info") and v["entries"] == 2 and v["archived_through_seq"] == 3
    assert v["archives"][0]["ok"]
    app.alerter.emit("t", res(), {})                                    # appending continues the chain
    assert app.alerter.verify()["entries"] == 3
    assert [r["seq"] for r in app.alerter.recent(10)] == [6, 5, 4]       # checkpoint never shows as an alert

    # second generation: everything archived; two checkpoints chained
    out = rotate_alert_log(app, cutoff=time.time() + 86400)
    assert out["archived"] == 3
    v = app.call("verify_alert_log", {"include_archives": True})
    assert [a["ok"] for a in v["archives"]] == [True, True] and v["entries"] == 0
    app.alerter.emit("t", res(), {})
    assert app.alerter.recent(1)[0]["seq"] == 7 and app.alerter.verify()["verdict"] in ("none", "info")


def test_tampered_archive_and_forged_checkpoint(app, monkeypatch):
    emit_at(app, monkeypatch, "2026-01-01T00:00:00+0000", 3)
    app.alerter.emit("t", res(), {})
    out = rotate_alert_log(app, cutoff=time.mktime((2026, 3, 1, 0, 0, 0, 0, 0, -1)))
    arch = app.cfg.state_dir / "archive" / out["archive"]
    lines = gzip.decompress(arch.read_bytes()).decode().splitlines()
    r = json.loads(lines[1]); r["verdict"] = "low"; lines[1] = json.dumps(r)
    arch.write_bytes(gzip.compress(("\n".join(lines) + "\n").encode()))
    v = app.call("verify_alert_log", {"include_archives": True})
    assert "alertlog.archive_invalid" in rules(v) and v["verdict"] == "critical"

    log = app.alerter.log_path
    ls = log.read_text().splitlines()
    cp = json.loads(ls[0]); cp["archived_through_seq"] = 1          # someone rewrites the head to hide entries
    log.write_text("\n".join([json.dumps(cp)] + ls[1:]) + "\n")
    assert "alertlog.checkpoint_forged" in rules(app.alerter.verify())


def test_prune_tracking_data(app):
    old, new = time.time() - 40 * 86400, time.time()
    with app.store.conn() as c:
        c.executemany("INSERT INTO messages (id, room, sender, sender_type, ts) VALUES (?,?,?,?,?)",
                      [("o1", "r", "a", "human", old), ("o2", "r", "b", "bot", old), ("n1", "r", "a", "human", new)])
        c.executemany("INSERT INTO edges VALUES (?,?)", [("o2", "o1"), ("n1", "o2")])
        c.execute("INSERT INTO holds VALUES ('h1','r','a','x','[]',?, 'held', NULL)", (old,))
        c.execute("INSERT INTO holds VALUES ('h2','r','a','x','[]',?, 'dropped', ?)", (old, old))
        c.executemany("INSERT INTO bot_events (bot, ts, n_tool_calls) VALUES (?,?,0)", [("llama", old)] * 600)
    dry = prune(app, dry_run=True)
    assert dry["rows"]["messages"] == 2 and dry["rows"]["edges"] == 2
    r = app.call("prune_data", {})
    assert r["rows"]["messages"] == 2 and r["rows"]["holds"] == 1 and r["rows"]["bot_events"] == 600 - 520
    with app.store.conn() as c:
        assert [x[0] for x in c.execute("SELECT id FROM messages")] == ["n1"]
        assert c.execute("SELECT COUNT(*) FROM edges").fetchone()[0] == 0
        assert [x[0] for x in c.execute("SELECT message_id FROM holds")] == ["h1"]    # pending hold kept
        assert c.execute("SELECT COUNT(*) FROM bot_events").fetchone()[0] == 520      # rolling baseline kept
    d = app.call("doctor", {"probe_network": False}, quiet=True)
    assert {x["check"]: x["status"] for x in d["checks"]}["retention"] == "ok"
