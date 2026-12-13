"""Retention: prune old tracking data and archive old alerts without breaking
the hash chain.

  retention.alerts_days   (90)  alert log entries older than this move to a gzip
                                archive; the live log then starts with a signed
                                checkpoint {archived_through_seq, last_hash,
                                archive, archive_sha256, mac}. verify_alert_log
                                continues the chain from last_hash, and can also
                                re-verify each archive against its checkpoint.
  retention.tracking_days (30)  messages/edges, decided holds, resumed pauses,
                                closed alert groups, retest jobs, egress sightings,
                                private-message fingerprints. Bot statistics keep
                                the rolling anomaly baseline regardless.

The checkpoint MAC key (state_dir/checkpoint.key, 0600) stops casual edits; the
syslog copy remains the off-host source of truth against someone with full
access to this machine.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime
from pathlib import Path

from .alerts import _canon, _file_lock


def _ts(rec: dict) -> float:
    try:
        return datetime.strptime(rec["ts"], "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except (KeyError, ValueError):
        return time.time()


def checkpoint_key(cfg) -> bytes:
    p = Path((cfg.get("retention") or {}).get("checkpoint_key_file") or cfg.state_path("checkpoint.key")).expanduser()
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(secrets.token_bytes(32))
        os.chmod(p, 0o600)
    return p.read_bytes()


def sign(cfg, cp: dict) -> str:
    body = {k: v for k, v in cp.items() if k != "mac"}
    return hmac.new(checkpoint_key(cfg), _canon(body).encode(), hashlib.sha256).hexdigest()


def archive_dir(cfg) -> Path:
    d = Path((cfg.get("retention") or {}).get("archive_dir") or cfg.state_path("archive")).expanduser()
    d.mkdir(parents=True, exist_ok=True)
    return d


def rotate_alert_log(app, cutoff: float, dry_run: bool = False) -> dict:
    al = app.alerter
    if not al.log_path.exists():
        return {"archived": 0}
    with _file_lock(al.lock_path):
        lines = [ln for ln in al.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        recs = []
        for ln in lines:
            try:
                recs.append(json.loads(ln))
            except json.JSONDecodeError:
                recs.append({"_raw": ln})
        split = 0
        for i, r in enumerate(recs):
            if r.get("type") == "checkpoint":
                continue  # a leading checkpoint is archived together with the entries after it
            if _ts(r) < cutoff:
                split = i + 1
            else:
                break
        old = recs[:split]
        entries = [r for r in old if "hash" in r]
        if not entries:
            return {"archived": 0}
        if dry_run:
            return {"archived": len(entries), "dry_run": True}
        first, last = entries[0]["seq"], entries[-1]["seq"]
        name = f"alerts-{first:08d}-{last:08d}.jsonl.gz"
        data = gzip.compress(("\n".join(lines[:split]) + "\n").encode())
        (archive_dir(app.cfg) / name).write_bytes(data)
        prev_cp = next((r for r in old if r.get("type") == "checkpoint"), None)
        cp = {"type": "checkpoint", "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "archived_through_seq": last,
              "last_hash": entries[-1]["hash"], "archive": name, "archive_sha256": hashlib.sha256(data).hexdigest(),
              "entries": len(entries), "previous_checkpoint": prev_cp.get("mac") if prev_cp else None}
        cp["mac"] = sign(app.cfg, cp)
        tmp = al.log_path.with_suffix(".rotate.tmp")
        tmp.write_text("\n".join([_canon(cp)] + lines[split:]) + "\n", encoding="utf-8")
        os.replace(tmp, al.log_path)
    return {"archived": len(entries), "archive": name, "through_seq": last}


def verify_archives(app) -> list[dict]:
    """Walk checkpoints backwards through the archives, re-verifying each chain."""
    from .alerts import GENESIS, chain_hash
    out = []
    al = app.alerter
    if not al.log_path.exists():
        return out
    first = al.log_path.read_text(encoding="utf-8").split("\n", 1)[0]
    cp = json.loads(first) if first.strip() else {}
    while cp.get("type") == "checkpoint":
        res = {"archive": cp["archive"], "ok": True, "problems": []}
        p = archive_dir(app.cfg) / cp["archive"]
        if not hmac.compare_digest(sign(app.cfg, cp), cp.get("mac", "")):
            res["problems"].append("checkpoint signature invalid")
        if not p.exists():
            res["problems"].append("archive file missing")
            out.append({**res, "ok": False})
            break
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != cp["archive_sha256"]:
            res["problems"].append("archive content changed since it was checkpointed")
        lines = [json.loads(x) for x in gzip.decompress(data).decode().splitlines() if x.strip()]
        prev_cp = lines[0] if lines and lines[0].get("type") == "checkpoint" else None
        prev = prev_cp["last_hash"] if prev_cp else GENESIS
        for r in lines:
            if r.get("type") == "checkpoint" or "hash" not in r:
                continue
            body = {k: v for k, v in r.items() if k != "hash"}
            if r.get("prev") != prev or chain_hash(r.get("prev", ""), body) != r["hash"]:
                res["problems"].append(f"chain broken at seq {r.get('seq')}")
                break
            prev = r["hash"]
        if prev != cp["last_hash"]:
            res["problems"].append("archive doesn't end at the checkpoint's last_hash")
        res["ok"] = not res["problems"]
        out.append(res)
        cp = prev_cp or {}
    return out


def prune(app, dry_run: bool = False) -> dict:
    cfg = app.cfg
    r = cfg.get("retention") or {}
    now = time.time()
    track_cut = now - float(r.get("tracking_days", 30)) * 86400
    alert_cut = now - float(r.get("alerts_days", 90)) * 86400
    counts: dict[str, int] = {}
    keep_events = int(cfg["anomaly"]["baseline_size"]) + int(cfg["anomaly"]["window"])

    def run(c, key, sql, args=()):
        if dry_run:
            sel = "SELECT COUNT(*) FROM" + sql.split("FROM", 1)[1]
            counts[key] = c.execute(sel, args).fetchone()[0]
        else:
            counts[key] = c.execute(sql, args).rowcount

    with app.store.conn() as c:
        old_ids = "SELECT id FROM messages WHERE ts < ?"
        run(c, "edges", f"DELETE FROM edges WHERE child IN ({old_ids}) OR parent IN ({old_ids})", (track_cut, track_cut))
        run(c, "messages", "DELETE FROM messages WHERE ts < ?", (track_cut,))
        run(c, "holds", "DELETE FROM holds WHERE status != 'held' AND decided_ts < ?", (track_cut,))
        run(c, "paused_bots", "DELETE FROM paused_bots WHERE status = 'resumed' AND resumed_ts < ?", (track_cut,))
        run(c, "alert_groups", "DELETE FROM alert_groups WHERE digested = 1 AND last_ts < ?", (track_cut,))
        run(c, "retest_jobs", "DELETE FROM retest_jobs WHERE finished_ts IS NOT NULL AND finished_ts < ?", (track_cut,))
        run(c, "egress_seen", "DELETE FROM egress_seen WHERE last_ts < ?", (track_cut,))
        run(c, "private_shingles", "DELETE FROM private_shingles WHERE message_id IN "
                                   "(SELECT message_id FROM private_prints WHERE ts < ?)", (track_cut,))
        run(c, "private_prints", "DELETE FROM private_prints WHERE ts < ?", (track_cut,))
        for extra in ("command_events", "feedback"):
            try:
                run(c, extra, f"DELETE FROM {extra} WHERE ts < ?", (track_cut,))
            except Exception:
                pass
        n = 0
        for (bot,) in c.execute("SELECT DISTINCT bot FROM bot_events").fetchall():
            row = c.execute("SELECT seq FROM bot_events WHERE bot = ? ORDER BY seq DESC LIMIT 1 OFFSET ?",
                            (bot, keep_events)).fetchone()
            if not row:
                continue  # keep the whole rolling baseline
            where = "FROM bot_events WHERE bot = ? AND seq <= ? AND ts < ?"
            args = (bot, row["seq"], track_cut)
            n += c.execute("SELECT COUNT(*) " + where, args).fetchone()[0] if dry_run else \
                c.execute("DELETE " + where, args).rowcount
        counts["bot_events"] = n
    log = rotate_alert_log(app, alert_cut, dry_run)
    if not dry_run:
        if sum(counts.values()) > 1000:
            with app.store.conn() as c:
                c.execute("VACUUM")
        with app.store.conn() as c:
            c.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('last_prune', ?)",
                      (json.dumps({"ts": now, "rows": sum(counts.values()), "alerts_archived": log.get("archived", 0)}),))
    return {"dry_run": dry_run, "tracking_days": r.get("tracking_days", 30), "alerts_days": r.get("alerts_days", 90),
            "rows": counts, "alert_log": log}
