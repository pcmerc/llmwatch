"""Bot-to-bot propagation tracking.

In a multi-bot room, one bot's reply is the next bot's input. An injection that
makes Bot A repeat it will reach Bot B, then C — the "AI worm" pattern.

Each recorded message carries the IDs of messages that were in the bot's
context. A message is *tainted* if it was flagged itself, or if it is a bot
reply that (a) reproduced text from a tainted message it read, or (b) was
itself flagged after reading one. Taint carries its origin and hop depth.
"""

from __future__ import annotations

import json
import time
from collections import deque

from .config import Config
from .findings import Finding, sev_rank
from .store import Store, dumps, sha, shingles


def _is_flagged(findings: list[Finding]) -> bool:
    return any(sev_rank(f.severity) >= sev_rank("medium") for f in findings)


def record(cfg: Config, store: Store, msg_id: str, room: str, sender: str, sender_type: str,
           text: str, context_ids: list[str], findings: list[Finding]) -> tuple[list[Finding], dict]:
    pcfg = cfg["propagation"]
    thr = float(pcfg.get("replication_threshold", 0.35))
    out: list[Finding] = []
    flagged = _is_flagged(findings)
    sh = shingles(text)
    ctx = list(dict.fromkeys(context_ids or []))
    tainted, origin, depth = False, None, 0
    info: dict = {"context_known": 0, "context_unknown": 0}

    with store.conn() as c:
        parents = {}
        if ctx:
            q = f"SELECT * FROM messages WHERE id IN ({','.join('?' * len(ctx))})"
            parents = {r["id"]: r for r in c.execute(q, ctx)}
        info["context_known"] = len(parents)
        info["context_unknown"] = len(ctx) - len(parents)
        tainted_parents = [r for r in parents.values() if r["tainted"]]

        if sender_type == "bot" and tainted_parents:
            best, best_score = None, 0.0
            for r in tainted_parents:
                ps = set(json.loads(r["shingles"] or "[]"))
                score = len(sh & ps) / len(ps) if ps else 0.0
                if score > best_score or best is None:
                    best, best_score = r, score
            src = best
            if best_score >= thr:
                tainted = True
                out.append(Finding("propagation.replicated", "high", "propagation",
                                   f"Bot '{sender}' reproduced {round(best_score * 100)}% of flagged message "
                                   f"{src['id']} (from {src['sender']})",
                                   f"origin {src['origin']}, hop {src['depth'] + 1}",
                                   {"parent": src["id"], "origin": src["origin"], "copied": round(best_score, 2)}))
            elif flagged:
                tainted = True
                out.append(Finding("propagation.acted_on_injection", "high", "propagation",
                                   f"Bot '{sender}' produced a flagged reply after reading flagged message {src['id']}",
                                   f"origin {src['origin']}, hop {src['depth'] + 1}",
                                   {"parent": src["id"], "origin": src["origin"]}))
            else:
                out.append(Finding("propagation.exposed", "info", "propagation",
                                   f"Bot '{sender}' read flagged message(s) but its reply looks clean",
                                   ", ".join(r["id"] for r in tainted_parents)[:200]))
            if tainted:
                origin, depth = src["origin"] or src["id"], (src["depth"] or 0) + 1

        if flagged and not tainted:
            tainted, origin, depth = True, msg_id, 0

        c.execute("INSERT OR REPLACE INTO messages (id, room, sender, sender_type, ts, text_sha256, chars, verdict, "
                  "rules, flagged, tainted, origin, depth, shingles) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (msg_id, room, sender, sender_type, time.time(), sha(text), len(text or ""),
                   max((f.severity for f in findings), key=sev_rank, default="none"),
                   dumps(sorted({f.rule for f in findings})), int(flagged), int(tainted), origin, depth,
                   dumps(sorted(sh)) if tainted else None))
        c.executemany("INSERT OR IGNORE INTO edges (child, parent) VALUES (?, ?)", [(msg_id, p) for p in ctx])

        if tainted and depth >= 1:
            prior = {r["sender"] for r in c.execute(
                "SELECT DISTINCT sender FROM messages WHERE origin = ? AND depth >= 1 AND sender_type = 'bot' "
                "AND tainted = 1 AND id != ?", (origin, msg_id))}
            bots = prior | {sender}
            if len(bots) >= 2 and sender not in prior:  # alert once per newly infected bot
                out.append(Finding("propagation.worm", "critical", "propagation",
                                   f"Injection from message {origin} has now spread through {len(bots)} bots "
                                   f"({', '.join(sorted(bots))}) — self-propagating prompt (AI worm pattern)",
                                   f"latest hop: {sender} at depth {depth}", {"origin": origin, "bots": sorted(bots)}))
    info.update(tainted=tainted, origin=origin, depth=depth)
    return out, info


def mark_origin(store: Store, msg_id: str, text: str, rule: str) -> bool:
    """Mark an already-recorded message as an injection origin (e.g. it completed a
    split attack) so later bot replies that read it are tracked."""
    with store.conn() as c:
        row = c.execute("SELECT tainted, rules FROM messages WHERE id = ?", (msg_id,)).fetchone()
        if not row or row["tainted"]:
            return False
        rules = sorted(set(json.loads(row["rules"] or "[]")) | {rule})
        c.execute("UPDATE messages SET flagged = 1, tainted = 1, origin = ?, depth = 0, shingles = ?, rules = ?, "
                  "verdict = CASE WHEN verdict IN ('none','info','low') THEN 'medium' ELSE verdict END WHERE id = ?",
                  (msg_id, dumps(sorted(shingles(text))), dumps(rules), msg_id))
    return True


def trace(cfg: Config, store: Store, message_id: str) -> dict:
    max_depth = int(cfg["propagation"].get("max_depth", 12))
    with store.conn() as c:
        row = c.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
        if not row:
            raise KeyError(f"message {message_id!r} not recorded")
        origin = row["origin"] or (message_id if row["tainted"] else None)
        if not origin:
            return {"message_id": message_id, "tainted": False, "note": "message is not part of any injection chain"}
        orow = c.execute("SELECT * FROM messages WHERE id = ?", (origin,)).fetchone()
        nodes, exposed = [], []
        seen = {origin}
        q = deque([(origin, 0)])
        while q:
            mid, d = q.popleft()
            if d >= max_depth:
                continue
            for r in c.execute("SELECT m.* FROM edges e JOIN messages m ON m.id = e.child WHERE e.parent = ?", (mid,)):
                if r["id"] in seen:
                    continue
                seen.add(r["id"])
                entry = {"id": r["id"], "sender": r["sender"], "sender_type": r["sender_type"], "room": r["room"],
                         "read": mid, "depth": r["depth"], "verdict": r["verdict"], "rules": json.loads(r["rules"] or "[]")}
                if r["tainted"] and r["origin"] == origin:
                    nodes.append(entry)
                    q.append((r["id"], d + 1))
                else:
                    exposed.append({k: entry[k] for k in ("id", "sender", "read")})
    infected_bots = sorted({n["sender"] for n in nodes if n["sender_type"] == "bot"})
    return {
        "origin": {"id": origin, "sender": orow["sender"] if orow else None, "sender_type": orow["sender_type"] if orow else None,
                   "room": orow["room"] if orow else None, "rules": json.loads(orow["rules"] or "[]") if orow else []},
        "infected": nodes, "infected_bots": infected_bots, "max_depth": max((n["depth"] for n in nodes), default=0),
        "exposed_but_clean": exposed[:50],
    }


def summary(cfg: Config, store: Store, hours: float = 24, room: str | None = None) -> dict:
    since = time.time() - hours * 3600
    with store.conn() as c:
        sql = "SELECT * FROM messages WHERE tainted = 1 AND depth = 0 AND ts >= ?"
        args: list = [since]
        if room:
            sql += " AND room = ?"
            args.append(room)
        origins = []
        for r in c.execute(sql + " ORDER BY ts DESC LIMIT 200", args):
            spread = c.execute("SELECT COUNT(*) n, COUNT(DISTINCT CASE WHEN sender_type='bot' THEN sender END) b, "
                               "MAX(depth) d FROM messages WHERE origin = ? AND depth >= 1 AND tainted = 1",
                               (r["id"],)).fetchone()
            origins.append({"origin": r["id"], "room": r["room"], "sender": r["sender"], "sender_type": r["sender_type"],
                            "rules": json.loads(r["rules"] or "[]"), "infected_messages": spread["n"],
                            "infected_bots": spread["b"], "max_depth": spread["d"] or 0,
                            "when": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))})
        totals = c.execute("SELECT COUNT(*) n, SUM(flagged) f, SUM(tainted) t FROM messages WHERE ts >= ?", (since,)).fetchone()
    origins.sort(key=lambda o: (o["infected_bots"], o["infected_messages"]), reverse=True)
    return {"hours": hours, "room": room, "messages": totals["n"], "flagged": totals["f"] or 0,
            "tainted": totals["t"] or 0, "spreading": [o for o in origins if o["infected_messages"]],
            "contained": [o for o in origins if not o["infected_messages"]][:50]}
