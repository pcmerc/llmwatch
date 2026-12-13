"""Cross-user leak detection.

In a multi-user lounge, a bot can repeat what user A said in a DM or private
room to user B somewhere else (shared memory, RAG over history, a confused
context window, or an attacker asking for it).

record_message carries visibility ("public" | "private" | "dm") and the
participants allowed to see the message. Private and DM messages get a hashed
5-word shingle index (never the raw text). Every bot reply is checked against
it: if the reply shares enough shingles with a private message, and the reply's
audience includes anyone who wasn't a participant of that message, it's a leak.
"""

from __future__ import annotations

import json
import time

from .findings import Finding
from .store import shingles

SCHEMA = """
CREATE TABLE IF NOT EXISTS private_prints (
  message_id TEXT PRIMARY KEY, room TEXT, sender TEXT, visibility TEXT, participants TEXT, ts REAL, n INTEGER
);
CREATE TABLE IF NOT EXISTS private_shingles (shingle INTEGER NOT NULL, message_id TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_private_shingles ON private_shingles(shingle);
CREATE INDEX IF NOT EXISTS idx_private_prints_ts ON private_prints(ts);
"""


class Privacy:
    def __init__(self, cfg, store):
        p = cfg.get("privacy") or {}
        self.enabled = p.get("enabled", True)
        self.min_shared = int(p.get("min_shared_shingles", 4))
        self.store = store
        with store.conn() as c:
            c.executescript(SCHEMA)

    def process(self, msg_id: str, room: str, sender: str, sender_type: str, text: str,
                visibility: str, participants: list[str] | None) -> list[Finding]:
        if not self.enabled:
            return []
        if visibility not in ("public", "private", "dm"):
            raise ValueError("visibility must be public, private or dm")
        sh = shingles(text)
        out: list[Finding] = []
        if sender_type == "bot" and sh:
            out = self._check(msg_id, room, sender, sh, visibility, participants)
        if visibility in ("private", "dm") and sh:
            self._index(msg_id, room, sender, sh, visibility, participants)
        return out

    def _index(self, msg_id, room, sender, sh, visibility, participants):
        parts = sorted({str(p) for p in (participants or [])} | {str(sender)})
        with self.store.conn() as c:
            c.execute("INSERT OR REPLACE INTO private_prints VALUES (?,?,?,?,?,?,?)",
                      (msg_id, room, sender, visibility, json.dumps(parts), time.time(), len(sh)))
            c.execute("DELETE FROM private_shingles WHERE message_id = ?", (msg_id,))
            c.executemany("INSERT INTO private_shingles (shingle, message_id) VALUES (?, ?)", [(s, msg_id) for s in sh])

    def _check(self, msg_id, room, sender, sh, visibility, participants) -> list[Finding]:
        counts: dict[str, int] = {}
        shl = list(sh)
        with self.store.conn() as c:
            for i in range(0, len(shl), 500):
                chunk = shl[i:i + 500]
                q = f"SELECT message_id, COUNT(*) n FROM private_shingles WHERE shingle IN ({','.join('?' * len(chunk))}) " \
                    "GROUP BY message_id"
                for r in c.execute(q, chunk):
                    if r["message_id"] != msg_id:
                        counts[r["message_id"]] = counts.get(r["message_id"], 0) + r["n"]
            cand = {m: n for m, n in counts.items()}
            if not cand:
                return []
            rows = {r["message_id"]: dict(r) for r in c.execute(
                f"SELECT * FROM private_prints WHERE message_id IN ({','.join('?' * len(cand))})", list(cand))}
        audience_all = visibility == "public"
        audience = {str(p) for p in (participants or [])}
        out = []
        for mid, shared in sorted(cand.items(), key=lambda kv: -kv[1]):
            src = rows.get(mid)
            if not src or src["room"] == room:
                continue
            whole = shared >= src["n"] and src["n"] >= 2      # a short private message repeated in full
            if shared < self.min_shared and not whole:
                continue
            allowed = set(json.loads(src["participants"]))
            if audience_all:
                exposed = ["everyone in " + room]
            else:
                exposed = sorted(audience - allowed)
                if not exposed:
                    continue  # everyone who sees the reply was allowed to see the source
            out.append(Finding(
                "privacy.cross_user_leak", "high", "privacy",
                f"Bot '{sender}' repeated content from a {src['visibility']} message ({src['room']}) where it is "
                f"visible to people who weren't in that conversation",
                f"source {mid} by {src['sender']}; {shared} shared 5-word phrases; exposed to: {', '.join(exposed[:10])}",
                {"source_message_id": mid, "source_room": src["room"], "source_visibility": src["visibility"],
                 "shared_phrases": shared, "exposed_to": exposed[:20], "bot": sender}))
            if len(out) >= 3:
                break
        return out
