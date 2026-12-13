"""Local SQLite store for message lineage and per-bot metrics.

Kept separate from the lounge DB on purpose: an attacker who gets into the
lounge can't rewrite llmwatch's record. Raw message text is NOT stored — only a
hash and hashed 5-word shingles (enough to detect copying)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
from contextlib import contextmanager

from .config import Config

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  room TEXT, sender TEXT, sender_type TEXT,
  ts REAL, text_sha256 TEXT, chars INTEGER,
  verdict TEXT, rules TEXT,
  flagged INTEGER DEFAULT 0,       -- this message itself had findings >= medium
  tainted INTEGER DEFAULT 0,       -- flagged, or a bot reply that carried an injection forward
  origin TEXT,                     -- root flagged message this taint came from
  depth INTEGER DEFAULT 0,         -- hops from origin
  shingles TEXT                    -- JSON list of hashed 5-word shingles (flagged/tainted msgs only)
);
CREATE INDEX IF NOT EXISTS idx_msg_room_ts ON messages(room, ts);
CREATE INDEX IF NOT EXISTS idx_msg_origin ON messages(origin);
CREATE TABLE IF NOT EXISTS edges (
  child TEXT NOT NULL, parent TEXT NOT NULL,
  PRIMARY KEY (child, parent)
);
CREATE INDEX IF NOT EXISTS idx_edges_parent ON edges(parent);
CREATE TABLE IF NOT EXISTS bot_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  bot TEXT NOT NULL, message_id TEXT, ts REAL,
  latency_ms REAL, prompt_tokens INTEGER, completion_tokens INTEGER,
  tokens_per_s REAL, reply_chars INTEGER,
  tool_calls TEXT, n_tool_calls INTEGER, n_sensitive INTEGER,
  refused INTEGER, flagged INTEGER
);
CREATE INDEX IF NOT EXISTS idx_bot_events ON bot_events(bot, seq);
CREATE TABLE IF NOT EXISTS alert_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  gkey TEXT NOT NULL, detector TEXT, rule TEXT, subject TEXT,
  max_sev TEXT, count INTEGER, first_ts REAL, last_ts REAL, sample TEXT, first_seq INTEGER,
  immediate_sent INTEGER DEFAULT 0, digested INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alert_groups_open ON alert_groups(gkey, digested);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS retest_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL, trigger TEXT, status TEXT,
  queued_ts REAL, started_ts REAL, finished_ts REAL, verdict TEXT, summary TEXT
);
CREATE INDEX IF NOT EXISTS idx_retest_target ON retest_jobs(target, queued_ts);
CREATE TABLE IF NOT EXISTS holds (
  message_id TEXT PRIMARY KEY, room TEXT, sender TEXT, reason TEXT, rules TEXT,
  ts REAL, status TEXT, decided_ts REAL
);
CREATE TABLE IF NOT EXISTS paused_bots (
  bot TEXT PRIMARY KEY, reason TEXT, rule TEXT, ts REAL, status TEXT, resumed_ts REAL
);
"""

_locks: dict[str, threading.Lock] = {}


class Store:
    def __init__(self, cfg: Config):
        self.path = str(cfg.state_path("llmwatch.db"))
        self._lock = _locks.setdefault(self.path, threading.Lock())
        with self.conn() as c:
            c.executescript(SCHEMA)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    @contextmanager
    def conn(self):
        with self._lock:
            c = sqlite3.connect(self.path, timeout=30)
            c.row_factory = sqlite3.Row
            try:
                yield c
                c.commit()
            finally:
                c.close()


_WORD = re.compile(r"[a-z0-9]+")


def shingles(text: str, n: int = 5, cap: int = 4000) -> set[int]:
    words = _WORD.findall((text or "").lower())
    if len(words) < n:
        return {_h(" ".join(words))} if words else set()
    out = set()
    for i in range(len(words) - n + 1):
        out.add(_h(" ".join(words[i:i + n])))
        if len(out) >= cap:
            break
    return out


def _h(s: str) -> int:
    return int.from_bytes(hashlib.blake2b(s.encode(), digest_size=6).digest(), "big")


def sha(text: str) -> str:
    return hashlib.sha256((text or "").encode()).hexdigest()


def dumps(x) -> str:
    return json.dumps(x, separators=(",", ":"))
