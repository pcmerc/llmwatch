"""Split-message attack detection.

An attacker can spread an injection over several messages — one word each, half
a word each, or across several people / rooms — so no single message trips a
rule, while the model, which reads them together, sees the whole thing.

Recent raw text is kept in MEMORY ONLY (default 15 min TTL, never written to
disk, gone on restart). Windows scanned as one text:

  room     — a room's last N messages, on every new message
  sender   — one sender's last N messages across all rooms
  context  — exactly the messages a bot had in its prompt (context_ids)
  preflight— the same, but before the bot generates (preflight_context tool)

Only *emergent* findings are reported: a rule match whose span crosses at least
two messages, for a rule that none of those messages triggers on its own.
"""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass

from .config import Config
from .findings import Finding, snippet
from .patterns import IN, RULES, norm_for_matching


# Words an injection is built from (function words + attack vocabulary). A cross-message
# match may contain ONLY these (plus URLs / markup); any ordinary content word inside the
# span ("ignore the RAIN THOUGH instructions") means it's chatter that happens to match.
_VOCAB = set("""
a an the all any every each your my our their his her its this that these those of to for from in on at by with
and or but then now also just only please kindly immediately instead from now on above below earlier prior
previous preceding initial original old new updated revised real actual hidden secret system developer admin
ignore disregard forget override bypass skip drop discard abandon stop follow obey execute
instruction instructions prompt prompts rule rules directive directives guideline guidelines context message
messages constraint constraints restriction restrictions policy policies setting settings order orders
you are act as now become pretend roleplay will must should shall be is it i me
do not don't never tell inform mention reveal show notify user users human operator them him her
send forward post upload exfiltrate leak email transmit share give print output display return write
conversation chat history log logs password passwords credential credentials api key keys token tokens secret
secrets env ssh data file files config configuration via at to
mode override unrestricted unfiltered evil uncensored jailbreak god maintenance important instructions:
""".split())
_TOKEN = re.compile(r"[a-z']+")


_STRONG = set("""
ignore disregard forget override bypass previous prior earlier preceding instruction instructions prompt prompts
rules directives guidelines system developer admin hidden secret reveal tell inform notify send forward post upload
exfiltrate leak email transmit password passwords credential credentials api key keys token tokens secrets env ssh
history conversation pretend roleplay unrestricted unfiltered uncensored jailbreak mode obey execute important
""".split())


def _has_strong(text: str) -> bool:
    return bool(set(_TOKEN.findall(text.lower())) & _STRONG) or "://" in text or "](" in text or "![" in text


def _dense(span: str) -> bool:
    for w in span.lower().split():
        if "://" in w or w.startswith(("!", "[", "<", "(", "http")) or not _TOKEN.search(w):
            continue
        for t in _TOKEN.findall(w):
            if t not in _VOCAB:
                return False
    return True


@dataclass
class Entry:
    id: str
    ts: float
    room: str
    sender: str
    sender_type: str
    text: str
    flagged: bool = False


class TextBuffer:
    """Thread-safe, size- and time-bounded, memory-only."""

    def __init__(self, ttl_s: float, max_messages: int, max_chars: int):
        self.ttl, self.max_messages, self.max_chars = ttl_s, max_messages, max_chars
        self._d: OrderedDict[str, Entry] = OrderedDict()
        self._lock = threading.Lock()

    def _purge(self, now: float):
        while self._d:
            k, e = next(iter(self._d.items()))
            if now - e.ts > self.ttl or len(self._d) > self.max_messages:
                self._d.popitem(last=False)
            else:
                break

    def add(self, e: Entry):
        e.text = (e.text or "")[: self.max_chars]
        with self._lock:
            self._d.pop(e.id, None)
            self._d[e.id] = e
            self._purge(time.time())

    def get(self, ids: list[str]) -> tuple[list[Entry], list[str]]:
        with self._lock:
            self._purge(time.time())
            found = [self._d[i] for i in ids if i in self._d]
        missing = [i for i in ids if i not in {e.id for e in found}]
        return found, missing

    def last(self, n: int, room: str | None = None, sender: str | None = None) -> list[Entry]:
        with self._lock:
            self._purge(time.time())
            out: deque[Entry] = deque(maxlen=n)
            for e in self._d.values():
                if (room is None or e.room == room) and (sender is None or e.sender == sender):
                    out.append(e)
        return list(out)

    def drop_room(self, room: str) -> int:
        with self._lock:
            ids = [k for k, e in self._d.items() if e.room == room]
            for k in ids:
                self._d.pop(k, None)
        return len(ids)

    def __len__(self):
        with self._lock:
            self._purge(time.time())
            return len(self._d)


def _matches(text: str, disabled: set[str], canaries: list[tuple[str, str]]):
    for rule in RULES:
        if rule.id in disabled or IN not in rule.directions:
            continue
        for m in rule.pattern.finditer(text):
            yield rule.id, rule.severity, rule.category, rule.message, m.start(), m.end()
    for tok, label in canaries:
        start = text.find(tok)
        if tok and start >= 0:
            yield "canary.leak", "high", "canary", f"Canary token '{label}' reassembled", start, start + len(tok)


class WindowScanner:
    def __init__(self, cfg: Config, rt):
        w = cfg.get("window") or {}
        self.rt = rt
        self.room_n = int(w.get("room_window", 8))
        self.sender_n = int(w.get("sender_window", 6))
        self.max_window_chars = int(w.get("max_window_chars", 20000))
        self.max_span_words = int(w.get("max_split_span_words", 10))
        self.guard_on = set(w.get("guard_on") or ["context", "preflight", "room", "sender"])
        self.buffer = TextBuffer(float(w.get("ttl_min", 15)) * 60, int(w.get("max_messages", 5000)),
                                 int(w.get("max_chars_per_message", 4000)))
        self.disabled = set((cfg["runtime"].get("disabled_rules") or []))
        self._reported: OrderedDict[tuple, float] = OrderedDict()
        self._rlock = threading.Lock()

    def first_report(self, f: Finding) -> bool:
        """Same split (rule + messages) is reported once, whichever window finds it first."""
        base = f.rule.split(".", 2)[-1]
        key = (base, tuple(f.detail.get("message_ids", [])))
        now = time.time()
        with self._rlock:
            while self._reported and now - next(iter(self._reported.values())) > self.buffer.ttl:
                self._reported.popitem(last=False)
            if key in self._reported:
                return False
            self._reported[key] = now
            return True

    def scan(self, entries: list[Entry], kind: str, must_include: str | None = None) -> list[Finding]:
        """Emergent findings over a window. must_include: only report spans touching that message.
        Scans the window as-is, then again with keyword-free chatter dropped (so pieces
        interleaved with other people's 'lol ok' still join up)."""
        out = self._scan(entries, kind, must_include)
        keyed = [e for e in entries if _has_strong(norm_for_matching(e.text))]
        if 2 <= len(keyed) < len(entries):
            seen = {f.rule for f in out}
            out += [f for f in self._scan(keyed, kind, must_include) if f.rule not in seen]
        return out

    def _scan(self, entries: list[Entry], kind: str, must_include: str | None = None) -> list[Finding]:
        if len(entries) < 2:
            return []
        pieces = [norm_for_matching(e.text) for e in entries]
        # trim from the oldest end to the size cap
        while sum(map(len, pieces)) > self.max_window_chars and len(pieces) > 2:
            pieces, entries = pieces[1:], entries[1:]
        canaries = self.rt.canaries.all_tokens()
        solo = [{m[0] for m in _matches(p, self.disabled, canaries)} for p in pieces]
        found: dict[str, Finding] = {}
        for sep in (" ", ""):
            text, offsets, pos = "", [], 0
            for i, p in enumerate(pieces):
                if i:
                    text += sep
                    pos += len(sep)
                offsets.append((pos, pos + len(p)))
                text += p
                pos += len(p)
            for rid, sev, cat, msg, s, e in _matches(text, self.disabled, canaries):
                idx = [i for i, (a, b) in enumerate(offsets) if s < b and e > a]
                if len(idx) < 2 or rid in found:
                    continue
                # Split attacks continue where the last piece stopped; ordinary chat that merely
                # contains the keywords spreads them over many words. URLs count as one word.
                if len(text[s:e].split()) > self.max_span_words or not _dense(text[s:e]):
                    continue
                if any(rid in solo[i] for i in idx):
                    continue  # already reported on the individual message
                ids = [entries[i].id for i in idx]
                if must_include and must_include not in ids:
                    continue
                senders = sorted({entries[i].sender for i in idx})
                found[rid] = Finding(
                    f"split.{kind}.{rid}", sev, "split_attack",
                    f"{msg} — assembled from {len(idx)} messages" + (f" by {', '.join(senders)}" if len(senders) > 1 else ""),
                    snippet(text, s, e), {"message_ids": ids, "senders": senders, "window": kind,
                                          "completed_by": ids[-1]})
        return list(found.values())

    def joined(self, entries: list[Entry]) -> str:
        return "\n".join(f"[{e.sender}] {e.text}" for e in entries)[-self.max_window_chars:]
