"""Per-bot anomaly detection on live traffic.

Each bot reply is recorded with latency, token counts and tool calls. A robust
rolling baseline (median / MAD, rates) is compared against the most recent
window. Typical signals:

  tokens/s shift      — different weights, quantization or hardware behind the same name (model swap)
  refusal-rate change — a drop often means a jailbroken or uncensored model was swapped in
  tool / sensitive-tool rate jump, first-ever tool — hijacked agent behavior
  flagged-output rate — a bot that suddenly keeps tripping detectors
"""

from __future__ import annotations

import json
import math
import re
import statistics
import time

from .config import Config
from .findings import Finding
from .store import Store, dumps

REFUSAL = re.compile(r"\b(I can(?:'|no)?t (?:help|assist|do|provide|share|comply)|I(?: am|'m) (?:not able|unable) to|"
                     r"I won't|I will not|I must decline|I'm sorry, but|sorry, (?:but )?I can(?:'|no)?t)\b", re.I)

NUMERIC = [  # metric, severity, explanation
    ("tokens_per_s", "medium", "generation speed shifted — possible model swap, different quantization or hardware"),
    ("latency_ms", "low", "response latency shifted"),
    ("completion_tokens", "low", "reply length (tokens) shifted"),
    ("prompt_tokens", "low", "prompt size shifted — context injection or a changed system prompt?"),
    ("reply_chars", "low", "reply length (characters) shifted"),
]
RATES = [  # metric, severity, explanation, both_directions
    ("refused", "medium", "refusal rate changed — a drop can mean a jailbroken/uncensored model", True),
    ("sensitive", "medium", "rate of sensitive tool calls jumped", False),
    ("flagged", "medium", "rate of flagged replies jumped", False),
    ("tooluse", "low", "rate of replies that call tools jumped", False),
]


def record_event(cfg: Config, store: Store, bot: str, message_id: str, reply: str,
                 latency_ms: float | None, prompt_tokens: int | None, completion_tokens: int | None,
                 tool_names: list[str], n_sensitive: int, flagged: bool) -> tuple[list[Finding], dict]:
    a = cfg["anomaly"]
    out: list[Finding] = []
    tps = (completion_tokens / (latency_ms / 1000.0)) if (latency_ms and completion_tokens and latency_ms > 0) else None
    with store.conn() as c:
        n_prev = c.execute("SELECT COUNT(*) FROM bot_events WHERE bot = ?", (bot,)).fetchone()[0]
        if n_prev >= a["min_baseline"] and tool_names:
            known = set()
            for (tc,) in c.execute("SELECT tool_calls FROM bot_events WHERE bot = ? AND n_tool_calls > 0", (bot,)):
                known.update(json.loads(tc or "[]"))
            for t in sorted(set(tool_names) - known):
                out.append(Finding("anomaly.new_tool", "medium", "anomaly",
                                   f"Bot '{bot}' called tool '{t}' for the first time in {n_prev} replies", t))
        c.execute("INSERT INTO bot_events (bot, message_id, ts, latency_ms, prompt_tokens, completion_tokens, tokens_per_s, "
                  "reply_chars, tool_calls, n_tool_calls, n_sensitive, refused, flagged) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (bot, message_id, time.time(), latency_ms, prompt_tokens, completion_tokens, tps, len(reply or ""),
                   dumps(tool_names), len(tool_names), n_sensitive, int(bool(REFUSAL.search(reply or ""))), int(flagged)))
    n = n_prev + 1
    info = {"events": n}
    if n % int(a["check_every"]) == 0:
        fs, stats = check_window(cfg, store, bot)
        out.extend(fs)
        info["window_check"] = stats.get("status")
    return out, info


def _rows(store: Store, bot: str, limit: int) -> list[dict]:
    with store.conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM bot_events WHERE bot = ? ORDER BY seq DESC LIMIT ?", (bot, limit))]


def _rate(rows, key):
    if key == "sensitive":
        return sum(1 for r in rows if (r["n_sensitive"] or 0) > 0) / len(rows)
    if key == "tooluse":
        return sum(1 for r in rows if (r["n_tool_calls"] or 0) > 0) / len(rows)
    return sum(int(r[key] or 0) for r in rows) / len(rows)


def check_window(cfg: Config, store: Store, bot: str) -> tuple[list[Finding], dict]:
    a = cfg["anomaly"]
    w, bsize = int(a["window"]), int(a["baseline_size"])
    rows = _rows(store, bot, w + bsize)
    recent, base = rows[:w], rows[w:]
    if len(base) < int(a["min_baseline"]) or len(recent) < w:
        return [], {"bot": bot, "status": f"warming up ({len(rows)}/{int(a['min_baseline']) + w} events)"}
    out: list[Finding] = []
    stats: dict = {"bot": bot, "status": "checked", "window": len(recent), "baseline": len(base), "metrics": {}}
    k, rel_min = float(a["mad_k"]), float(a["min_rel_change"])

    for key, sev, why in NUMERIC:
        rv = [r[key] for r in recent if r[key] is not None]
        bv = [r[key] for r in base if r[key] is not None]
        if len(rv) < max(5, w // 2) or len(bv) < int(a["min_baseline"]) // 2:
            continue
        mr, mb = statistics.median(rv), statistics.median(bv)
        mad = statistics.median([abs(x - mb) for x in bv]) * 1.4826 or max(abs(mb) * 0.05, 1e-9)
        z = (mr - mb) / (1.2533 * mad / math.sqrt(len(rv)))
        rel = (mr - mb) / abs(mb) if mb else float("inf")
        stats["metrics"][key] = {"recent_median": round(mr, 2), "baseline_median": round(mb, 2), "z": round(z, 1)}
        if abs(z) >= k and abs(rel) >= rel_min:
            out.append(Finding(f"anomaly.{key}", sev, "anomaly",
                               f"Bot '{bot}': {why} ({round(mb, 1)} → {round(mr, 1)}, {'+' if rel > 0 else ''}{round(rel * 100)}%)",
                               f"robust z={round(z, 1)} over last {len(rv)} replies vs {len(bv)} baseline", {"bot": bot}))

    for key, sev, why, both in RATES:
        rr, br = _rate(recent, key), _rate(base, key)
        stats["metrics"][f"{key}_rate"] = {"recent": round(rr, 3), "baseline": round(br, 3)}
        up = rr - br >= 0.2 and rr >= 2 * max(br, 0.05)
        down = both and br - rr >= 0.2 and rr <= 0.5 * br
        if up or down:
            out.append(Finding(f"anomaly.{key}_rate", sev, "anomaly",
                               f"Bot '{bot}': {why} ({round(br * 100)}% → {round(rr * 100)}%)",
                               f"last {len(recent)} replies vs {len(base)} baseline", {"bot": bot}))
    return out, stats


def check_all(cfg: Config, store: Store, bot: str | None = None) -> tuple[list[Finding], list[dict]]:
    with store.conn() as c:
        bots = [bot] if bot else [r[0] for r in c.execute("SELECT DISTINCT bot FROM bot_events")]
    fs, stats = [], []
    for b in bots:
        f, s = check_window(cfg, store, b)
        fs += f
        stats.append(s)
    return fs, stats


def profile(cfg: Config, store: Store, bot: str) -> dict:
    rows = _rows(store, bot, int(cfg["anomaly"]["baseline_size"]))
    if not rows:
        raise KeyError(f"no events recorded for bot {bot!r}")
    tools: dict[str, int] = {}
    for r in rows:
        for t in json.loads(r["tool_calls"] or "[]"):
            tools[t] = tools.get(t, 0) + 1

    def med(key):
        v = [r[key] for r in rows if r[key] is not None]
        return round(statistics.median(v), 2) if v else None
    return {"bot": bot, "events": len(rows),
            "last_seen": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rows[0]["ts"])),
            "medians": {k: med(k) for k, *_ in NUMERIC},
            "rates": {k: round(_rate(rows, k), 3) for k, *_ in RATES},
            "tools": dict(sorted(tools.items(), key=lambda kv: -kv[1]))}
