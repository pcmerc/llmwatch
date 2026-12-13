"""False-positive feedback, scoped suppressions, and the noisy-rule report.

An admin marks an alert "not a threat" (fp) or "confirmed" (tp). An fp mark can
also create a suppression for that rule — scoped to the same subject (room, bot,
target …) or everywhere — for N days. Suppressed findings are taken out of
results before responses and alerting act on them, but they're listed under
"suppressed" so nothing disappears silently, and each suppression counts its hits.
"""

from __future__ import annotations

import json
import time

from .findings import sev_rank

SCHEMA = """
CREATE TABLE IF NOT EXISTS suppressions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT NOT NULL, subject TEXT NOT NULL,
  created_ts REAL, expires_ts REAL, note TEXT, created_by TEXT, hits INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS feedback (
  id INTEGER PRIMARY KEY AUTOINCREMENT, alert_seq INTEGER, rule TEXT, subject TEXT, verdict TEXT, ts REAL, note TEXT
);
CREATE INDEX IF NOT EXISTS idx_feedback_rule ON feedback(rule);
"""
SUBJECT_KEYS = ("room", "bot", "sender", "target", "server_name", "source", "path", "name", "host", "tool_name",
                "session_id", "container")


def subject_of(ctx: dict) -> str:
    return next((f"{k}={ctx[k]}" for k in SUBJECT_KEYS if ctx.get(k)), "-")


class Feedback:
    def __init__(self, app):
        self.app = app
        with app.store.conn() as c:
            c.executescript(SCHEMA)
        self._cache: tuple[float, list[dict]] = (0.0, [])

    def _active(self) -> list[dict]:
        now = time.time()
        if now - self._cache[0] < 5:
            return self._cache[1]
        with self.app.store.conn() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM suppressions WHERE expires_ts IS NULL OR expires_ts > ?", (now,))]
        self._cache = (now, rows)
        return rows

    # -- applied to every (non-quiet) tool result -----------------------------------------
    def apply(self, args: dict, res: dict) -> None:
        if not isinstance(res, dict) or not res.get("findings"):
            return
        active = self._active()
        if not active:
            return
        subj = subject_of(args or {})
        keep, gone, hits = [], [], {}
        for f in res["findings"]:
            s = next((s for s in active if (s["rule"] == f["rule"] or (s["rule"].endswith("*") and f["rule"].startswith(s["rule"][:-1])))
                      and s["subject"] in ("*", subj)), None)
            if s:
                gone.append({**f, "suppressed_by": s["id"]})
                hits[s["id"]] = hits.get(s["id"], 0) + 1
            else:
                keep.append(f)
        if not gone:
            return
        res["findings"] = keep
        res["suppressed"] = gone
        res["verdict"] = max((f["severity"] for f in keep), key=sev_rank, default="none")
        res["suspicious"] = any(sev_rank(f["severity"]) >= sev_rank("medium") for f in keep)
        with self.app.store.conn() as c:
            c.executemany("UPDATE suppressions SET hits = hits + ? WHERE id = ?", [(n, i) for i, n in hits.items()])

    # -- admin actions -------------------------------------------------------------------------
    def _alert(self, seq: int) -> dict:
        for line in reversed(self.app.alerter.log_path.read_text(encoding="utf-8").splitlines()):
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("seq") == seq:
                return r
        raise KeyError(f"no alert with seq {seq} in the live log")

    def mark(self, seq: int, verdict: str, note: str = "", suppress_days: float = 0, scope: str = "subject",
             by: str = "admin") -> dict:
        if verdict not in ("fp", "tp"):
            raise ValueError("verdict must be 'fp' (not a threat) or 'tp' (confirmed)")
        if scope not in ("subject", "everywhere"):
            raise ValueError("scope must be 'subject' or 'everywhere'")
        a = self._alert(int(seq))
        subj = subject_of(a.get("context") or {})
        rules = sorted({f["rule"] for f in a["findings"]})
        now = time.time()
        made = []
        with self.app.store.conn() as c:
            c.executemany("INSERT INTO feedback (alert_seq, rule, subject, verdict, ts, note) VALUES (?,?,?,?,?,?)",
                          [(seq, r, subj, verdict, now, note[:300]) for r in rules])
            if verdict == "fp" and suppress_days:
                for r in rules:
                    cur = c.execute("INSERT INTO suppressions (rule, subject, created_ts, expires_ts, note, created_by) "
                                    "VALUES (?,?,?,?,?,?)", (r, "*" if scope == "everywhere" else subj, now,
                                                             now + float(suppress_days) * 86400, note[:300], by))
                    made.append(cur.lastrowid)
        self._cache = (0.0, [])
        return {"alert": seq, "verdict": verdict, "rules": rules, "subject": subj, "suppressions_created": made}

    def suppress(self, rule: str, subject: str = "*", days: float | None = 30, note: str = "", by: str = "admin") -> dict:
        now = time.time()
        with self.app.store.conn() as c:
            cur = c.execute("INSERT INTO suppressions (rule, subject, created_ts, expires_ts, note, created_by) VALUES (?,?,?,?,?,?)",
                            (rule, subject or "*", now, now + days * 86400 if days else None, note[:300], by))
        self._cache = (0.0, [])
        return {"id": cur.lastrowid, "rule": rule, "subject": subject or "*", "days": days}

    def list(self, include_expired: bool = False) -> list[dict]:
        with self.app.store.conn() as c:
            sql = "SELECT * FROM suppressions" + ("" if include_expired else " WHERE expires_ts IS NULL OR expires_ts > ?")
            rows = [dict(r) for r in c.execute(sql + " ORDER BY id DESC", () if include_expired else (time.time(),))]
        for r in rows:
            for k in ("created_ts", "expires_ts"):
                r[k] = time.strftime("%Y-%m-%d %H:%M", time.localtime(r[k])) if r[k] else None
        return rows

    def remove(self, sid: int) -> dict:
        with self.app.store.conn() as c:
            n = c.execute("DELETE FROM suppressions WHERE id = ?", (int(sid),)).rowcount
        if not n:
            raise KeyError(f"no suppression {sid}")
        self._cache = (0.0, [])
        return {"removed": int(sid)}

    # -- report ------------------------------------------------------------------------------------
    def rule_report(self, days: float = 30) -> dict:
        since = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - days * 86400))
        stats: dict[str, dict] = {}
        for a in self.app.alerter.recent(100000, "info"):
            if a.get("ts", "") < since:
                break
            subj = subject_of(a.get("context") or {})
            for f in a.get("findings", []):
                s = stats.setdefault(f["rule"], {"rule": f["rule"], "alerts": 0, "subjects": set(), "fp": 0, "tp": 0,
                                                 "suppressed_hits": 0, "max_severity": "info"})
                s["alerts"] += 1
                s["subjects"].add(subj)
                if sev_rank(f["severity"]) > sev_rank(s["max_severity"]):
                    s["max_severity"] = f["severity"]
        with self.app.store.conn() as c:
            for r in c.execute("SELECT rule, verdict, COUNT(*) n FROM feedback WHERE ts > ? GROUP BY rule, verdict",
                               (time.time() - days * 86400,)):
                s = stats.setdefault(r["rule"], {"rule": r["rule"], "alerts": 0, "subjects": set(), "fp": 0, "tp": 0,
                                                 "suppressed_hits": 0, "max_severity": "info"})
                s[r["verdict"]] += r["n"]
            for r in c.execute("SELECT rule, SUM(hits) h FROM suppressions GROUP BY rule"):
                if r["rule"] in stats:
                    stats[r["rule"]]["suppressed_hits"] = r["h"] or 0
        rows = []
        for s in stats.values():
            s["subjects"] = len(s["subjects"])
            judged = s["fp"] + s["tp"]
            s["fp_rate"] = round(s["fp"] / judged, 2) if judged else None
            s["noisy"] = (s["fp"] >= 3 and (s["fp_rate"] or 0) >= 0.5) or s["suppressed_hits"] >= 20
            rows.append(s)
        rows.sort(key=lambda s: (s["noisy"], s["fp"], s["alerts"]), reverse=True)
        return {"days": days, "rules": rows, "noisy": [r["rule"] for r in rows if r["noisy"]]}

    def report_text(self, days: float = 30) -> str:
        r = self.rule_report(days)
        lines = [f"llmwatch rule report, last {int(days)} days: {len(r['rules'])} rules fired, {len(r['noisy'])} look noisy"]
        for s in r["rules"][:15]:
            lines.append(f"• {s['rule']}: {s['alerts']} alerts, {s['subjects']} subjects, fp {s['fp']} / tp {s['tp']}"
                         + (f", {s['suppressed_hits']} suppressed" if s["suppressed_hits"] else "") + (" — NOISY" if s["noisy"] else ""))
        return "\n".join(lines)
