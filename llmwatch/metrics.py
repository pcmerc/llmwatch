"""Prometheus metrics at GET /metrics (bearer token with role metrics or admin).

Counters are in-process (reset on restart, as Prometheus expects); gauges are
read from the store at scrape time.
"""

from __future__ import annotations

import json
import threading
import time

from . import __version__

BUCKETS = (0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30)


class Metrics:
    def __init__(self):
        self.lock = threading.Lock()
        self.counters: dict[tuple, float] = {}
        self.hist: dict[tuple, list] = {}
        self.started = time.time()

    def inc(self, name: str, labels: dict | None = None, v: float = 1):
        k = (name, tuple(sorted((labels or {}).items())))
        with self.lock:
            self.counters[k] = self.counters.get(k, 0) + v

    def observe(self, name: str, seconds: float, labels: dict | None = None):
        k = (name, tuple(sorted((labels or {}).items())))
        with self.lock:
            h = self.hist.setdefault(k, [[0] * len(BUCKETS), 0.0, 0])
            for i, b in enumerate(BUCKETS):
                if seconds <= b:
                    h[0][i] += 1
            h[1] += seconds
            h[2] += 1

    @staticmethod
    def _lbl(labels) -> str:
        if not labels:
            return ""
        esc = lambda v: str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")  # noqa: E731
        return "{" + ",".join(f'{k}="{esc(v)}"' for k, v in labels) + "}"

    def render(self, app) -> str:
        out = ["# HELP llmwatch_build_info llmwatch version", "# TYPE llmwatch_build_info gauge",
               f'llmwatch_build_info{{version="{__version__}"}} 1',
               "# TYPE llmwatch_uptime_seconds gauge", f"llmwatch_uptime_seconds {time.time() - self.started:.0f}"]
        with self.lock:
            names = sorted({k[0] for k in self.counters})
            for n in names:
                out.append(f"# TYPE {n} counter")
                for (nm, labels), v in sorted(self.counters.items()):
                    if nm == n:
                        out.append(f"{n}{self._lbl(labels)} {v:g}")
            for n in sorted({k[0] for k in self.hist}):
                out.append(f"# TYPE {n} histogram")
                for (nm, labels), (b, s, c) in sorted(self.hist.items()):
                    if nm != n:
                        continue
                    for i, edge in enumerate(BUCKETS):
                        out.append(f"{n}_bucket{self._lbl(labels + (('le', str(edge)),))} {b[i]}")
                    out.append(f"{n}_bucket{self._lbl(labels + (('le', '+Inf'),))} {c}")
                    out.append(f"{n}_sum{self._lbl(labels)} {s:.4f}")
                    out.append(f"{n}_count{self._lbl(labels)} {c}")
        out += self._gauges(app)
        return "\n".join(out) + "\n"

    def _gauges(self, app) -> list[str]:
        g = []
        now = time.time()
        with app.store.conn() as c:
            paused = c.execute("SELECT COUNT(*) FROM paused_bots WHERE status = 'paused'").fetchone()[0]
            held = c.execute("SELECT COUNT(*) FROM holds WHERE status = 'held'").fetchone()[0]
            g += ["# TYPE llmwatch_paused_bots gauge", f"llmwatch_paused_bots {paused}",
                  "# TYPE llmwatch_held_messages gauge", f"llmwatch_held_messages {held}",
                  "# TYPE llmwatch_retest_jobs gauge"]
            for r in c.execute("SELECT status, COUNT(*) n FROM retest_jobs GROUP BY status"):
                g.append(f'llmwatch_retest_jobs{{status="{r["status"]}"}} {r["n"]}')
            g.append("# TYPE llmwatch_egress_agent_last_report_age_seconds gauge")
            for r in c.execute("SELECT host, last_ts FROM egress_hosts"):
                g.append(f'llmwatch_egress_agent_last_report_age_seconds{{host="{r["host"]}"}} {now - r["last_ts"]:.0f}')
            d = c.execute("SELECT v FROM meta WHERE k = 'last_drill'").fetchone()
            sup = c.execute("SELECT COUNT(*) FROM suppressions WHERE expires_ts IS NULL OR expires_ts > ?", (now,)).fetchone()[0]
            g += ["# TYPE llmwatch_suppressions_active gauge", f"llmwatch_suppressions_active {sup}"]
        if d:
            dv = json.loads(d["v"])
            g += ["# TYPE llmwatch_last_drill_timestamp_seconds gauge", f"llmwatch_last_drill_timestamp_seconds {dv['ts']:.0f}",
                  "# TYPE llmwatch_last_drill_ok gauge", f"llmwatch_last_drill_ok {1 if dv['ok'] else 0}"]
        head = app.alerter.head_path
        if head.exists():
            g += ["# TYPE llmwatch_alert_log_seq gauge", f"llmwatch_alert_log_seq {json.loads(head.read_text()).get('seq', 0)}"]
        return g


METRICS = Metrics()
