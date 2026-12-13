"""Alerting.

  * Hash-chained JSONL log: every record carries seq / prev / hash, so an edited,
    deleted or reordered entry breaks the chain (verify_alert_log). A head file
    records the latest hash to catch tail truncation.
  * Syslog copy (RFC 5424 over UDP / TCP / TLS) of every record, chain fields
    included, so the evidence also lives off-host.
  * Webhook grouping: the first high/critical alert of a group (detector + rule +
    room/bot/target) goes out immediately; repeats and lower severities wait for
    the periodic digest. Groups live in SQLite, so digests survive restarts and
    are never sent twice, even with several llmwatch processes.

Nothing here ever blocks the message path or raises into it.
"""

from __future__ import annotations

import json
import os
import queue
import socket
import ssl
import sys
import threading
import time
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any

from .config import Config
from .findings import SEVERITIES, sev_rank

GENESIS = "0" * 64
_proc_lock = threading.Lock()


def _canon(rec: dict) -> str:
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain_hash(prev: str, rec_without_hash: dict) -> str:
    return sha256((prev + "\n" + _canon(rec_without_hash)).encode()).hexdigest()


@contextmanager
def _file_lock(path: Path):
    """Cross-process exclusive lock (CLI + server may append concurrently)."""
    with _proc_lock:
        fh = open(path, "a+b")
        try:
            if os.name == "nt":  # pragma: no cover
                import msvcrt
                fh.seek(0)
                while True:
                    try:
                        msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                        break
                    except OSError:
                        time.sleep(0.05)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            yield
        finally:
            if os.name == "nt":  # pragma: no cover
                import msvcrt
                fh.seek(0)
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            fh.close()


def _last_line(path: Path) -> str | None:
    if not path.exists() or path.stat().st_size == 0:
        return None
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        block = min(size, 256 * 1024)
        f.seek(size - block)
        lines = [ln for ln in f.read().splitlines() if ln.strip()]
    return lines[-1].decode("utf-8", "replace") if lines else None


# =============================================================================
# Syslog
# =============================================================================
_SYSLOG_SEV = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6, "none": 6}


class SyslogForwarder:
    def __init__(self, scfg: dict):
        self.host = scfg["host"]
        self.port = int(scfg.get("port") or (6514 if scfg.get("protocol") == "tls" else 514))
        self.proto = scfg.get("protocol", "udp")
        self.facility = int(scfg.get("facility", 16))  # local0
        self.app = scfg.get("app_name", "llmwatch")
        self.ca_file = scfg.get("ca_file")
        self.hostname = socket.gethostname()
        self.q: queue.Queue = queue.Queue(maxsize=10000)
        self.sock = None
        self.sent = 0
        threading.Thread(target=self._run, daemon=True, name="llmwatch-syslog").start()

    def send(self, rec: dict):
        try:
            self.q.put_nowait(rec)
        except queue.Full:
            print("[llmwatch] syslog queue full; dropping record", file=sys.stderr)

    def format(self, rec: dict) -> bytes:
        pri = self.facility * 8 + _SYSLOG_SEV.get(rec.get("verdict", "info"), 6)
        ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        msgid = str(rec.get("detector", "-"))[:32].replace(" ", "_") or "-"
        body = _canon(rec)
        msg = f"<{pri}>1 {ts} {self.hostname} {self.app} {os.getpid()} {msgid} - {body}".encode()
        if self.proto == "udp" and len(msg) > 60000:
            short = {k: rec[k] for k in ("seq", "hash", "prev", "ts", "detector", "verdict") if k in rec}
            short["truncated"] = True
            short["top_finding"] = (rec.get("findings") or [{}])[0]
            msg = f"<{pri}>1 {ts} {self.hostname} {self.app} {os.getpid()} {msgid} - {_canon(short)}".encode()
        return msg

    def _connect(self):
        if self.proto == "udp":
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            return
        s = socket.create_connection((self.host, self.port), timeout=10)
        if self.proto == "tls":
            ctx = ssl.create_default_context(cafile=self.ca_file)
            s = ctx.wrap_socket(s, server_hostname=self.host)
        self.sock = s

    def _run(self):
        while True:
            rec = self.q.get()
            msg = self.format(rec)
            for attempt in range(3):
                try:
                    if self.sock is None:
                        self._connect()
                    if self.proto == "udp":
                        self.sock.sendto(msg, (self.host, self.port))
                    else:  # RFC 6587 octet-counting framing
                        self.sock.sendall(str(len(msg)).encode() + b" " + msg)
                    self.sent += 1
                    break
                except OSError as e:
                    try:
                        if self.sock:
                            self.sock.close()
                    except OSError:
                        pass
                    self.sock = None
                    if attempt == 2:
                        print(f"[llmwatch] syslog send failed: {e}", file=sys.stderr)
                    time.sleep(0.5 * (attempt + 1))
            self.q.task_done()

    def flush(self, timeout: float = 5):
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.02)


# =============================================================================
# Alerter
# =============================================================================
class Alerter:
    def __init__(self, cfg: Config, store=None):
        from .store import Store
        self.cfg = cfg
        self.store = store or Store(cfg)
        a = cfg["alerts"]
        self.log_path = Path(a["log_file"]).expanduser() if a.get("log_file") else cfg.state_path("alerts.jsonl")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.head_path = self.log_path.with_suffix(".head.json")
        self.lock_path = self.log_path.with_suffix(".lock")
        self.min_sev = a.get("min_severity", "high")
        self.webhook = a.get("webhook_url")
        self.fmt = a.get("webhook_format", "generic")
        self.interval = float(a.get("digest_interval_min", 60)) * 60
        self.syslog = SyslogForwarder(a["syslog"]) if (a.get("syslog") or {}).get("host") else None

    # -- record ------------------------------------------------------------------
    def emit(self, detector: str, result: dict, context: dict | None = None) -> dict | None:
        findings = result.get("findings") or []
        if not findings:
            return None
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "detector": detector,
               "verdict": result.get("verdict"), "findings": findings, "context": context or {}}
        try:
            rec = self._append(rec)
        except OSError as e:
            print(f"[llmwatch] alert log write failed: {e}", file=sys.stderr)
        print(f"[llmwatch] {detector}: {rec['verdict']} ({len(findings)} findings)", file=sys.stderr)
        from .metrics import METRICS
        METRICS.inc("llmwatch_alerts_total", {"detector": detector, "severity": rec.get("verdict") or "info"})
        if self.syslog:
            self.syslog.send(rec)
        try:
            from .drill import is_drill_context
            if is_drill_context(rec.get("context") or {}) and not (self.cfg.get("drill") or {}).get("page"):
                return rec  # drill traffic: logged + syslog (part of the test), never paged or digested
            self._group(rec)
        except Exception as e:  # grouping must never break detection
            print(f"[llmwatch] alert grouping failed: {e}", file=sys.stderr)
        return rec

    def _append(self, rec: dict) -> dict:
        with _file_lock(self.lock_path):
            last = _last_line(self.log_path)
            prev, seq = GENESIS, 0
            if last:
                try:
                    lr = json.loads(last)
                    if lr.get("type") == "checkpoint":
                        prev, seq = lr["last_hash"], int(lr["archived_through_seq"])
                    else:
                        prev, seq = lr.get("hash", GENESIS), int(lr.get("seq", 0))
                except (json.JSONDecodeError, ValueError):
                    prev = sha256(last.encode()).hexdigest()  # legacy / damaged tail: still chain onto it
            rec = {"seq": seq + 1, "prev": prev, **rec}
            rec["hash"] = chain_hash(prev, rec)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(_canon(rec) + "\n")
                f.flush()
                os.fsync(f.fileno())
            tmp = self.head_path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"seq": rec["seq"], "hash": rec["hash"], "ts": rec["ts"]}))
            os.replace(tmp, self.head_path)
        return rec

    # -- verification --------------------------------------------------------------
    def verify(self) -> dict:
        from .findings import Finding, report
        out: list[Finding] = []
        prev, expect_seq, n = GENESIS, 1, 0
        legacy = 0
        checkpoint = None
        if self.log_path.exists():
            with open(self.log_path, encoding="utf-8") as f:
                for lineno, line in enumerate(f, 1):
                    if not line.strip():
                        continue
                    try:
                        r = json.loads(line)
                    except json.JSONDecodeError:
                        out.append(Finding("alertlog.unparseable", "critical", "integrity",
                                           "Alert log line is not valid JSON", f"line {lineno}"))
                        prev = sha256(line.rstrip("\n").encode()).hexdigest()
                        continue
                    if r.get("type") == "checkpoint":
                        from .retention import sign
                        import hmac as _h
                        if lineno != 1:
                            out.append(Finding("alertlog.checkpoint_misplaced", "critical", "integrity",
                                               "A checkpoint record appears in the middle of the alert log", f"line {lineno}"))
                        if not _h.compare_digest(sign(self.cfg, r), r.get("mac", "")):
                            out.append(Finding("alertlog.checkpoint_forged", "critical", "integrity",
                                               "Alert log checkpoint signature is invalid — the log head was rewritten",
                                               r.get("archive", "")))
                        prev, expect_seq = r.get("last_hash", ""), int(r.get("archived_through_seq", 0)) + 1
                        checkpoint = r
                        continue
                    if "hash" not in r:
                        legacy += 1
                        prev = sha256(line.rstrip("\n").encode()).hexdigest()
                        continue
                    n += 1
                    body = {k: v for k, v in r.items() if k != "hash"}
                    if r.get("prev") != prev:
                        out.append(Finding("alertlog.chain_broken", "critical", "integrity",
                                           "Alert log chain broken — an entry before this one was removed, edited or reordered",
                                           f"line {lineno}, seq {r.get('seq')}"))
                    if chain_hash(r.get("prev", ""), body) != r["hash"]:
                        out.append(Finding("alertlog.entry_modified", "critical", "integrity",
                                           "Alert log entry content does not match its hash — it was edited",
                                           f"line {lineno}, seq {r.get('seq')}"))
                    if r.get("seq") != expect_seq and not (legacy and n == 1):
                        out.append(Finding("alertlog.seq_gap", "high", "integrity", "Sequence gap in alert log",
                                           f"line {lineno}: expected {expect_seq}, got {r.get('seq')}"))
                    expect_seq = int(r.get("seq", expect_seq)) + 1
                    prev = r["hash"]
        head = json.loads(self.head_path.read_text()) if self.head_path.exists() else None
        if head and head.get("hash") != prev:
            out.append(Finding("alertlog.head_mismatch", "critical", "integrity",
                               "Alert log ends before the recorded head — entries were truncated from the end",
                               f"head seq {head.get('seq')}, log ends at seq {expect_seq - 1}"))
        if self.syslog is None:
            out.append(Finding("alertlog.no_offhost_copy", "info", "config",
                               "No syslog destination configured — someone with access to this host could rewrite the "
                               "whole log and head consistently", str(self.log_path)))
        extra = {}
        if checkpoint:
            extra["archived_through_seq"] = checkpoint["archived_through_seq"]
            extra["latest_archive"] = checkpoint["archive"]
        return report(out, entries=n, legacy_unchained=legacy, head=head, log=str(self.log_path), **extra)

    # -- grouping & webhook ----------------------------------------------------------
    @staticmethod
    def group_key(rec: dict) -> tuple[str, str, str, str]:
        top = max(rec["findings"], key=lambda f: sev_rank(f.get("severity", "info")))
        ctx = rec.get("context") or {}
        subject = next((f"{k}={ctx[k]}" for k in ("room", "bot", "sender", "target", "server_name", "source", "path", "name",
                                                  "host", "session_id", "container")
                        if ctx.get(k)), "-")
        return f"{rec['detector']}|{top['rule']}|{subject}", rec["detector"], top["rule"], subject

    def _group(self, rec: dict):
        key, detector, rule, subject = self.group_key(rec)
        sev = rec.get("verdict") or "info"
        top = max(rec["findings"], key=lambda f: sev_rank(f.get("severity", "info")))
        now = time.time()
        send_now = False
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM alert_groups WHERE gkey = ? AND digested = 0", (key,)).fetchone()
            if row is None:
                send_now = sev_rank(sev) >= sev_rank(self.min_sev)
                c.execute("INSERT INTO alert_groups (gkey, detector, rule, subject, max_sev, count, first_ts, last_ts, "
                          "sample, first_seq, immediate_sent, digested) VALUES (?,?,?,?,?,?,?,?,?,?,?,0)",
                          (key, detector, rule, subject, sev, 1, now, now, top.get("message", "")[:300],
                           rec.get("seq"), int(send_now)))
            else:
                worse = sev if sev_rank(sev) > sev_rank(row["max_sev"]) else row["max_sev"]
                # escalation inside an open group (e.g. medium -> critical) is sent immediately too
                send_now = sev_rank(sev) >= sev_rank(self.min_sev) and sev_rank(sev) > sev_rank(row["max_sev"])
                c.execute("UPDATE alert_groups SET count = count + 1, last_ts = ?, max_sev = ?, "
                          "immediate_sent = immediate_sent + ? WHERE id = ?", (now, worse, int(send_now), row["id"]))
        if send_now and self.webhook:
            summary = (f"llmwatch [{sev.upper()}] {detector}: {top['message']}"
                       + (f" ({subject})" if subject != "-" else "")
                       + (f" (+{len(rec['findings']) - 1} more)" if len(rec["findings"]) > 1 else ""))
            threading.Thread(target=self._post, args=(summary, {"type": "alert", **rec}), daemon=True).start()

    def digest(self, force: bool = False) -> dict:
        """Close all open groups and send one summary of anything not already sent in full."""
        now = time.time()
        with self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            last = c.execute("SELECT v FROM meta WHERE k = 'last_digest'").fetchone()
            last_ts = float(last["v"]) if last else 0.0
            if not last:  # first run: start the clock instead of sending immediately
                c.execute("INSERT INTO meta (k, v) VALUES ('last_digest', ?)", (str(now),))
                if not force:
                    return {"sent": False, "reason": "digest clock started"}
            if not force and now - last_ts < self.interval:
                return {"sent": False, "reason": f"next digest in {int((self.interval - (now - last_ts)) / 60)} min"}
            rows = [dict(r) for r in c.execute("SELECT * FROM alert_groups WHERE digested = 0")]
            c.execute("UPDATE alert_groups SET digested = 1 WHERE digested = 0")
            c.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('last_digest', ?)", (str(now),))
        pending = [r for r in rows if not (r["immediate_sent"] and r["count"] == 1)]
        pending.sort(key=lambda r: (sev_rank(r["max_sev"]), r["count"]), reverse=True)
        if not pending:
            return {"sent": False, "reason": "nothing new", "groups_closed": len(rows)}
        since = time.strftime("%H:%M", time.localtime(last_ts or min(r["first_ts"] for r in rows)))
        lines = [f"llmwatch digest since {since}: {sum(r['count'] for r in pending)} alerts in {len(pending)} groups"]
        for r in pending[:25]:
            tag = " (first one already sent)" if r["immediate_sent"] else ""
            lines.append(f"• [{r['max_sev'].upper()}] {r['detector']} {r['rule']} {'' if r['subject'] == '-' else r['subject']}"
                         f" ×{r['count']} ({time.strftime('%H:%M', time.localtime(r['first_ts']))}–"
                         f"{time.strftime('%H:%M', time.localtime(r['last_ts']))}){tag}: {r['sample'][:120]}")
        if len(pending) > 25:
            lines.append(f"… and {len(pending) - 25} more groups (recent_alerts for details)")
        text = "\n".join(lines)
        if self.webhook:
            self._post(text, {"type": "digest", "groups": pending})
        return {"sent": bool(self.webhook), "groups": len(pending), "text": text}

    def _post(self, summary: str, payload: dict) -> None:
        if self.fmt == "slack":
            body, ctype = json.dumps({"text": summary}).encode(), "application/json"
        elif self.fmt == "discord":
            body, ctype = json.dumps({"content": summary[:1900]}).encode(), "application/json"
        elif self.fmt == "ntfy":
            body, ctype = summary.encode(), "text/plain"
        else:
            body, ctype = json.dumps({"summary": summary, **payload}, default=str).encode(), "application/json"
        try:
            req = urllib.request.Request(self.webhook, data=body, headers={"Content-Type": ctype}, method="POST")
            urllib.request.urlopen(req, timeout=10).read()
        except Exception as e:
            print(f"[llmwatch] webhook failed: {e}", file=sys.stderr)

    # -- reading ---------------------------------------------------------------------
    def recent(self, limit: int = 50, min_severity: str = "info", detector: str | None = None) -> list[dict]:
        if not self.log_path.exists():
            return []
        out: list[dict] = []
        with open(self.log_path, encoding="utf-8") as f:
            lines = f.readlines()
        for line in reversed(lines):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("type") == "checkpoint":
                continue
            if sev_rank(rec.get("verdict", "info")) < sev_rank(min_severity):
                continue
            if detector and rec.get("detector") != detector:
                continue
            out.append(rec)
            if len(out) >= limit:
                break
        return out


class MaintenanceScheduler:
    """Daily retention pruning inside the long-lived server (first run after 10 min)."""

    def __init__(self, app, first_s: float = 600, every_s: float = 86400):
        self.app, self.first, self.every = app, first_s, every_s

    def start(self):
        threading.Thread(target=self._run, daemon=True, name="llmwatch-maintenance").start()
        return self

    def _run(self):
        time.sleep(self.first)
        while True:
            try:
                from .retention import prune
                r = prune(self.app)
                self._monthly_report()
                print(f"[llmwatch] pruned {sum(r['rows'].values())} rows, archived {r['alert_log'].get('archived', 0)} alerts",
                      file=sys.stderr)
            except Exception as e:
                print(f"[llmwatch] prune failed: {e}", file=sys.stderr)
            time.sleep(self.every)


    def _monthly_report(self):
        import json as _j
        with self.app.store.conn() as c:
            row = c.execute("SELECT v FROM meta WHERE k = 'last_rule_report'").fetchone()
            last = float(row["v"]) if row else 0
            if not row:
                c.execute("INSERT INTO meta (k, v) VALUES ('last_rule_report', ?)", (str(time.time()),))
                return
        if time.time() - last < 30 * 86400:
            return
        text = self.app.feedback.report_text(30)
        if self.app.alerter.webhook:
            self.app.alerter._post(text, {"type": "rule_report", "report": _j.loads(_j.dumps(self.app.feedback.rule_report(30)))})
        with self.app.store.conn() as c:
            c.execute("INSERT OR REPLACE INTO meta (k, v) VALUES ('last_rule_report', ?)", (str(time.time()),))


class DigestScheduler:
    """Runs inside long-lived server processes (stdio or HTTP)."""

    def __init__(self, alerter: Alerter, tick_s: float = 60):
        self.alerter, self.tick = alerter, tick_s
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._run, daemon=True, name="llmwatch-digest").start()
        return self

    def _run(self):
        while not self._stop.wait(self.tick):
            try:
                self.alerter.digest()
            except Exception as e:
                print(f"[llmwatch] digest failed: {e}", file=sys.stderr)

    def stop(self):
        self._stop.set()


def valid_severity(s: Any) -> str:
    return s if s in SEVERITIES else "info"
