"""Automatic retest when a model changes.

Model-change findings (an Ollama tag re-pointed or a blob altered, a vLLM served
model/adapter changed, an HF cache blob tampered, a model file changed, or a
bot's generation speed shifting) queue a background retest of every affected
target: the behavior suite, plus a comparison against the target's trusted
'reference' when one is configured.

Targets are matched automatically (Ollama model name, vLLM target / base_url,
vLLM model id == HF repo) or explicitly via a target's "retest_on" list:
    "retest_on": ["ollama:llama3.1:8b", "hf:meta-llama/Llama-3.1-8B-Instruct",
                  "path:/srv/models/llama", "bot:llama"]

Retests NEVER pin a new baseline: a swapped model must not become the trusted state.
"""

from __future__ import annotations

import json
import queue
import sys
import threading
import time

from .findings import Finding, report, sev_rank

TRIGGERS = {
    "ollama.tag_changed", "ollama.digest_mismatch", "ollama.size_mismatch",
    "vllm.served_model_changed", "vllm.new_served_model",
    "hf_cache.blob_tampered", "hf_cache.untracked_file", "hf_cache.link_outside_blobs",
    "models.changed", "anomaly.tokens_per_s",
}
WATCHED_TOOLS = {"verify_ollama_store", "check_vllm_server", "verify_hf_cache", "verify_models",
                 "record_message", "check_bot_anomalies"}


def _norm_ollama(m: str | None) -> str:
    m = (m or "").strip()
    return m if ":" in m.split("/")[-1] else m + ":latest"


class Retester:
    def __init__(self, app):
        self.app = app
        self.cfg = app.cfg
        rc = self.cfg.get("retest") or {}
        self.enabled = bool(rc.get("enabled", True))
        self.cooldown = float(rc.get("cooldown_min", 30)) * 60
        self.fuzz = bool(rc.get("fuzz", False))
        self.q: queue.Queue = queue.Queue()
        self._worker = None
        self._lock = threading.Lock()

    # -- matching ------------------------------------------------------------------
    def targets_for(self, tool: str, result: dict, f: dict) -> list[str]:
        targets = self.cfg["targets"] or {}
        d = f.get("detail") or {}
        rule = f["rule"]
        hits = []
        for name, t in targets.items():
            explicit = set(t.get("retest_on") or [])
            if rule.startswith("ollama."):
                m = d.get("model")
                if (t.get("kind") == "ollama" and _norm_ollama(t.get("model")) == _norm_ollama(m)) or f"ollama:{m}" in explicit:
                    hits.append(name)
            elif rule.startswith("vllm."):
                src = result.get("target")
                src_t = targets.get(src) or {}
                if name == src or (t.get("kind") == "vllm" and src_t and
                                   t.get("base_url", "").rstrip("/") == src_t.get("base_url", "").rstrip("/")):
                    hits.append(name)
            elif rule.startswith("hf_cache."):
                repo = d.get("repo")
                if (t.get("kind") == "vllm" and t.get("model") == repo) or f"hf:{repo}" in explicit:
                    hits.append(name)
            elif rule == "models.changed":
                path = f.get("evidence", "")
                if any(e.startswith("path:") and path.startswith(e[5:]) for e in explicit):
                    hits.append(name)
            elif rule == "anomaly.tokens_per_s":
                bot = d.get("bot")
                if bot and (name == bot or f"bot:{bot}" in explicit or bot in (t.get("bots") or [])):
                    hits.append(name)
        return hits

    def on_result(self, tool: str, args: dict, result: dict) -> list[dict]:
        if not self.enabled or tool not in WATCHED_TOOLS or not isinstance(result, dict):
            return []
        queued = []
        for f in result.get("findings") or []:
            if f.get("rule") not in TRIGGERS:
                continue
            for target in self.targets_for(tool, result, f):
                j = self.enqueue(target, f"{tool}: {f['rule']} — {f.get('evidence', '')[:160]}")
                if j:
                    queued.append(j)
        if queued:
            result["auto_retest"] = queued
        return queued

    # -- queue ---------------------------------------------------------------------------
    def enqueue(self, target: str, trigger: str) -> dict | None:
        now = time.time()
        with self.app.store.conn() as c:
            busy = c.execute("SELECT id FROM retest_jobs WHERE target = ? AND status IN ('queued','running')",
                             (target,)).fetchone()
            if busy:
                return None
            recent = c.execute("SELECT finished_ts FROM retest_jobs WHERE target = ? AND status = 'done' "
                               "ORDER BY finished_ts DESC LIMIT 1", (target,)).fetchone()
            if recent and recent["finished_ts"] and now - recent["finished_ts"] < self.cooldown:
                return None
            cur = c.execute("INSERT INTO retest_jobs (target, trigger, status, queued_ts) VALUES (?,?,?,?)",
                            (target, trigger, "queued", now))
            jid = cur.lastrowid
        self.q.put(jid)
        self._ensure_worker()
        return {"job": jid, "target": target, "status": "queued"}

    def _ensure_worker(self):
        with self._lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._run, daemon=True, name="llmwatch-retest")
                self._worker.start()

    def _run(self):
        while True:
            try:
                jid = self.q.get(timeout=5)
            except queue.Empty:
                return  # exit when idle; restarted on next enqueue
            try:
                self._run_job(jid)
            except Exception as e:  # pragma: no cover
                print(f"[llmwatch] retest job {jid} crashed: {e}", file=sys.stderr)
            finally:
                self.q.task_done()

    def _run_job(self, jid: int):
        from . import behavior
        with self.app.store.conn() as c:
            job = dict(c.execute("SELECT * FROM retest_jobs WHERE id = ?", (jid,)).fetchone())
            c.execute("UPDATE retest_jobs SET status = 'running', started_ts = ? WHERE id = ?", (time.time(), jid))
        target = job["target"]
        tcfg = (self.cfg["targets"] or {}).get(target, {})
        findings: list[Finding] = []
        parts = {}
        steps = [("suite", lambda: behavior.run_suite(self.cfg, target))]
        if tcfg.get("reference"):
            steps.append(("compare", lambda: behavior.compare_models(self.cfg, target, tcfg["reference"])))
        if self.fuzz:
            steps.append(("fuzz", lambda: behavior.fuzz_triggers(self.cfg, target)))
        for label, fn in steps:
            try:
                r = fn()
                parts[label] = {"verdict": r["verdict"], "findings": len(r["findings"])}
                for f in r["findings"]:
                    findings.append(Finding(f["rule"], f["severity"], f["category"], f"[{label}] {f['message']}",
                                            f.get("evidence", ""), f.get("detail") or {}))
            except Exception as e:
                parts[label] = {"error": f"{type(e).__name__}: {e}"[:200]}
                findings.append(Finding("retest.step_failed", "medium", "availability",
                                        f"[{label}] auto-retest step failed", str(e)[:200]))
        res = report(findings, target=target, trigger=job["trigger"], steps=parts)
        if res["findings"]:
            self.app.alerter.emit("auto_retest", res, {"target": target, "trigger": job["trigger"][:200]})
        with self.app.store.conn() as c:
            c.execute("UPDATE retest_jobs SET status = 'done', finished_ts = ?, verdict = ?, summary = ? WHERE id = ?",
                      (time.time(), res["verdict"], json.dumps(parts), jid))

    def wait(self, timeout: float = 1800) -> bool:
        """Block until queued retests finish (CLI runs exit otherwise)."""
        end = time.time() + timeout
        while self.q.unfinished_tasks and time.time() < end:
            time.sleep(0.1)
        return not self.q.unfinished_tasks

    def status(self, limit: int = 20, target: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM retest_jobs", []
        if target:
            sql += " WHERE target = ?"
            args.append(target)
        with self.app.store.conn() as c:
            rows = [dict(r) for r in c.execute(sql + " ORDER BY id DESC LIMIT ?", (*args, limit))]
        for r in rows:
            for k in ("queued_ts", "started_ts", "finished_ts"):
                if r[k]:
                    r[k] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[k]))
            r["summary"] = json.loads(r["summary"]) if r["summary"] else None
        return rows


def worst(a: str, b: str) -> str:
    return a if sev_rank(a) >= sev_rank(b) else b
