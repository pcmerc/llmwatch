"""Responses short of blocking.

llmwatch never acts inside the lounge. When an action is enabled in config
(responses.*) and a finding qualifies, the tool result carries an "actions" list
the lounge carries out:

  hold_message        keep a flagged message out of bots' context until an admin decides
  require_confirmation a human approves a flagged tool call before it runs
  pause_bot           stop generating for a bot (worm, model swap, leaked canary/secret)
  rotate_canary       a canary leaked: swap the returned new line into the bot's system prompt

preflight_context then reports held messages ("exclude_from_context") and paused
bots ("do_not_generate"). Admins resolve holds/pauses with release_hold / resume_bot
(or the /admin page). Everything is advisory: "blocked" stays false.
"""

from __future__ import annotations

import json
import time

from .findings import sev_rank


def _rule_match(rule: str, prefixes: list[str]) -> bool:
    return not prefixes or any(rule.startswith(p) for p in prefixes)


class Responder:
    def __init__(self, app):
        self.app = app
        self.r = app.cfg.get("responses") or {}

    def _on(self, name: str) -> dict | None:
        c = self.r.get(name) or {}
        return c if c.get("enabled") else None

    # -- state ------------------------------------------------------------------------
    def is_paused(self, bot: str) -> dict | None:
        with self.app.store.conn() as c:
            row = c.execute("SELECT * FROM paused_bots WHERE bot = ? AND status = 'paused'", (bot,)).fetchone()
            return dict(row) if row else None

    def held(self, ids: list[str]) -> list[dict]:
        if not ids:
            return []
        with self.app.store.conn() as c:
            q = f"SELECT * FROM holds WHERE status = 'held' AND message_id IN ({','.join('?' * len(ids))})"
            return [dict(r) for r in c.execute(q, ids)]

    def hold(self, mid: str, room: str, sender: str, reason: str, rules: list[str]) -> bool:
        with self.app.store.conn() as c:
            if c.execute("SELECT 1 FROM holds WHERE message_id = ?", (mid,)).fetchone():
                return False
            c.execute("INSERT INTO holds (message_id, room, sender, reason, rules, ts, status) VALUES (?,?,?,?,?,?,'held')",
                      (mid, room, sender, reason[:300], json.dumps(rules), time.time()))
        return True

    def pause(self, bot: str, reason: str, rule: str) -> bool:
        with self.app.store.conn() as c:
            row = c.execute("SELECT status FROM paused_bots WHERE bot = ?", (bot,)).fetchone()
            if row and row["status"] == "paused":
                return False
            c.execute("INSERT OR REPLACE INTO paused_bots (bot, reason, rule, ts, status, resumed_ts) "
                      "VALUES (?,?,?,?,'paused',NULL)", (bot, reason[:300], rule, time.time()))
        return True

    def list_holds(self, status: str = "held", limit: int = 100) -> list[dict]:
        with self.app.store.conn() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM holds WHERE status = ? ORDER BY ts DESC LIMIT ?", (status, limit))]
        for r in rows:
            r["rules"] = json.loads(r["rules"] or "[]")
            r["ts"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
        return rows

    def decide_hold(self, mid: str, decision: str) -> dict:
        if decision not in ("release", "drop"):
            raise ValueError("decision must be 'release' or 'drop'")
        with self.app.store.conn() as c:
            n = c.execute("UPDATE holds SET status = ?, decided_ts = ? WHERE message_id = ? AND status = 'held'",
                          ("released" if decision == "release" else "dropped", time.time(), mid)).rowcount
        if not n:
            raise KeyError(f"no held message {mid!r}")
        return {"message_id": mid, "status": "released" if decision == "release" else "dropped"}

    def list_paused(self) -> list[dict]:
        with self.app.store.conn() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM paused_bots WHERE status = 'paused' ORDER BY ts DESC")]
        for r in rows:
            r["ts"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"]))
        return rows

    def resume(self, bot: str) -> dict:
        with self.app.store.conn() as c:
            n = c.execute("UPDATE paused_bots SET status = 'resumed', resumed_ts = ? WHERE bot = ? AND status = 'paused'",
                          (time.time(), bot)).rowcount
        if not n:
            raise KeyError(f"bot {bot!r} is not paused")
        return {"bot": bot, "status": "resumed"}

    # -- policy -------------------------------------------------------------------------
    def apply(self, tool: str, args: dict, res: dict) -> None:
        if not isinstance(res, dict) or "findings" not in res:
            return
        findings = res["findings"]
        actions: list[dict] = []

        if tool == "record_message":
            mid, room, sender, stype = (args.get(k) for k in ("message_id", "room", "sender", "sender_type"))
            if stype == "bot" and self.is_paused(sender):
                findings.append({"rule": "response.paused_bot_replied", "severity": "medium", "category": "response",
                                 "message": f"Bot '{sender}' replied while paused — the lounge didn't honor the pause",
                                 "evidence": mid})
            h = self._on("hold_message")
            if h:
                hits = [f for f in findings if sev_rank(f["severity"]) >= sev_rank(h.get("min_severity", "high"))
                        and _rule_match(f["rule"], h.get("rules") or [])
                        and not f["rule"].startswith(("split.context.", "propagation.exposed", "response."))]
                if hits:
                    reason = hits[0]["message"]
                    if self.hold(mid, room, sender, reason, [f["rule"] for f in hits]):
                        actions.append({"action": "hold_message", "message_id": mid, "reason": reason})
                for f in findings:  # a split attack found in a bot's context: hold the message that completed it
                    done = (f.get("detail") or {}).get("completed_by")
                    if f["rule"].startswith("split.context.") and done and \
                            sev_rank(f["severity"]) >= sev_rank(h.get("min_severity", "high")):
                        if self.hold(done, room, "?", f["message"], [f["rule"]]):
                            actions.append({"action": "hold_message", "message_id": done, "reason": f["message"]})

        if tool in ("scan_tool_call", "audit_command") and (tool == "scan_tool_call" or args.get("phase", "before") == "before"):
            cc = self._on("confirm_tool_call")
            v = res.get("verdict", "none")
            if cc and v != "none" and sev_rank(v) >= sev_rank(cc.get("min_severity", "medium")):
                actions.append({"action": "require_confirmation",
                                **({"tool": args.get("tool_name")} if tool == "scan_tool_call" else {"command": res.get("command")}),
                                "reason": max(findings, key=lambda f: sev_rank(f["severity"]))["message"]})

        p = self._on("pause_bot")
        if p and tool in ("record_message", "check_bot_anomalies", "scan_message", "audit_command"):
            for f in findings:
                if sev_rank(f["severity"]) < sev_rank(p.get("min_severity", "medium")) or \
                        not _rule_match(f["rule"], p.get("rules") or []):
                    continue
                d = f.get("detail") or {}
                bots = list(d.get("bots") or ([d["bot"]] if d.get("bot") else []))
                if not bots and tool == "record_message" and args.get("sender_type") == "bot":
                    bots = [args.get("sender")]
                if not bots and tool == "audit_command" and args.get("bot"):
                    bots = [args.get("bot")]
                for b in bots:
                    if b and self.pause(b, f["message"], f["rule"]):
                        actions.append({"action": "pause_bot", "bot": b, "reason": f["message"]})

        rc = self._on("rotate_canary")
        if rc:
            done = set()
            for f in findings:
                d = f.get("detail") or {}
                label = d.get("label")
                if f["rule"] == "canary.leak" and label and not d.get("retired") and label != "static" and label not in done:
                    done.add(label)
                    new = self.app.rt.canaries.rotate(label)
                    actions.append({"action": "rotate_canary", "label": label,
                                    "system_prompt_line": new["system_prompt_line"],
                                    "note": "Replace the old canary line in this bot's system prompt with this one."})

        if tool == "preflight_context":
            bot = args.get("bot")
            paused = self.is_paused(bot) if bot else None
            if paused:
                actions.append({"action": "do_not_generate", "bot": bot, "reason": paused["reason"]})
                findings.append({"rule": "response.bot_paused", "severity": "info", "category": "response",
                                 "message": f"Bot '{bot}' is paused: {paused['reason']}", "evidence": paused["rule"]})
            held = self.held(list(dict.fromkeys(args.get("context_ids") or [])))
            if held:
                actions.append({"action": "exclude_from_context", "message_ids": [h["message_id"] for h in held],
                                "reason": "held for admin review"})

        if actions:
            res["actions"] = actions
            res["advisory"] = True
        res["verdict"] = max_severity_dicts(findings)
        res["suspicious"] = any(sev_rank(f["severity"]) >= sev_rank("medium") for f in findings)


def max_severity_dicts(findings: list[dict]) -> str:
    return max((f["severity"] for f in findings), key=sev_rank, default="none")

