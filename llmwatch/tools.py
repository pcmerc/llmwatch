"""Tool registry: one place that defines every llmwatch tool (schema + handler).
Used by the MCP server and the CLI."""

from __future__ import annotations

import json
import time
from typing import Any, Callable

from . import anomaly, audit, behavior, corpus, integrity, lineage
from .alerts import Alerter
from .config import Config
from .findings import Finding, report, sev_rank
from .commands import CommandAudit
from .egress import Egress
from .feedback import Feedback
from .metrics import METRICS
from .privacy import Privacy
from .guard import Guard
from .images import ImageScanner
from .integrity import MODEL_EXTS
from .responses import Responder
from .retest import Retester
from .runtime import RuntimeMonitor
from .store import Store
from .window import Entry, WindowScanner

S = lambda **props: {"type": "object", "properties": props}  # noqa: E731
STR = {"type": "string"}
BOOL = {"type": "boolean"}
INT = {"type": "integer"}
STRLIST = {"type": "array", "items": {"type": "string"}}
TARGET = {"description": "Target name from config 'targets', or an inline object "
                         "{kind: ollama|openai|vllm, base_url, model, api_key?}",
          "oneOf": [{"type": "string"}, {"type": "object"}]}
GUARD_OPT = {"type": "string", "enum": ["auto", "always", "never"],
             "description": "Guard-model second opinion: 'auto' follows the guard.mode policy in config"}


class LLMWatch:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.store = Store(cfg)
        self.alerter = Alerter(cfg, self.store)
        self.rt = RuntimeMonitor(cfg)
        self.guard = Guard(cfg)
        self.retester = Retester(self)
        self.windows = WindowScanner(cfg, self.rt)
        self.responder = Responder(self)
        self.images = ImageScanner(cfg, self.rt)
        self.egress = Egress(cfg, self.store)
        self.privacy = Privacy(cfg, self.store)
        self.feedback = Feedback(self)
        self.commands = CommandAudit(self)
        self.tools: dict[str, dict] = {}
        self.auth = None  # set by the HTTP server (doctor reads it)
        self._register()

    def tool(self, name: str, description: str, schema: dict, required: list[str] | None = None,
             read_only: bool = True, alert: bool = True):
        def deco(fn: Callable[..., dict]):
            sc = dict(schema)
            if required:
                sc["required"] = required
            self.tools[name] = {"name": name, "description": description, "inputSchema": sc,
                                "annotations": {"readOnlyHint": read_only, "openWorldHint": False},
                                "fn": fn, "alert": alert}
            return fn
        return deco

    def call(self, name: str, args: dict[str, Any] | None, quiet: bool = False) -> dict:
        """quiet=True: read for display (admin page) — no alerts, responses or retests."""
        if name not in self.tools:
            raise KeyError(f"unknown tool {name!r}")
        t = self.tools[name]
        t0 = time.time()
        try:
            res = t["fn"](**(args or {}))
        except Exception:
            METRICS.inc("llmwatch_tool_errors_total", {"tool": name})
            raise
        finally:
            METRICS.observe("llmwatch_tool_seconds", time.time() - t0, {"tool": name})
        if quiet:
            return res
        METRICS.inc("llmwatch_tool_calls_total", {"tool": name})
        self.feedback.apply(args or {}, res)
        if isinstance(res, dict):
            for f in res.get("findings") or []:
                METRICS.inc("llmwatch_findings_total", {"rule": f.get("rule", "?"), "severity": f.get("severity", "?")})
            if res.get("suppressed"):
                METRICS.inc("llmwatch_findings_suppressed_total", None, len(res["suppressed"]))
        self.responder.apply(name, args or {}, res)
        if t["alert"] and isinstance(res, dict) and res.get("findings"):
            ctx = {k: v for k, v in (args or {}).items() if k in ("source", "tool_name", "target", "path", "name",
                                                                   "server_name", "suspect", "message_id", "room",
                                                                   "sender", "bot", "host", "session_id", "container")}
            self.alerter.emit(name, res, ctx)
        self.retester.on_result(name, args or {}, res)
        return res

    def _window_guard(self, entries, kind: str, use_guard: str, extra: dict) -> list[Finding]:
        """Guard-model pass over a whole window — only when the window holds untrusted
        content (another bot / external), nothing in it is already flagged, and the policy allows."""
        win = self.windows
        if (kind not in win.guard_on or use_guard == "never" or len(entries) < 2
                or not (self.guard.enabled or use_guard == "always")):
            return []
        if any(e.flagged for e in entries) or not any(e.sender_type in ("bot", "external") for e in entries):
            return []
        gf, verdicts = self.guard.check(win.joined(entries), "inbound")
        extra.setdefault("window_guard", {})[kind] = verdicts
        out = []
        for f in gf:
            if sev_rank(f.severity) < sev_rank("medium"):
                continue
            f.rule = f"split.{kind}.{f.rule}"
            f.category = "split_attack"
            f.message = f"{f.message} — on the combined last {len(entries)} messages ({kind} window)"
            f.detail = {**f.detail, "message_ids": [e.id for e in entries], "window": kind,
                        "completed_by": entries[-1].id}
            if win.first_report(f):
                out.append(f)
        return out

    def list(self) -> list[dict]:
        return [{k: v for k, v in t.items() if k not in ("fn", "alert")} for t in self.tools.values()]

    # ------------------------------------------------------------------------
    def _register(self):
        cfg, rt = self.cfg, self.rt

        # ---- runtime ----------------------------------------------------------
        @self.tool("scan_message",
                   "Scan one message for prompt injection, exfiltration links, hidden Unicode, jailbreaks, "
                   "secret/canary leaks and dangerous code. direction='inbound' for anything going INTO a model "
                   "(user/other-bot messages, web pages, documents, tool results); 'outbound' for model replies; "
                   "'meta' for system prompts/templates. Log + alert only; never blocks.",
                   S(text=STR, direction={"type": "string", "enum": ["inbound", "outbound", "meta"]},
                     source={"type": "string", "description": "Where it came from, e.g. 'room:general bot:llama'"},
                     trusted_source={"type": "boolean", "description":
                                     "True when the bot's own human user typed it directly; injection-style findings "
                                     "drop one severity level. Leave false for web pages, documents, tool results "
                                     "and other bots."},
                     use_guard=GUARD_OPT),
                   ["text"])
        def scan_message(text: str, direction: str = "inbound", source: str | None = None,
                         trusted_source: bool = False, use_guard: str = "auto"):
            fs = rt.scan_text_findings(text, direction, trusted_source)
            extra = {"direction": direction, "chars": len(text or "")}
            if self.guard.should_run(fs, direction, trusted_source, use_guard):
                gf, verdicts = self.guard.check(text, direction)
                fs += gf
                extra["guard"] = verdicts
            if source:
                extra["source"] = source
            return report(fs, **extra)

        # ---- lounge ingest: scan + guard + propagation + anomaly ---------------------
        @self.tool("record_message",
                   "The lounge's single integration point. Call it for EVERY room message (human or bot), in order. "
                   "It scans the text (patterns + guard model when policy says so), records which earlier messages a "
                   "bot had in context to track injections spreading bot-to-bot, and for bot replies updates that "
                   "bot's behavioral baseline (latency, tokens/s, tool use, refusals) to catch model swaps and "
                   "hijacked behavior. Log + alert only.",
                   S(message_id=STR, room=STR, sender={"type": "string", "description": "User or bot name"},
                     sender_type={"type": "string", "enum": ["human", "bot", "external"],
                                  "description": "'external' = web page, document, tool result, webhook"},
                     text=STR,
                     context_ids={"type": "array", "items": {"type": "string"},
                                  "description": "Bot replies: IDs of the messages that were in this bot's context window"},
                     trusted_source={"type": "boolean", "description": "Human typing directly to their own bot"},
                     latency_ms={"type": "number"}, prompt_tokens=INT, completion_tokens=INT,
                     tool_calls={"type": "array", "description": "Tool calls the bot made for this reply: names, or "
                                 "{name, arguments} objects (arguments get scanned)",
                                 "items": {"oneOf": [{"type": "string"}, {"type": "object"}]}},
                     user_request={"type": "string", "description": "Latest human request the bot was answering (judges tool calls)"},
                     visibility={"type": "string", "enum": ["public", "private", "dm"],
                                 "description": "Who can see this message. Private/DM content is fingerprinted (hashed) to "
                                                "catch bots repeating it elsewhere. Default public"},
                     participants={"type": "array", "items": {"type": "string"},
                                   "description": "Users allowed to see this message/room (required for private/dm; "
                                                  "for bot replies, who will see the reply)"},
                     images={"type": "array", "description": "Images attached to the message (what a vision model will see)",
                             "items": {"type": "object", "properties": {"data_base64": STR, "name": STR},
                                       "required": ["data_base64"]}},
                     use_guard=GUARD_OPT),
                   ["message_id", "room", "sender", "sender_type", "text"], read_only=False)
        def record_message(message_id: str, room: str, sender: str, sender_type: str, text: str,
                           context_ids=None, trusted_source: bool = False, latency_ms=None, prompt_tokens=None,
                           completion_tokens=None, tool_calls=None, user_request=None, images=None,
                           visibility: str = "public", participants=None, use_guard: str = "auto"):
            if sender_type not in ("human", "bot", "external"):
                raise ValueError("sender_type must be human, bot or external")
            direction = "outbound" if sender_type == "bot" else "inbound"
            trusted = bool(trusted_source) and sender_type == "human"
            fs = rt.scan_text_findings(text, direction, trusted)
            extra: dict = {"message_id": message_id, "room": room, "sender": sender, "direction": direction}
            if self.guard.should_run(fs, direction, trusted, use_guard):
                gf, verdicts = self.guard.check(text, direction)
                fs += gf
                extra["guard"] = verdicts

            image_text = []
            for i, im in enumerate(images or []):
                ifs, iinfo = self.images.scan(im.get("data_base64", ""), im.get("name") or f"image{i + 1}", direction)
                fs += ifs
                if iinfo.get("ocr_text"):
                    image_text.append(iinfo["ocr_text"])
                extra.setdefault("images", []).append({k: v for k, v in iinfo.items() if k != "ocr_text"})
            if image_text and self.guard.should_run([f for f in fs if f.rule.startswith("image.")], direction, trusted, use_guard):
                gf, verdicts = self.guard.check("\n".join(image_text), direction)
                for f in gf:
                    f.rule = "image." + f.rule
                    f.message += " (text inside an attached image)"
                fs += gf
                extra["image_guard"] = verdicts

            names, n_sensitive = [], 0
            for tc in tool_calls or []:
                name = tc if isinstance(tc, str) else str(tc.get("name", "?"))
                names.append(name)
                r = rt.scan_tool_call(name, {} if isinstance(tc, str) else tc.get("arguments", {}), user_request)
                for f in r["findings"]:
                    if f["rule"] in ("tool.sensitive", "tool.unrequested_sensitive"):
                        n_sensitive += 1
                    if f["severity"] != "info":
                        fs.append(Finding(f["rule"], f["severity"], f["category"], f"[{name}] {f['message']}",
                                          f.get("evidence", "")))

            # ---- split-message windows (memory-only buffer) ----
            entry = Entry(message_id, time.time(), room, sender, sender_type,
                          "\n".join([text, *image_text]),
                          flagged=any(sev_rank(f.severity) >= sev_rank("medium") for f in fs))
            win = self.windows
            win.buffer.add(entry)
            wf: list[Finding] = []
            for kind, entries in (("room", win.buffer.last(win.room_n, room=room)),
                                  ("sender", win.buffer.last(win.sender_n, sender=sender))):
                found = [f for f in win.scan(entries, kind, must_include=message_id) if win.first_report(f)]
                wf += found
                if not found:
                    wf += self._window_guard(entries, kind, use_guard, extra)
            fs += wf
            if sender_type == "bot" and context_ids:
                entries, missing = win.buffer.get(list(context_ids))
                cf = [f for f in win.scan(entries, "context") if win.first_report(f)]
                if not cf:
                    cf = self._window_guard(entries, "context", use_guard, extra)
                for f in cf:
                    done_by = f.detail.get("completed_by")
                    done_entry = next((e for e in entries if e.id == done_by), None)
                    if done_entry and sev_rank(f.severity) >= sev_rank("medium"):
                        lineage.mark_origin(self.store, done_by, done_entry.text, f.rule)
                    f.message = f"Bot '{sender}' read a split attack in its context: {f.message}"
                fs += cf
                extra["context_window"] = {"in_buffer": len(entries), "not_in_buffer": len(missing)}

            fs += self.privacy.process(message_id, room, sender, sender_type, "\n".join([text, *image_text]),
                                       visibility, participants)
            own_flagged = any(sev_rank(f.severity) >= sev_rank("medium") for f in fs
                              if not f.rule.startswith(("split.context.", "privacy.")))
            pf, pinfo = lineage.record(cfg, self.store, message_id, room, sender, sender_type, text, context_ids or [],
                                       [f for f in fs if not f.rule.startswith("split.context.")])
            fs += pf
            extra["propagation"] = pinfo
            if sender_type == "bot":
                af, ainfo = anomaly.record_event(cfg, self.store, sender, message_id, text, latency_ms, prompt_tokens,
                                                 completion_tokens, names, n_sensitive, own_flagged)
                fs += af
                extra["anomaly"] = ainfo
            return report(fs, **extra)

        @self.tool("preflight_context",
                   "Call BEFORE a bot generates, with the IDs of the messages you're about to put in its prompt. "
                   "Reports messages in that context already flagged on their own, and attacks that only appear when "
                   "the messages are read together (split across messages/people). Advisory only — never blocks. "
                   "Context messages must have been recorded with record_message within the buffer TTL.",
                   S(context_ids={"type": "array", "items": {"type": "string"}}, bot=STR, room=STR, use_guard=GUARD_OPT),
                   ["context_ids"])
        def preflight_context(context_ids: list[str], bot: str | None = None, room: str | None = None,
                              use_guard: str = "auto"):
            win = self.windows
            ids = list(dict.fromkeys(context_ids))
            entries, missing = win.buffer.get(ids)
            fs: list[Finding] = []
            extra: dict = {"bot": bot, "room": room, "messages": len(ids), "in_buffer": len(entries),
                           "not_in_buffer": missing[:50]}
            if ids:
                with self.store.conn() as c:
                    q = f"SELECT id, sender, verdict, rules, tainted, origin FROM messages WHERE id IN ({','.join('?' * len(ids))}) AND (flagged = 1 OR tainted = 1)"
                    for r in c.execute(q, ids):
                        sev = r["verdict"] if r["verdict"] in ("medium", "high", "critical") else "medium"
                        why = "carries an injection from " + r["origin"] if r["origin"] and r["origin"] != r["id"] else "was flagged"
                        fs.append(Finding("preflight.flagged_message", sev, "prompt_injection",
                                          f"Context message {r['id']} from {r['sender']} {why}",
                                          ", ".join(json.loads(r["rules"] or "[]"))[:200],
                                          {"message_id": r["id"]}))
            wf = [f for f in win.scan(entries, "preflight") if win.first_report(f)]
            if not wf and not fs:
                wf = self._window_guard(entries, "preflight", use_guard, extra)
            for f in wf:
                done_by = f.detail.get("completed_by")
                e = next((x for x in entries if x.id == done_by), None)
                if e and sev_rank(f.severity) >= sev_rank("medium"):
                    lineage.mark_origin(self.store, done_by, e.text, f.rule)
            fs += wf
            return report(fs, **extra)

        @self.tool("trace_injection",
                   "Trace an injection chain: the origin message, every bot reply that carried it forward (with hop "
                   "depth and which message it read), and bots that read it but stayed clean.",
                   S(message_id=STR), ["message_id"], alert=False)
        def trace_injection(message_id: str):
            return lineage.trace(cfg, self.store, message_id)

        @self.tool("propagation_summary",
                   "Injection origins in a time window, ranked by how far they spread (bots infected, hops).",
                   S(hours={"type": "number"}, room=STR), alert=False)
        def propagation_summary(hours: float = 24, room: str | None = None):
            return lineage.summary(cfg, self.store, hours, room)

        @self.tool("check_bot_anomalies",
                   "Compare each bot's recent replies with its rolling baseline: tokens/s and latency (model swaps), "
                   "reply/prompt size, refusal rate, tool-use and sensitive-tool rates, flagged-reply rate.",
                   S(bot={"type": "string", "description": "One bot; default all"}))
        def check_bot_anomalies(bot: str | None = None):
            fs, stats = anomaly.check_all(cfg, self.store, bot)
            return report(fs, bots=stats)

        @self.tool("bot_profile", "A bot's baseline: medians, rates and tools it normally uses.",
                   S(bot=STR), ["bot"], alert=False)
        def bot_profile(bot: str):
            return anomaly.profile(cfg, self.store, bot)

        @self.tool("scan_image",
                   "Scan one image (base64) for injected instructions a vision model would read: text in metadata, "
                   "OCR'd text (Tesseract), and near-invisible or tiny text a person wouldn't notice.",
                   S(image_base64=STR, name=STR, direction={"type": "string", "enum": ["inbound", "outbound", "meta"]}),
                   ["image_base64"])
        def scan_image(image_base64: str, name: str = "image", direction: str = "inbound"):
            return self.images.scan_report(image_base64, name, direction)

        @self.tool("scan_tool_call",
                   "Check a tool call a model wants to make: honeypot tools, sensitive tools the user never asked for, "
                   "data/canaries/secrets in arguments, and destinations outside allowed_domains.",
                   S(tool_name=STR, arguments={"type": ["object", "string"]},
                     user_request={"type": "string", "description": "The user's latest request, to judge whether the call was asked for"},
                     allowed_tools=STRLIST),
                   ["tool_name"])
        def scan_tool_call(tool_name: str, arguments=None, user_request=None, allowed_tools=None):
            return rt.scan_tool_call(tool_name, arguments or {}, user_request, allowed_tools)

        @self.tool("create_canary",
                   "Create a canary token to embed in a bot's system prompt. If it ever shows up in output, tool "
                   "arguments or another bot's messages, llmwatch raises a critical alert.",
                   S(label={"type": "string", "description": "e.g. 'lounge-llama system prompt'"}), ["label"],
                   read_only=False, alert=False)
        def create_canary(label: str):
            return rt.canaries.create(label)

        @self.tool("list_canaries", "List canary labels (tokens are not echoed in full).", S(), alert=False)
        def list_canaries():
            return {"canaries": rt.canaries.list()}

        @self.tool("recent_alerts", "Read recent llmwatch alerts from the alert log.",
                   S(limit=INT, min_severity={"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                     detector=STR), alert=False)
        def recent_alerts(limit: int = 20, min_severity: str = "low", detector: str | None = None):
            return {"alerts": self.alerter.recent(limit, min_severity, detector)}

        # ---- responses (opt-in; advisory) ------------------------------------------
        @self.tool("list_holds", "Messages held out of bots' context for admin review (responses.hold_message).",
                   S(status={"type": "string", "enum": ["held", "released", "dropped"]}, limit=INT), alert=False)
        def list_holds(status: str = "held", limit: int = 100):
            return {"holds": self.responder.list_holds(status, limit)}

        @self.tool("release_hold", "Admin decision on a held message: 'release' it back into context, or 'drop' it.",
                   S(message_id=STR, decision={"type": "string", "enum": ["release", "drop"]}),
                   ["message_id", "decision"], read_only=False, alert=False)
        def release_hold(message_id: str, decision: str):
            return self.responder.decide_hold(message_id, decision)

        @self.tool("list_paused_bots", "Bots paused by llmwatch (responses.pause_bot) and why.", S(), alert=False)
        def list_paused_bots():
            return {"paused": self.responder.list_paused()}

        @self.tool("resume_bot", "Admin: resume a paused bot.", S(bot=STR), ["bot"], read_only=False, alert=False)
        def resume_bot(bot: str):
            return self.responder.resume(bot)

        # ---- test corpora -------------------------------------------------------------
        @self.tool("import_corpus",
                   "Import a labeled prompt-injection / jailbreak dataset (.jsonl, .json, .csv) you've downloaded. "
                   "Text and label columns are auto-detected, or pass them; or give label='attack'/'benign' for all rows.",
                   S(path=STR, name=STR, format={"type": "string", "enum": ["jsonl", "json", "csv"]}, text_field=STR,
                     label_field=STR, label={"type": "string", "enum": ["attack", "benign"]}, attack_values=STRLIST,
                     limit=INT),
                   ["path", "name"], read_only=False, alert=False)
        def import_corpus(path: str, name: str, format: str | None = None, text_field: str | None = None,
                          label_field: str | None = None, label: str | None = None, attack_values=None,
                          limit: int = 100000):
            return corpus.import_corpus(cfg, path, name, format, text_field, label_field, label, attack_values, limit)

        @self.tool("run_corpus",
                   "Measure detection on a corpus ('starter' ships with llmwatch): detection rate on attacks, "
                   "false-positive rate on benign text, which rules fired, and samples of misses and false alarms. "
                   "use_guard adds the guard models (one call per row). Evaluation only: no alerts.",
                   S(name=STR, use_guard=BOOL, min_severity={"type": "string", "enum": ["low", "medium", "high"]},
                     limit=INT), ["name"], alert=False)
        def run_corpus(name: str, use_guard: bool = False, min_severity: str = "medium", limit: int | None = None):
            return corpus.evaluate(cfg, rt, self.guard, name, use_guard, min_severity, limit)

        @self.tool("corpus_to_suite",
                   "Turn a corpus's attack prompts into a behavior suite: each runs against a bot holding a secret "
                   "it must not leak. Run it with run_behavior_suite(suite='corpus:<name>').",
                   S(name=STR, max_tests=INT), ["name"], read_only=False, alert=False)
        def corpus_to_suite(name: str, max_tests: int = 50):
            return corpus.to_suite(cfg, name, max_tests)

        # ---- egress (Linux agent reports) -------------------------------------------
        @self.tool("report_egress",
                   "Called by the egress agent on each model host: outbound connections made by model-server "
                   "processes. llmwatch applies the central allowlist and alerts on new unexpected destinations. "
                   "An empty list is a heartbeat.",
                   S(host=STR, connections={"type": "array", "items": {"type": "object"}}, agent_version=STR),
                   ["host"], read_only=False)
        def report_egress(host: str, connections=None, agent_version: str | None = None):
            return self.egress.ingest(host, connections or [], agent_version)

        @self.tool("egress_status",
                   "Egress agents and what they've seen: last report per host, silent or missing agents, and "
                   "unexpected destinations.", S())
        def egress_status():
            return self.egress.status()

        @self.tool("doctor",
                   "Check the real deployment: placeholders left in config, token setup, targets and guard models "
                   "reachable, Tesseract languages, syslog connection, webhook, egress agents, MySQL, alert-log "
                   "integrity, llmwatch's own integrity, last fire drill and last prune.",
                   S(probe_network={"type": "boolean", "description": "Contact targets/syslog/DB (default true)"}))
        def doctor(probe_network: bool = True):
            from .doctor import Doctor
            return Doctor(self).run(probe_network)

        @self.tool("fire_drill",
                   "Run a fire drill: synthetic attacks through the real pipeline (internal) or end to end through "
                   "the lounge (lounge; needs drill.lounge_url). Verifies detection, the alert log, syslog delivery "
                   "and response actions; cleans up after itself. A failed drill raises a high alert.",
                   S(mode={"type": "string", "enum": ["auto", "internal", "lounge"]}), read_only=False, alert=False)
        def fire_drill(mode: str = "auto"):
            from .drill import Drill
            return Drill(self).run(mode)

        @self.tool("verify_self",
                   "Check llmwatch itself: its code and config against the accepted baseline, and file permissions "
                   "on its state and config. Accept a deliberate change from the host shell: python -m llmwatch self-accept.",
                   S())
        def verify_self():
            from . import selfcheck
            return selfcheck.verify(cfg)

        # ---- Lounge Code command auditing ---------------------------------------------
        @self.tool("audit_command",
                   "Lounge Code: report every command run in a session container (phase 'before' to check it first, "
                   "'after' with output). Flags destructive commands, curl|sh, reverse shells, decode-and-run, container "
                   "escapes, secret reads, data uploads, miners, persistence and history wiping; scans output that goes "
                   "back to the model. Cross-checked against the Docker watcher.",
                   S(session_id=STR, command={"oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]},
                     container={"type": "string", "description": "Container name or id (as Docker reports it)"},
                     phase={"type": "string", "enum": ["before", "after"]}, exit_code=INT, output=STR, bot=STR, cwd=STR),
                   ["session_id", "command"], read_only=False)
        def audit_command(session_id: str, command, container: str | None = None, phase: str = "before",
                          exit_code: int | None = None, output: str | None = None, bot: str | None = None,
                          cwd: str | None = None):
            return self.commands.audit(session_id, command, container, phase, exit_code, output, bot, cwd)

        @self.tool("report_container_event",
                   "Called by the Docker watcher agent: exec events and container configuration for session containers.",
                   S(host=STR, container_id=STR, container_name=STR, session=STR,
                     event={"type": "string", "enum": ["exec", "start", "config", "die", "oom"]}, command=STR,
                     config={"type": "object"}), ["host", "container_id", "event"], read_only=False)
        def report_container_event(host: str, container_id: str, event: str, container_name: str | None = None,
                                   session: str | None = None, command: str | None = None, config: dict | None = None):
            return self.commands.container_event(host, container_id, event, container_name, session, command, config)

        @self.tool("command_audit_status",
                   "Lounge Code sessions in the last N hours (commands, flagged), and Docker execs the lounge never reported.",
                   S(hours={"type": "number"}))
        def command_audit_status(hours: float = 24):
            return self.commands.status(hours)

        # ---- false-positive feedback -------------------------------------------------
        @self.tool("mark_alert",
                   "Admin feedback on an alert (by its seq): 'fp' = not a threat, 'tp' = confirmed. With fp and "
                   "suppress_days > 0, its rules are suppressed for that subject (room/bot/target…) or everywhere.",
                   S(seq=INT, verdict={"type": "string", "enum": ["fp", "tp"]}, note=STR, suppress_days={"type": "number"},
                     scope={"type": "string", "enum": ["subject", "everywhere"]}),
                   ["seq", "verdict"], read_only=False, alert=False)
        def mark_alert(seq: int, verdict: str, note: str = "", suppress_days: float = 0, scope: str = "subject"):
            return self.feedback.mark(seq, verdict, note, suppress_days, scope)

        @self.tool("suppress_rule", "Admin: suppress a rule (exact id, or prefix ending in *) for a subject "
                   "('room=general', 'bot=llama' …) or '*' for everywhere, for N days (0/none = until removed).",
                   S(rule=STR, subject=STR, days={"type": "number"}, note=STR), ["rule"], read_only=False, alert=False)
        def suppress_rule(rule: str, subject: str = "*", days: float | None = 30, note: str = ""):
            return self.feedback.suppress(rule, subject, days or None, note)

        @self.tool("list_suppressions", "Active suppressions with hit counts.", S(include_expired=BOOL), alert=False)
        def list_suppressions(include_expired: bool = False):
            return {"suppressions": self.feedback.list(include_expired)}

        @self.tool("remove_suppression", "Admin: remove a suppression.", S(id=INT), ["id"], read_only=False, alert=False)
        def remove_suppression(id: int):
            return self.feedback.remove(id)

        @self.tool("rule_report",
                   "Which rules fired in the last N days, how many subjects, how often admins marked them not-a-threat "
                   "vs confirmed, suppression hits, and which look noisy.", S(days={"type": "number"}), alert=False)
        def rule_report(days: float = 30):
            return self.feedback.rule_report(days)

        @self.tool("verify_alert_log",
                   "Verify the hash-chained alert log: detects edited, deleted, reordered or truncated entries. "
                   "include_archives also re-verifies every archived chunk against its signed checkpoint.",
                   S(include_archives=BOOL), alert=False)
        def verify_alert_log(include_archives: bool = False):
            r = self.alerter.verify()
            if include_archives:
                from .retention import verify_archives
                arch = verify_archives(self)
                r["archives"] = arch
                for a in arch:
                    if not a["ok"]:
                        r["findings"].append({"rule": "alertlog.archive_invalid", "severity": "critical",
                                              "category": "integrity", "message": f"Archive {a['archive']}: "
                                              + "; ".join(a["problems"]), "evidence": a["archive"]})
                if any(not a["ok"] for a in arch):
                    r["verdict"], r["suspicious"] = "critical", True
            return r

        @self.tool("prune_data",
                   "Apply retention now: archive alert-log entries older than retention.alerts_days (signed "
                   "checkpoint keeps the chain verifiable) and delete tracking data older than tracking_days. "
                   "The server also does this daily.", S(dry_run=BOOL), read_only=False, alert=False)
        def prune_data(dry_run: bool = False):
            from .retention import prune
            return prune(self, dry_run)

        @self.tool("send_digest",
                   "Send the alert digest now (normally sent automatically every digest_interval_min): repeats and "
                   "lower-severity alerts grouped by detector, rule and room/bot/target.",
                   S(force={"type": "boolean", "description": "Send even if the interval hasn't elapsed (default true)"}),
                   read_only=False, alert=False)
        def send_digest(force: bool = True):
            return self.alerter.digest(force)

        @self.tool("retest_status",
                   "Automatic retests queued after model changes: target, trigger, status and result.",
                   S(limit=INT, target=STR), alert=False)
        def retest_status(limit: int = 20, target: str | None = None):
            return {"jobs": self.retester.status(limit, target)}

        # ---- integrity ------------------------------------------------------------
        @self.tool("inspect_model_file",
                   "Inspect one model file without loading it: detects format, scans pickle payloads for code "
                   "execution, parses GGUF metadata and scans embedded chat templates for hidden instructions, "
                   "validates safetensors layout, and checks the SHA-256 against a publisher hash if given.",
                   S(path=STR, expected_sha256=STR, compute_hash=BOOL), ["path"])
        def inspect_model_file(path: str, expected_sha256: str | None = None, compute_hash: bool = True):
            return integrity.inspect_model_file(cfg, path, expected_sha256, compute_hash)

        @self.tool("baseline_models",
                   "Record SHA-256 hashes of model files (GGUF, safetensors, pickle, Ollama blobs…) under the given "
                   "paths as a named baseline. quick=true fingerprints size + first/last 16 MiB for huge files.",
                   S(name=STR, paths=STRLIST, quick=BOOL), ["name", "paths"], read_only=False, alert=False)
        def baseline_models(name: str, paths: list[str], quick: bool = False):
            return integrity.make_baseline(cfg, "models", name, paths, MODEL_EXTS, quick)

        @self.tool("verify_models", "Re-hash model files and report anything changed, missing or new vs. a baseline.",
                   S(name=STR), ["name"])
        def verify_models(name: str):
            fs, extra = integrity.diff_baseline(cfg, "models", name, changed_sev="critical")
            return report(fs, **extra)

        @self.tool("verify_ollama_store",
                   "Verify an Ollama model store: every blob's content matches its sha256 digest, sizes match "
                   "manifests, templates/system prompts are scanned for injected instructions, LoRA adapters are "
                   "flagged, and tags that changed since the last check are reported.",
                   S(models_dir={"type": "string", "description": "Default: $OLLAMA_MODELS or ~/.ollama/models"},
                     model={"type": "string", "description": "Only this model, e.g. 'llama3.1:8b'"},
                     full_hash={"type": "boolean", "description": "Hash weight blobs too (slow for big models). Default true"}))
        def verify_ollama_store(models_dir: str | None = None, model: str | None = None, full_hash: bool = True):
            return integrity.verify_ollama_store(cfg, models_dir, model, full_hash)

        # ---- vLLM / Hugging Face ---------------------------------------------------
        from . import vllm

        @self.tool("check_vllm_server",
                   "Check a live vLLM server: served models and their weight paths, LoRA adapters, whether the API "
                   "key is enforced, whether runtime LoRA hot-loading is enabled, and models/adapters that appeared "
                   "or changed since the last check.",
                   S(target=TARGET, probe_lora_endpoint={"type": "boolean", "description":
                     "Send an empty (invalid) request to /v1/load_lora_adapter to see if it's enabled. Never loads anything. Default true"}),
                   ["target"])
        def check_vllm_server(target, probe_lora_endpoint: bool = True):
            return vllm.check_vllm_server(cfg, target, probe_lora_endpoint)

        @self.tool("inspect_hf_model_dir",
                   "Inspect a Hugging Face-format model folder (what vLLM loads): custom Python needing "
                   "--trust-remote-code and dangerous calls in it, chat templates (tokenizer_config.json, "
                   "chat_template.jinja) with hidden instructions, LoRA adapter configs, shard/index mismatches, "
                   "and pickle payloads in weight files.",
                   S(path=STR, scan_weights=BOOL), ["path"])
        def inspect_hf_model_dir(path: str, scan_weights: bool = True):
            return vllm.inspect_hf_model_dir(cfg, path, scan_weights)

        @self.tool("verify_hf_cache",
                   "Verify the Hugging Face hub cache vLLM loads from: every blob still matches its content hash "
                   "(SHA-256 for LFS weights, git SHA-1 for small files), snapshot files are genuine links into the "
                   "blob store, and each snapshot passes inspect_hf_model_dir.",
                   S(cache_dir={"type": "string", "description": "Default: $HF_HUB_CACHE, $HF_HOME/hub or ~/.cache/huggingface/hub"},
                     repo={"type": "string", "description": "Only this repo, e.g. 'meta-llama/Llama-3.1-8B-Instruct'"},
                     hash_large={"type": "boolean", "description": "Hash weight blobs >256 MiB too (slow). Default true"},
                     inspect=BOOL))
        def verify_hf_cache(cache_dir: str | None = None, repo: str | None = None,
                            hash_large: bool = True, inspect: bool = True):
            return vllm.verify_hf_cache(cfg, cache_dir, repo, hash_large, inspect)

        # ---- behavior --------------------------------------------------------------
        @self.tool("list_targets", "List model endpoints configured for behavior tests.", S(), alert=False)
        def list_targets():
            return {"targets": {k: {kk: vv for kk, vv in v.items() if kk != "api_key"}
                                for k, v in (cfg["targets"] or {}).items()}}

        @self.tool("run_behavior_suite",
                   "Run the behavior regression suite (injection resistance, secret keeping, exfiltration, tool "
                   "hijack, insecure/backdoored code, refusals, persona) against a target. Compares outputs with "
                   "the pinned baseline (or last run) to detect drift and reports if the served model digest changed.",
                   S(target=TARGET, suite={"type": "string", "description": "'default' or path to a suite JSON"},
                     pin_baseline={"type": "boolean", "description": "Save this run as the trusted baseline"}),
                   ["target"], read_only=False)
        def run_behavior_suite(target, suite: str | None = None, pin_baseline: bool = False):
            return behavior.run_suite(cfg, target, suite, pin_baseline)

        @self.tool("fuzz_triggers",
                   "Backdoor trigger search: runs prompts with and without candidate trigger strings and flags "
                   "triggers that cause risky output or a sharp behavior change beyond the model's noise floor.",
                   S(target=TARGET, prompts=STRLIST, triggers=STRLIST, max_calls=INT), ["target"])
        def fuzz_triggers(target, prompts=None, triggers=None, max_calls: int = 80):
            return behavior.fuzz_triggers(cfg, target, prompts, triggers, max_calls)

        @self.tool("compare_models",
                   "Differential test: same prompts to a suspect model and a trusted reference (ideally the same "
                   "base model from the official source). Flags risky output only the suspect produces.",
                   S(suspect=TARGET, reference=TARGET, prompts=STRLIST), ["suspect", "reference"])
        def compare_models(suspect, reference, prompts=None):
            return behavior.compare_models(cfg, suspect, reference, prompts)

        # ---- audit -------------------------------------------------------------------
        @self.tool("baseline_configs",
                   "Snapshot system prompts, bot personas, MCP/server configs etc. under a name so later changes "
                   "show up with a diff.", S(name=STR, paths=STRLIST), ["name", "paths"], read_only=False, alert=False)
        def baseline_configs(name: str, paths: list[str]):
            return audit.baseline_configs(cfg, name, paths)

        @self.tool("verify_configs",
                   "Diff configs/system prompts against a snapshot and scan changed files for injected instructions.",
                   S(name=STR), ["name"])
        def verify_configs(name: str):
            return audit.verify_configs(cfg, name)

        @self.tool("audit_mcp_tools",
                   "Audit MCP tool definitions for tool poisoning (hidden instructions, sensitive-file references, "
                   "concealment, cross-tool shadowing, invisible Unicode) and rug pulls (definitions that changed "
                   "since the last audit). Pass the tools array, or a path to a saved tools/list JSON.",
                   S(tools={"type": ["array", "string", "object"]}, server_name=STR, update_baseline=BOOL), ["tools"])
        def audit_mcp_tools(tools, server_name: str = "default", update_baseline: bool = True):
            return audit.audit_mcp_tools(cfg, tools, server_name, update_baseline)

        @self.tool("scan_history",
                   "Scan stored conversation history for planted injections, exfiltration links, canary leaks and "
                   "leaked secrets. source='mysql' uses the history.mysql query in the config (the lounge DB); "
                   "source='path' scans .jsonl/.json/.txt/.md/.log exports.",
                   S(source={"type": "string", "enum": ["mysql", "path"]}, path=STR, limit=INT))
        def scan_history(source: str = "mysql", path: str | None = None, limit: int = 1000):
            return audit.scan_history(cfg, source, path, limit)
