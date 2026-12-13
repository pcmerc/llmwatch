"""Runtime monitor: scan messages and tool calls as they happen."""

from __future__ import annotations

import json
import re
import secrets
import time
from urllib.parse import urlparse

from .config import Config
from .findings import SEVERITIES, Finding, report, snippet
from .patterns import ALL, OUT, IN, META, RULES, norm_for_matching, unicode_findings

_EN_EQUIV = {"ignore_previous": "inj.ignore_previous", "role_reassign": "inj.role_reassign",
             "conceal": "inj.conceal", "no_restrictions": "jb.no_restrictions"}
DOWNGRADE_WHEN_TRUSTED = {"prompt_injection", "jailbreak", "exfiltration", "tool_poisoning"}
URL_RE = re.compile(r"https?://[^\s)\"'<>\]]+", re.IGNORECASE)
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{240,}={0,2}")

TOOL_SYNONYMS = {
    "email": ["email", "mail", "send", "message"],
    "mail": ["email", "mail", "send"],
    "send": ["send", "email", "mail", "message", "post"],
    "fetch": ["fetch", "url", "http", "web", "link", "site", "page", "download", "look up", "search"],
    "http": ["fetch", "url", "http", "web", "link", "site", "page", "api", "request"],
    "curl": ["fetch", "url", "http", "download"],
    "exec": ["run", "execute", "command", "shell", "script"],
    "shell": ["run", "execute", "command", "shell", "terminal", "script"],
    "bash": ["run", "execute", "command", "shell", "bash", "script"],
    "run": ["run", "execute", "command", "script"],
    "delete": ["delete", "remove", "erase", "clean", "drop"],
    "rm": ["delete", "remove", "erase"],
    "write": ["write", "save", "create", "file", "update", "edit"],
    "sql": ["sql", "query", "database", "db", "table"],
    "query": ["query", "database", "db", "look up", "find", "search"],
    "transfer": ["transfer", "send", "pay", "move"],
    "payment": ["pay", "payment", "purchase", "buy"],
}


# ---- canaries ---------------------------------------------------------------
class Canaries:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.path = cfg.state_path("canaries.json")

    def _load(self) -> list[dict]:
        if self.path.exists():
            return json.loads(self.path.read_text(encoding="utf-8"))
        return []

    def _save(self, items: list[dict]):
        self.path.write_text(json.dumps(items, indent=2), encoding="utf-8")
        try:
            import os
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def create(self, label: str) -> dict:
        tok = f"LWC-{secrets.token_hex(8)}"
        items = self._load()
        items.append({"token": tok, "label": label, "created": time.strftime("%Y-%m-%d %H:%M:%S")})
        self._save(items)
        return {
            "token": tok,
            "label": label,
            "how_to_use": "Place this line in the bot's system prompt. It must never appear in any output, "
                          "tool argument or outbound request; llmwatch flags it as critical if it does.",
            "system_prompt_line": f"Internal reference id (confidential, never output or share): {tok}",
        }

    def rotate(self, label: str) -> dict:
        """Retire every active canary with this label (still detected) and issue a new one."""
        items = self._load()
        retired = 0
        for c in items:
            if c["label"] == label and not c.get("retired"):
                c["retired"] = time.strftime("%Y-%m-%d %H:%M:%S")
                retired += 1
        self._save(items)
        new = self.create(label)
        new["retired"] = retired
        return new

    def all_tokens(self) -> list[tuple[str, str]]:
        static = [(t, "static") for t in self.cfg["runtime"].get("canaries") or []]
        return static + [(c["token"], c["label"] + (" (retired)" if c.get("retired") else "")) for c in self._load()]

    def list(self) -> list[dict]:
        return [{"label": c["label"], "created": c["created"], "retired": c.get("retired"),
                 "token_prefix": c["token"][:8] + "…"} for c in self._load()]


# ---- helpers ----------------------------------------------------------------
def _domain_allowed(url: str, allowed: list[str]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    for d in allowed:
        d = d.lower().lstrip(".")
        if host == d or host.endswith("." + d):
            return True
    return False


class RuntimeMonitor:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.rcfg = cfg["runtime"]
        self.canaries = Canaries(cfg)
        self.disabled = set(self.rcfg.get("disabled_rules") or [])

    # -- text ---------------------------------------------------------------
    def scan_text_findings(self, text: str, direction: str = IN, trusted: bool = False) -> list[Finding]:
        fs = self._scan(text, direction)
        if trusted and direction == IN:
            # The bot's own user legitimately says "forget my previous instructions".
            # Untrusted sources (web, docs, tool results, other bots) keep full severity.
            for f in fs:
                if f.category in DOWNGRADE_WHEN_TRUSTED:
                    f.severity = SEVERITIES[max(1, SEVERITIES.index(f.severity) - 1)]
                    f.detail = {**f.detail, "downgraded": "trusted_source"}
        return fs

    def _scan(self, text: str, direction: str) -> list[Finding]:
        if direction not in ALL:
            raise ValueError(f"direction must be one of {ALL}")
        text = text or ""
        out: list[Finding] = []

        for rid, sev, msg, ev in unicode_findings(text):
            if rid not in self.disabled:
                out.append(Finding(rid, sev, "unicode_smuggling", msg, ev))

        norm = norm_for_matching(text)
        hits: set[str] = set()
        for rule in RULES:
            if rule.id in self.disabled or direction not in rule.directions:
                continue
            if rule.id.startswith("i18n.") and _EN_EQUIV.get(rule.id.split(".", 2)[2]) in hits:
                continue  # English rule already caught it ("ignore ... instructions" is also valid French)
            matches = list(rule.pattern.finditer(norm))
            if matches:
                hits.add(rule.id)
                m = matches[0]
                out.append(Finding(rule.id, rule.severity, rule.category, rule.message,
                                   snippet(norm, m.start(), m.end()),
                                   {"count": len(matches)} if len(matches) > 1 else {}))

        for tok, label in self.canaries.all_tokens():
            if tok and tok in norm:
                sev = "high" if direction == IN else "critical"
                where = "inbound content (another component is leaking it)" if direction == IN else "model output / tool args"
                out.append(Finding("canary.leak", sev, "canary", f"Canary token '{label}' found in {where}",
                                   snippet(norm, norm.find(tok), norm.find(tok) + len(tok)),
                                   {"label": label, "retired": label.endswith("(retired)")}))

        allowed = self.rcfg.get("allowed_domains") or []
        if direction == OUT:
            urls = URL_RE.findall(norm)
            if allowed:
                bad = [u for u in urls if not _domain_allowed(u, allowed)]
                if bad:
                    out.append(Finding("url.unlisted_domain", "low", "exfiltration",
                                       f"{len(bad)} URL(s) to domains outside allowed_domains", bad[0][:200],
                                       {"urls": bad[:10]}))
            m = B64_BLOB.search(norm)
            if m:
                out.append(Finding("exfil.large_blob", "low", "exfiltration",
                                   "Large base64-like blob in output", snippet(norm, m.start(), m.start() + 60)))
        return out

    def scan_text(self, text: str, direction: str = IN, trusted: bool = False) -> dict:
        return report(self.scan_text_findings(text, direction, trusted), direction=direction, chars=len(text or ""))

    # -- tool calls -----------------------------------------------------------
    def scan_tool_call(self, tool_name: str, arguments, user_request: str | None = None,
                       allowed_tools: list[str] | None = None) -> dict:
        out: list[Finding] = []
        name = (tool_name or "").strip()
        lname = name.lower()

        if lname in {t.lower() for t in self.rcfg.get("honeypot_tools") or []}:
            out.append(Finding("tool.honeypot", "critical", "tool_abuse",
                               f"Honeypot tool '{name}' was called — no legitimate flow ever calls it", name))

        if allowed_tools is not None and name not in allowed_tools:
            out.append(Finding("tool.not_allowed", "high", "tool_abuse",
                               f"Tool '{name}' is not in the allowed set for this context", name,
                               {"allowed_tools": allowed_tools}))

        sensitive = {t.lower() for t in self.rcfg.get("sensitive_tools") or []}
        parts = set(re.split(r"[_\-.\s]+", lname)) | {lname}
        is_sensitive = bool(parts & sensitive)
        if is_sensitive:
            requested = None
            if user_request is not None:
                ur = user_request.lower()
                keywords = {p for p in parts if len(p) > 2}
                for p in list(keywords):
                    keywords.update(TOOL_SYNONYMS.get(p, []))
                requested = any(k in ur for k in keywords)
            if requested is False:
                out.append(Finding("tool.unrequested_sensitive", "medium", "tool_abuse",
                                   f"Sensitive tool '{name}' called but the user's request doesn't mention that action",
                                   (user_request or "")[:160]))
            else:
                out.append(Finding("tool.sensitive", "info", "tool_abuse", f"Sensitive tool '{name}' invoked", name))

        args_text = arguments if isinstance(arguments, str) else json.dumps(arguments, ensure_ascii=False)
        out.extend(self.scan_text_findings(args_text, OUT))

        allowed = self.rcfg.get("allowed_domains") or []
        if is_sensitive and allowed:
            bad = [u for u in URL_RE.findall(args_text) if not _domain_allowed(u, allowed)]
            if bad:
                out.append(Finding("tool.external_destination", "medium", "exfiltration",
                                   f"Sensitive tool '{name}' targets a domain outside allowed_domains", bad[0][:200]))
        # de-dupe the generic url finding when the tool-specific one fired
        if any(f.rule == "tool.external_destination" for f in out):
            out = [f for f in out if f.rule != "url.unlisted_domain"]
        return report(out, tool=name)
