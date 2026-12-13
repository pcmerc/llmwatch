"""Scoped tokens.

Each HTTP token has a role; a role can only list and call its own tools.

  server.tokens = [
    {"name": "lounge-backend", "role": "lounge",  "token": "sha256:<hex>"},
    {"name": "vllm-host",      "role": "agent",   "token": "sha256:<hex>", "host": "vllm-host"},
    {"name": "cron",           "role": "checks",  "token": "sha256:<hex>"},
    {"name": "me",             "role": "admin",   "token": "sha256:<hex>"},
    {"name": "prometheus",     "role": "metrics", "token": "sha256:<hex>"},
  ]

Tokens may be stored in plain text or, better, as "sha256:<hex of the token>"
(python -m llmwatch token new --role lounge prints both). An agent token with
"host" can only report for that host. The legacy server.http_token keeps working
as an admin token; `doctor` warns until scoped tokens are configured.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

LOUNGE = {"record_message", "scan_message", "scan_tool_call", "scan_image", "preflight_context", "audit_command"}
AGENT = {"report_egress", "report_container_event"}
CHECKS = {
    "verify_ollama_store", "check_vllm_server", "verify_hf_cache", "inspect_hf_model_dir", "inspect_model_file",
    "verify_models", "verify_configs", "audit_mcp_tools", "scan_history", "run_behavior_suite", "fuzz_triggers",
    "compare_models", "check_bot_anomalies", "bot_profile", "propagation_summary", "trace_injection", "egress_status",
    "verify_alert_log", "retest_status", "recent_alerts", "send_digest", "list_targets", "list_canaries", "run_corpus",
    "doctor", "fire_drill", "verify_self", "prune_data", "list_holds", "list_paused_bots", "command_audit_status",
    "rule_report", "list_suppressions", "scan_message", "scan_tool_call", "scan_image",
}
ROLES: dict[str, set[str] | str] = {
    "lounge": LOUNGE, "agent": AGENT, "checks": CHECKS, "admin": "*", "metrics": set(), "gateway": set(),
}
PLACEHOLDER_PREFIXES = ("GENERATE", "CHANGE", "REPLACE", "SAME-AS")


@dataclass
class Principal:
    name: str
    role: str
    host: str | None = None
    extra_tools: set[str] = field(default_factory=set)

    def may_call(self, tool: str) -> bool:
        allowed = ROLES.get(self.role, set())
        return allowed == "*" or tool in allowed or tool in self.extra_tools

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


ADMIN_LOCAL = Principal("stdio", "admin")


def hash_token(token: str) -> str:
    return "sha256:" + hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return "lw_" + secrets.token_urlsafe(32)


def is_placeholder(tok: str | None) -> bool:
    return not tok or tok.upper().startswith(PLACEHOLDER_PREFIXES)


class Authenticator:
    def __init__(self, cfg):
        s = cfg["server"]
        self.entries: list[tuple[str, Principal]] = []   # (sha256 hex, principal)
        self.problems: list[str] = []
        legacy = s.get("http_token")
        if legacy and not is_placeholder(legacy):
            if len(legacy) < 24:
                self.problems.append("server.http_token is shorter than 24 characters")
            else:
                self.entries.append((self._digest(legacy), Principal("legacy-http-token", "admin")))
        for i, t in enumerate(s.get("tokens") or []):
            tok, role = t.get("token"), t.get("role")
            if role not in ROLES:
                self.problems.append(f"server.tokens[{i}] has unknown role {role!r}")
                continue
            if is_placeholder(tok):
                self.problems.append(f"server.tokens[{i}] ({t.get('name')}) still has a placeholder token")
                continue
            if not tok.startswith("sha256:") and len(tok) < 24:
                self.problems.append(f"server.tokens[{i}] ({t.get('name')}) is shorter than 24 characters")
                continue
            self.entries.append((self._digest(tok), Principal(t.get("name") or f"token{i}", role, t.get("host"),
                                                              set(t.get("tools") or []))))
        self.stdio = Principal("stdio", s.get("stdio_role", "admin"))

    @staticmethod
    def _digest(tok: str) -> str:
        return tok[7:].lower() if tok.startswith("sha256:") else hashlib.sha256(tok.encode()).hexdigest()

    def identify(self, presented: str | None) -> Principal | None:
        if not presented:
            return None
        d = hashlib.sha256(presented.encode()).hexdigest()
        found = None
        for h, p in self.entries:  # compare against all entries: constant-ish time
            if hmac.compare_digest(d, h):
                found = p
        return found

    def from_header(self, auth_header: str | None) -> Principal | None:
        if not auth_header or not auth_header.startswith("Bearer "):
            return None
        return self.identify(auth_header[7:].strip())

    @property
    def configured(self) -> bool:
        return bool(self.entries)

    def roles(self) -> set[str]:
        return {p.role for _, p in self.entries}
