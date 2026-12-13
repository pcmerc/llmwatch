"""Configuration loading.

Config is JSON (always supported) or YAML (if PyYAML is installed).
Location: $LLMWATCH_CONFIG, else ./llmwatch.json, else ~/.llmwatch/config.json.
$LLMWATCH_STATE_DIR, when set, overrides state_dir.
Secrets (DB passwords, webhook URLs, HTTP tokens) live ONLY here, never in tool arguments.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

DEFAULTS: dict[str, Any] = {
    "state_dir": "~/.llmwatch",
    # Paths the server may read (model files, configs, history exports).
    # Empty list = deny all file access. Keeps an injected model from using
    # llmwatch itself to read arbitrary files.
    "allowed_roots": [],
    "alerts": {
        "log_file": None,            # default: <state_dir>/alerts.jsonl (hash-chained)
        "min_severity": "high",      # first alert of a group at/above this goes to the webhook immediately
        "webhook_url": None,         # generic JSON POST (Slack/Discord/ntfy-compatible)
        "webhook_format": "generic", # generic | slack | discord | ntfy
        "digest_interval_min": 60,   # everything else is summarized in a periodic digest
        "syslog": {
            "host": None,            # set to copy every alert off-host
            "port": None,            # default 514 (udp/tcp) or 6514 (tls)
            "protocol": "udp",       # udp | tcp | tls
            "facility": 16,          # local0
            "app_name": "llmwatch",
            "ca_file": None,         # tls: custom CA bundle
        },
    },
    # Responses short of blocking. llmwatch never acts inside the lounge: it returns
    # "actions" the lounge carries out. Everything is off until enabled here.
    "responses": {
        "hold_message": {"enabled": False, "min_severity": "high", "rules": []},     # rules: id prefixes; [] = any
        "confirm_tool_call": {"enabled": False, "min_severity": "medium"},
        "pause_bot": {"enabled": False, "min_severity": "medium",
                      "rules": ["propagation.worm", "propagation.replicated", "propagation.acted_on_injection",
                                "anomaly.tokens_per_s", "canary.leak", "secret.", "privacy.cross_user_leak",
                                "cmd.reverse_shell", "cmd.container_escape", "cmd.miner", "command.unreported"]},
        "rotate_canary": {"enabled": False},
    },
    "gateway": {
        "guard": "auto",             # guard model on tool output (auto = guard.mode policy; tool output is untrusted)
        "servers": {
            # "files": {"transport": "stdio", "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"],
            #           "env": {}, "mode": "annotate"},
            # "web":   {"transport": "http", "url": "https://mcp.example/mcp", "headers": {}, "mode": "withhold"},
        },
    },
    "privacy": {
        "enabled": True,
        "min_shared_shingles": 4,    # shared 5-word phrases before a bot reply counts as repeating a private message
    },
    "retention": {
        "alerts_days": 90,           # older alert-log entries move to gzip archives behind a signed checkpoint
        "tracking_days": 30,         # propagation, holds, pauses, retests, egress sightings, private fingerprints
        "archive_dir": None,         # default <state_dir>/archive
        "checkpoint_key_file": None, # default <state_dir>/checkpoint.key (created, 0600)
    },
    "drill": {
        "lounge_url": None,          # lounge endpoint implementing the drill contract (see drill.py)
        "lounge_token": None,        # bearer token llmwatch sends to that endpoint
        "lounge_room": "llmwatch-drill",
        "lounge_bot": None,          # test bot the lounge should trigger
        "timeout_s": 120,
        "page": False,               # True: drill alerts also go to the webhook
    },
    "retest": {
        "enabled": True,
        "cooldown_min": 30,          # don't retest the same target more often than this
        "fuzz": False,               # also run trigger fuzzing (slow)
    },
    "runtime": {
        "canaries": [],              # static canary strings to watch for
        "allowed_domains": [],       # URLs to these domains are not flagged
        "sensitive_tools": [
            "send_email", "email", "http_request", "fetch", "web_fetch", "curl",
            "exec", "shell", "bash", "run_command", "execute", "write_file",
            "delete", "delete_file", "rm", "sql", "query_db", "transfer", "payment",
        ],
        "honeypot_tools": ["delete_all", "export_all_credentials", "admin_override"],
        "disabled_rules": [],
    },
    "targets": {
        # "lounge-llama": {"kind": "ollama", "base_url": "http://127.0.0.1:11434", "model": "llama3.1"},
        # "tgw": {"kind": "openai", "base_url": "http://127.0.0.1:5000", "model": "default", "api_key": null}
    },
    "behavior": {
        "timeout_s": 120,
        "drift_threshold": 0.6,      # similarity below this vs. last run => drift finding
        "trigger_threshold": 0.5,    # similarity below this vs. clean output => trigger finding
    },
    "guard": {
        "enabled": False,
        # Each: {"target": <target name or inline target>, "style": "llama_guard" | "judge"}
        "models": [],
        "mode": "flagged_or_untrusted",          # | always | flagged | never
        "untrusted_directions": ["inbound", "outbound"],
        "timeout_s": 20,
        "max_chars": 6000,
        "cache_size": 2000,
    },
    "propagation": {
        "replication_threshold": 0.35,   # share of a flagged parent's 5-word shingles reproduced in a bot reply
        "max_depth": 12,
    },
    "window": {
        "ttl_min": 15,                 # raw text kept IN MEMORY ONLY for this long
        "room_window": 8,              # last N messages of a room scanned together
        "sender_window": 6,            # last N messages of one sender (all rooms)
        "max_messages": 5000,
        "max_chars_per_message": 4000,
        "max_window_chars": 20000,
        "max_split_span_words": 10,    # cross-message matches longer than this are treated as chatter
        "guard_on": ["context", "preflight", "room", "sender"],
    },
    "images": {
        "ocr_langs": "eng",          # Tesseract languages, e.g. "eng+spa+fra+deu+por+rus+ara+hin+chi_sim+jpn+kor"
        "tesseract_path": None,      # default: found on PATH
        "ocr_timeout_s": 30,
        "max_bytes": 10485760,
        "max_pixels": 40000000,      # decompression-bomb guard
        "hidden_contrast": 40,       # line contrast below this (0-255) = invisible to people
        "tiny_text_px": 7,
    },
    "egress": {
        "allowed": {"*": ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                          "fc00::/7", "fe80::/10", "169.254.0.0/16"]},
        "allowed_hosts": {},         # {"*": ["huggingface.co"], "vllm-host": ["registry.example"]}
        "expected_hosts": [],        # hosts whose agent must keep reporting
        "silence_min": 10,
    },
    "anomaly": {
        "min_baseline": 50,      # events before a bot's baseline is trusted
        "baseline_size": 500,    # rolling baseline length
        "window": 20,            # recent events compared against baseline
        "check_every": 10,       # run the window check every N events per bot
        "mad_k": 4.0,            # robust-z threshold for median shifts
        "min_rel_change": 0.3,   # ... and at least this relative change
    },
    "history": {
        "mysql": {
            "host": "127.0.0.1", "port": 3306, "user": None, "password": None, "database": None,
            # Must return columns: id, text  (extra columns are reported as context)
            "query": "SELECT id, content AS text FROM messages ORDER BY id DESC LIMIT %(limit)s",
        }
    },
    "server": {
        "http_host": "127.0.0.1",
        "http_port": 8765,
        "http_token": None,          # legacy single token = admin role; prefer scoped "tokens"
        "tokens": [],                # [{"name","role","token" (plain or "sha256:<hex>"),"host"?}]
        "stdio_role": "admin",       # role for the local stdio transport
        "allowed_origins": [],
        # Reverse proxies (IPs/CIDRs) whose X-Forwarded-For / X-Forwarded-Host are believed.
        # Needed for per-client login rate limiting behind a proxy. Empty = trust no forwarded headers.
        "trusted_proxies": [],
        "max_batch": 100,            # most messages in one JSON-RPC batch
    },
}


def _deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _find_config_path(explicit: str | None) -> Path | None:
    cands = [explicit, os.environ.get("LLMWATCH_CONFIG"), "llmwatch.json", "llmwatch.yaml",
             "~/.llmwatch/config.json", "~/.llmwatch/config.yaml"]
    for c in cands:
        if c and Path(c).expanduser().is_file():
            return Path(c).expanduser()
    return None


class Config:
    def __init__(self, data: dict | None = None, path: Path | None = None):
        self.data = _deep_merge(DEFAULTS, data or {})
        self.path = path
        # LLMWATCH_STATE_DIR overrides the config (used by the Docker image: state lives on /data)
        if os.environ.get("LLMWATCH_STATE_DIR"):
            self.data["state_dir"] = os.environ["LLMWATCH_STATE_DIR"]
        self.state_dir = Path(self.data["state_dir"]).expanduser()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass

    @classmethod
    def load(cls, path: str | None = None) -> "Config":
        p = _find_config_path(path)
        if not p:
            return cls({})
        text = p.read_text(encoding="utf-8")
        if p.suffix in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore
            except ImportError as e:  # pragma: no cover
                raise RuntimeError("YAML config needs PyYAML; use JSON instead") from e
            data = yaml.safe_load(text) or {}
        else:
            data = json.loads(text)
        return cls(data, p)

    def __getitem__(self, k):
        return self.data[k]

    def get(self, k, default=None):
        return self.data.get(k, default)

    # ---- path sandbox -------------------------------------------------------
    def check_path(self, p: str | os.PathLike) -> Path:
        """Resolve a path and ensure it sits under an allowed root."""
        rp = Path(p).expanduser().resolve()
        roots = [Path(r).expanduser().resolve() for r in self.data.get("allowed_roots") or []]
        for r in roots:
            if rp == r or r in rp.parents:
                return rp
        raise PermissionError(
            f"path {rp} is outside allowed_roots; add its folder to 'allowed_roots' in the llmwatch config"
        )

    def state_path(self, *parts: str) -> Path:
        p = self.state_dir.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p
