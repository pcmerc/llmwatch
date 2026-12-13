"""Server side of egress monitoring: policy, dedupe and agent heartbeats.

Agents (agent/llmwatch_egress_agent.py) report outbound connections made by
model-server processes. The allowlist lives here, centrally:

  egress.allowed        {"*": [CIDRs], "<host>": [CIDRs]}      networks always fine
  egress.allowed_hosts  {"*": ["huggingface.co", ...]}           resolved to IPs (cached 10 min)
  egress.expected_hosts ["vllm-host", ...]                       hosts that must keep reporting
  egress.silence_min    minutes without a report before an agent counts as silent
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time

from .config import Config
from .findings import Finding, report
from .store import Store

PRIVATE = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10",
           "169.254.0.0/16"]
SCHEMA = """
CREATE TABLE IF NOT EXISTS egress_hosts (host TEXT PRIMARY KEY, last_ts REAL, agent_version TEXT, reports INTEGER);
CREATE TABLE IF NOT EXISTS egress_seen (
  host TEXT, process TEXT, remote_ip TEXT, remote_port INTEGER,
  first_ts REAL, last_ts REAL, count INTEGER, allowed INTEGER,
  PRIMARY KEY (host, process, remote_ip, remote_port)
);
"""

_dns_cache: dict[str, tuple[float, set[str]]] = {}
_dns_lock = threading.Lock()


def _resolve(name: str) -> set[str]:
    now = time.time()
    with _dns_lock:
        hit = _dns_cache.get(name)
        if hit and now - hit[0] < 600:
            return hit[1]
    try:
        ips = {ai[4][0] for ai in socket.getaddrinfo(name, None)}
    except OSError:
        ips = set()
    with _dns_lock:
        _dns_cache[name] = (now, ips)
    return ips


class Egress:
    def __init__(self, cfg: Config, store: Store):
        self.cfg, self.store = cfg, store
        e = cfg.get("egress") or {}
        self.allowed = e.get("allowed") or {"*": PRIVATE}
        self.allowed_hosts = e.get("allowed_hosts") or {}
        self.expected = e.get("expected_hosts") or []
        self.silence = float(e.get("silence_min", 10)) * 60
        with store.conn() as c:
            c.executescript(SCHEMA)

    def _nets(self, host: str):
        out = []
        for cidr in (self.allowed.get("*") or []) + (self.allowed.get(host) or []):
            try:
                out.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                pass
        return out

    def is_allowed(self, host: str, ip: str) -> tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False, "unparseable address"
        for n in self._nets(host):
            if addr in n:
                return True, f"in {n}"
        for name in (self.allowed_hosts.get("*") or []) + (self.allowed_hosts.get(host) or []):
            if ip in _resolve(name):
                return True, f"resolves from {name}"
        return False, ""

    def ingest(self, host: str, connections: list[dict], agent_version: str | None = None) -> dict:
        now = time.time()
        out: list[Finding] = []
        allowed_n = 0
        with self.store.conn() as c:
            c.execute("INSERT INTO egress_hosts (host, last_ts, agent_version, reports) VALUES (?,?,?,1) "
                      "ON CONFLICT(host) DO UPDATE SET last_ts = excluded.last_ts, agent_version = excluded.agent_version, "
                      "reports = reports + 1", (host, now, agent_version))
        for conn in connections or []:
            proc, ip, port = str(conn.get("process", "?")), str(conn.get("remote_ip", "")), int(conn.get("remote_port", 0))
            ok, why = self.is_allowed(host, ip)
            allowed_n += ok
            with self.store.conn() as c:
                row = c.execute("SELECT count FROM egress_seen WHERE host=? AND process=? AND remote_ip=? AND remote_port=?",
                                (host, proc, ip, port)).fetchone()
                c.execute("INSERT INTO egress_seen VALUES (?,?,?,?,?,?,1,?) ON CONFLICT(host, process, remote_ip, remote_port) "
                          "DO UPDATE SET last_ts = excluded.last_ts, count = count + 1",
                          (host, proc, ip, port, now, now, int(ok)))
            if ok or row:  # allowed, or already alerted on this destination
                continue
            sev = "high" if conn.get("state") == "ESTABLISHED" else "medium"
            out.append(Finding("egress.unexpected", sev, "egress",
                               f"{proc} on {host} opened an outbound connection to {ip}:{port} (not in the allowlist)",
                               (conn.get("cmdline") or "")[:200],
                               {"host": host, "process": proc, "pid": conn.get("pid"), "remote_ip": ip,
                                "remote_port": port, "state": conn.get("state")}))
        return report(out, host=host, connections=len(connections or []), allowed=allowed_n)

    def status(self) -> dict:
        now = time.time()
        out: list[Finding] = []
        with self.store.conn() as c:
            hosts = [dict(r) for r in c.execute("SELECT * FROM egress_hosts ORDER BY host")]
            recent = [dict(r) for r in c.execute(
                "SELECT host, process, remote_ip, remote_port, count, allowed, last_ts FROM egress_seen "
                "WHERE allowed = 0 ORDER BY last_ts DESC LIMIT 50")]
        seen = {h["host"] for h in hosts}
        for h in hosts:
            age = now - h["last_ts"]
            h["last_seen"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(h.pop("last_ts")))
            h["silent"] = age > self.silence
            if h["silent"]:
                out.append(Finding("egress.agent_silent", "high", "egress",
                                   f"Egress agent on {h['host']} has not reported for {int(age // 60)} min "
                                   "(stopped, host down, or tampered with)", h["host"], {"host": h["host"]}))
        for host in self.expected:
            if host not in seen:
                out.append(Finding("egress.agent_missing", "medium", "egress",
                                   f"Expected egress agent on {host} has never reported", host, {"host": host}))
        for r in recent:
            r["last_seen"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.pop("last_ts")))
        return report(out, hosts=hosts, unexpected_destinations=recent)
