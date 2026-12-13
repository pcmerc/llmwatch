#!/usr/bin/env python3
"""llmwatch egress agent — Linux, Python 3.8+ standard library only.

Watches outbound TCP connections made by model-server processes (Ollama, vLLM,
text-generation-webui, Stable Diffusion…) and reports them to llmwatch, which
holds the allowlist and raises alerts. A model server should almost never open
new outbound connections once its weights are downloaded; one that does may be
running malicious remote code or be compromised.

How it works: reads /proc/net/tcp{,6} (ESTABLISHED + SYN_SENT), maps socket
inodes to processes via /proc/<pid>/fd, keeps sockets of processes whose name or
command line matches --watch, and skips inbound connections (local port is one
the process listens on). Sends a report every --interval seconds; an empty report
is still a heartbeat, so llmwatch notices if the agent is stopped.

Run as root (or with CAP_SYS_PTRACE) to see other users' processes.

  sudo LLMWATCH_TOKEN=... python3 llmwatch_egress_agent.py --url https://llmwatch.lan/mcp --name vllm-host
  python3 llmwatch_egress_agent.py --once --dry-run          # print what would be sent
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.request

VERSION = "1.0"
DEFAULT_WATCH = [r"ollama", r"vllm", r"text-generation", r"text_generation", r"webui", r"server\.py",
                 r"stable-diffusion", r"sd-webui", r"comfy", r"llama[-_.]?server", r"llama\.cpp", r"koboldcpp",
                 r"tgi|text-generation-launcher", r"lmdeploy", r"sglang"]
STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "0A": "LISTEN"}


def _ip4(h: str) -> str:
    return socket.inet_ntop(socket.AF_INET, struct.pack("<I", int(h, 16)))


def _ip6(h: str) -> str:
    raw = b"".join(struct.pack("<I", int(h[i:i + 8], 16)) for i in range(0, 32, 8))
    ip = ipaddress.ip_address(raw)
    return str(ip.ipv4_mapped) if ip.ipv4_mapped else str(ip)


def parse_proc_net(text: str, v6: bool) -> list[dict]:
    out = []
    for line in text.splitlines()[1:]:
        p = line.split()
        if len(p) < 10:
            continue
        st = STATES.get(p[3])
        if not st:
            continue
        (la, lp), (ra, rp) = p[1].split(":"), p[2].split(":")
        conv = _ip6 if v6 else _ip4
        out.append({"local_ip": conv(la), "local_port": int(lp, 16), "remote_ip": conv(ra),
                    "remote_port": int(rp, 16), "state": st, "inode": int(p[9])})
    return out


def read_sockets(proc: str = "/proc") -> list[dict]:
    socks = []
    for name, v6 in (("tcp", False), ("tcp6", True)):
        try:
            with open(f"{proc}/net/{name}") as f:
                socks += parse_proc_net(f.read(), v6)
        except OSError:
            pass
    return socks


def inode_owners(proc: str = "/proc") -> dict[int, int]:
    owners = {}
    for pid in os.listdir(proc):
        if not pid.isdigit():
            continue
        fd_dir = f"{proc}/{pid}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    link = os.readlink(f"{fd_dir}/{fd}")
                except OSError:
                    continue
                if link.startswith("socket:["):
                    owners[int(link[8:-1])] = int(pid)
        except OSError:
            continue
    return owners


def proc_info(pid: int, proc: str = "/proc") -> tuple[str, str]:
    try:
        comm = open(f"{proc}/{pid}/comm").read().strip()
    except OSError:
        comm = "?"
    try:
        cmd = open(f"{proc}/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
    except OSError:
        cmd = ""
    return comm, cmd


def collect(watch: list[re.Pattern], proc: str = "/proc") -> list[dict]:
    socks = read_sockets(proc)
    owners = inode_owners(proc)
    listening: dict[int, set[int]] = {}
    for s in socks:
        if s["state"] == "LISTEN" and s["inode"] in owners:
            listening.setdefault(owners[s["inode"]], set()).add(s["local_port"])
    out, cache = [], {}
    for s in socks:
        if s["state"] == "LISTEN":
            continue
        pid = owners.get(s["inode"])
        if pid is None:
            continue
        if pid not in cache:
            cache[pid] = proc_info(pid, proc)
        comm, cmd = cache[pid]
        if not any(w.search(comm) or w.search(cmd) for w in watch):
            continue
        if s["local_port"] in listening.get(pid, set()):
            continue  # inbound: a client connected to this server
        out.append({"pid": pid, "process": comm, "cmdline": cmd[:200], "local_ip": s["local_ip"],
                    "local_port": s["local_port"], "remote_ip": s["remote_ip"], "remote_port": s["remote_port"],
                    "state": s["state"]})
    return out


def send(url: str, token: str, host: str, conns: list[dict], ca_file: str | None) -> dict:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "report_egress",
                                  "arguments": {"host": host, "connections": conns, "agent_version": VERSION}}}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    ctx = ssl.create_default_context(cafile=ca_file) if url.startswith("https") else None
    with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
        return json.loads(r.read())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="llmwatch egress agent (Linux)")
    ap.add_argument("--url", default=os.environ.get("LLMWATCH_URL", "http://127.0.0.1:8765/mcp"))
    ap.add_argument("--token-file", help="file holding the llmwatch HTTP token (else $LLMWATCH_TOKEN)")
    ap.add_argument("--name", default=socket.gethostname(), help="host name reported to llmwatch")
    ap.add_argument("--interval", type=float, default=15)
    ap.add_argument("--watch", action="append", help="regex on process name/cmdline (repeatable; replaces defaults)")
    ap.add_argument("--ca-file")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="print the report instead of sending it")
    ap.add_argument("--proc", default="/proc", help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if not os.path.exists(f"{a.proc}/net/tcp"):
        print("this agent needs Linux /proc", file=sys.stderr)
        return 2
    watch = [re.compile(w, re.I) for w in (a.watch or DEFAULT_WATCH)]
    token = open(a.token_file).read().strip() if a.token_file else os.environ.get("LLMWATCH_TOKEN", "")
    if not a.dry_run and not token:
        print("set LLMWATCH_TOKEN or --token-file", file=sys.stderr)
        return 2
    if hasattr(os, "geteuid") and os.geteuid() != 0:   # no geteuid on Windows (use the .ps1 agent there)
        print("[agent] not root: only this user's processes are visible", file=sys.stderr)
    last: set[tuple] = set()
    while True:
        conns = collect(watch, a.proc)
        key = lambda c: (c["pid"], c["remote_ip"], c["remote_port"], c["local_port"])  # noqa: E731
        new = [c for c in conns if key(c) not in last]   # report each connection once; empty = heartbeat
        last = {key(c) for c in conns}
        if a.dry_run:
            print(json.dumps({"host": a.name, "connections": new}, indent=1))
        else:
            try:
                r = send(a.url, token, a.name, new, a.ca_file)
                res = (r.get("result") or {}).get("structuredContent") or {}
                if res.get("findings"):
                    print(f"[agent] llmwatch: {res.get('verdict')} ({len(res['findings'])} findings)", file=sys.stderr)
            except Exception as e:
                print(f"[agent] report failed: {e}", file=sys.stderr)
                last = set()  # resend everything next time
        if a.once:
            return 0
        time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
