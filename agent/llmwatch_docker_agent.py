#!/usr/bin/env python3
"""llmwatch Docker watcher — Linux, Python 3.8+ standard library only.

For Lounge Code's per-session containers. Talks to the Docker Engine API over
its Unix socket and reports to llmwatch (report_container_event):

  * every exec in a matching container (the exec'd command line)
  * container configuration on start (privileged, docker.sock mounts, host
    namespaces, dangerous capabilities, unconfined seccomp/AppArmor, limits…)
  * oom events

llmwatch cross-checks execs against the commands the lounge reports via
audit_command: an exec the lounge never reported is flagged high.

Containers are matched by label (default: lounge.session — its value is used as
the session id) and/or a name regex.

Access to /var/run/docker.sock is root-equivalent: run this on the Docker host as
root (or the docker group), never inside a session container.

  sudo LLMWATCH_TOKEN=... python3 llmwatch_docker_agent.py --url https://llmwatch.lan/mcp --name docker-host
  python3 llmwatch_docker_agent.py --once --dry-run
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request

VERSION = "1.0"


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float | None = 30):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.unix_path)
        self.sock = s


class Docker:
    def __init__(self, sock: str):
        self.sock = sock

    def get(self, path: str, timeout: float | None = 30):
        c = UnixHTTPConnection(self.sock, timeout)
        c.request("GET", path, headers={"Host": "docker"})
        r = c.getresponse()
        body = r.read()
        c.close()
        if r.status >= 400:
            raise RuntimeError(f"docker {path}: HTTP {r.status} {body[:200]!r}")
        return json.loads(body)

    def events(self, filters: dict):
        """Yield events forever (streaming JSON objects, one per line/chunk)."""
        c = UnixHTTPConnection(self.sock, None)
        c.request("GET", "/events?filters=" + urllib.parse.quote(json.dumps(filters)), headers={"Host": "docker"})
        r = c.getresponse()
        if r.status >= 400:
            raise RuntimeError(f"docker /events: HTTP {r.status}")
        buf = b""
        dec = json.JSONDecoder()
        while True:
            chunk = r.read1(65536) if hasattr(r, "read1") else r.read(1)
            if not chunk:
                return
            buf += chunk
            text = buf.decode("utf-8", "ignore")
            pos, consumed = 0, 0
            while True:
                while pos < len(text) and text[pos] in " \r\n":
                    pos += 1
                if pos >= len(text):
                    break
                try:
                    obj, end = dec.raw_decode(text, pos)
                except json.JSONDecodeError:
                    break
                yield obj
                pos = consumed = end
            buf = text[consumed:].encode()


def matches(info: dict, label: str | None, name_rx: re.Pattern | None) -> tuple[bool, str | None]:
    labels = (info.get("Config") or {}).get("Labels") or info.get("Labels") or {}
    name = (info.get("Name") or (info.get("Names") or [""])[0]).lstrip("/")
    if label and label in labels:
        return True, labels[label] or None
    if name_rx and name_rx.search(name):
        return True, None
    return False, None


def exec_command(ev: dict) -> str | None:
    action = ev.get("Action") or ev.get("status") or ""
    if action.startswith("exec_create:") or action.startswith("exec_start:"):
        return action.split(":", 1)[1].strip()
    return None


def config_subset(info: dict) -> dict:
    h = info.get("HostConfig") or {}
    keep = ("Privileged", "Binds", "NetworkMode", "PidMode", "IpcMode", "UTSMode", "CapAdd", "SecurityOpt", "Devices",
            "Memory", "NanoCpus", "CpuQuota", "ReadonlyRootfs")
    return {"HostConfig": {k: h.get(k) for k in keep}, "Config": {"User": (info.get("Config") or {}).get("User")},
            "Mounts": [{"Source": m.get("Source"), "Destination": m.get("Destination")} for m in info.get("Mounts") or []]}


class Reporter:
    def __init__(self, url, token, host, ca_file, dry_run):
        self.url, self.token, self.host, self.ca, self.dry = url, token, host, ca_file, dry_run

    def send(self, **args):
        args = {"host": self.host, **{k: v for k, v in args.items() if v is not None}}
        if self.dry:
            print(json.dumps(args))
            return
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "report_container_event", "arguments": args}}).encode()
        req = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {self.token}"})
        ctx = ssl.create_default_context(cafile=self.ca) if self.url.startswith("https") else None
        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                res = (json.loads(r.read()).get("result") or {}).get("structuredContent") or {}
                if res.get("findings"):
                    print(f"[docker-agent] llmwatch: {res.get('verdict')} for {args.get('container_name')} "
                          f"({len(res['findings'])} findings)", file=sys.stderr)
        except Exception as e:
            print(f"[docker-agent] report failed: {e}", file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="llmwatch Docker watcher (Lounge Code session containers)")
    ap.add_argument("--url", default=os.environ.get("LLMWATCH_URL", "http://127.0.0.1:8765/mcp"))
    ap.add_argument("--token-file")
    ap.add_argument("--name", default=socket.gethostname(), help="host name reported to llmwatch")
    ap.add_argument("--socket", default="/var/run/docker.sock")
    ap.add_argument("--label", default="lounge.session", help="label marking session containers ('' to disable)")
    ap.add_argument("--name-regex", help="also match containers whose name matches this regex")
    ap.add_argument("--ca-file")
    ap.add_argument("--once", action="store_true", help="audit running containers, then exit")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    token = open(a.token_file).read().strip() if a.token_file else os.environ.get("LLMWATCH_TOKEN", "")
    if not a.dry_run and not token:
        print("set LLMWATCH_TOKEN or --token-file", file=sys.stderr)
        return 2
    d = Docker(a.socket)
    rep = Reporter(a.url, token, a.name, a.ca_file, a.dry_run)
    label = a.label or None
    rx = re.compile(a.name_regex) if a.name_regex else None
    known: dict[str, tuple[str, str | None]] = {}   # id -> (name, session)

    def consider(cid: str, event: str = "config"):
        try:
            info = d.get(f"/containers/{cid}/json")
        except RuntimeError:
            return None
        ok, session = matches(info, label, rx)
        if not ok:
            return None
        name = info.get("Name", "").lstrip("/") or cid[:12]
        known[cid] = (name, session)
        rep.send(container_id=cid, container_name=name, session=session, event=event, config=config_subset(info))
        return known[cid]

    for c in d.get("/containers/json"):
        consider(c["Id"])
    if a.once:
        return 0
    while True:
        try:
            for ev in d.events({"type": ["container"], "event": ["start", "exec_create", "die", "oom", "destroy"]}):
                cid = ev.get("id") or (ev.get("Actor") or {}).get("ID")
                action = (ev.get("Action") or ev.get("status") or "").split(":", 1)[0]
                if action == "start":
                    consider(cid, "start")
                    continue
                if cid not in known and consider(cid) is None:
                    continue
                name, session = known[cid]
                if action == "exec_create":
                    rep.send(container_id=cid, container_name=name, session=session, event="exec", command=exec_command(ev))
                elif action in ("die", "oom"):
                    rep.send(container_id=cid, container_name=name, session=session, event=action)
                elif action == "destroy":
                    known.pop(cid, None)
        except Exception as e:
            print(f"[docker-agent] event stream error: {e}; reconnecting in 5 s", file=sys.stderr)
        time.sleep(5)


if __name__ == "__main__":
    sys.exit(main())
