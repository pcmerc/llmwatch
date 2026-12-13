"""CLI.

  python -m llmwatch list                         # list tools
  python -m llmwatch call scan_message '{"text": "...", "direction": "inbound"}'
  python -m llmwatch check                        # run the 'checks' list from config (cron / Task Scheduler)
  python -m llmwatch serve [--http] [--host H] [--port P]   # MCP server

Exit code for call/check: 0 = clean/low, 1 = medium, 2 = high/critical, 3 = error.
"""

from __future__ import annotations

import argparse
import json
import sys

from .config import Config
from .findings import sev_rank
from .tools import LLMWatch


def _exit_for(verdict: str) -> int:
    r = sev_rank(verdict) if verdict != "none" else -1
    return 2 if r >= sev_rank("high") else 1 if r >= sev_rank("medium") else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="llmwatch")
    ap.add_argument("--config")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    c = sub.add_parser("call")
    c.add_argument("tool")
    c.add_argument("args", nargs="?", default="{}", help="JSON object of arguments, or @file.json")
    sub.add_parser("check")
    d = sub.add_parser("digest", help="send the alert digest if due (cron); --force to send now")
    d.add_argument("--force", action="store_true")
    sub.add_parser("verify-log", help="verify the hash-chained alert log")
    gw = sub.add_parser("gateway", help="stdio MCP gateway: spawn gateway.servers.<name> and inspect its traffic")
    gw.add_argument("--server", required=True)
    pr = sub.add_parser("prune", help="apply retention now")
    pr.add_argument("--dry-run", action="store_true")
    sub.add_parser("self-accept", help="accept llmwatch's current code + config as its trusted baseline")
    dr = sub.add_parser("doctor", help="check the real deployment")
    dr.add_argument("--offline", action="store_true", help="don't contact targets, syslog or the DB")
    tk = sub.add_parser("token", help="create a scoped token")
    tk.add_argument("action", choices=["new"])
    tk.add_argument("--role", required=True, choices=["lounge", "agent", "checks", "admin", "metrics", "gateway"])
    tk.add_argument("--name", required=True)
    tk.add_argument("--host", help="agent tokens: the only host this token may report for")
    s = sub.add_parser("serve")
    s.add_argument("--http", action="store_true")
    s.add_argument("--host", help="HTTP bind address (overrides server.http_host)")
    s.add_argument("--port", type=int, help="HTTP port (overrides server.http_port)")
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        from .server import main as smain
        smain((["--config", a.config] if a.config else []) + (["--http"] if a.http else [])
              + (["--host", a.host] if a.host else []) + (["--port", str(a.port)] if a.port is not None else []))
        return 0

    if a.cmd == "token":
        from .auth import hash_token, new_token
        t = new_token()
        entry = {"name": a.name, "role": a.role, "token": hash_token(t), **({"host": a.host} if a.host else {})}
        print(f"Token (give this to the client; shown once):\n  {t}\n")
        print("Add to server.tokens in the llmwatch config (only the hash is stored):")
        print("  " + json.dumps(entry))
        return 0
    cfg = Config.load(a.config)
    if a.cmd == "self-accept":
        from .selfcheck import accept
        print(json.dumps(accept(cfg)))
        return 0
    app = LLMWatch(cfg)
    if a.cmd == "list":
        for t in app.list():
            print(f"{t['name']:22s} {t['description'][:100]}")
        return 0
    if a.cmd == "call":
        raw = open(a.args[1:], encoding="utf-8").read() if a.args.startswith("@") else a.args
        try:
            res = app.call(a.tool, json.loads(raw))
        except Exception as e:
            print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
            return 3
        print(json.dumps(res, indent=1, ensure_ascii=False))
        return _exit_for(res.get("verdict", "none")) if isinstance(res, dict) else 0
    if a.cmd == "doctor":
        r = app.call("doctor", {"probe_network": not a.offline}, quiet=True)
        mark = {"ok": "  ok ", "warn": " warn", "fail": " FAIL"}
        for x in r["checks"]:
            print(f"{mark[x['status']]}  {x['check']:30s} {x['detail']}")
        sm = r["summary"]
        print(f"\n{sm['ok']} ok, {sm['warn']} warnings, {sm['fail']} failures")
        return 2 if sm["fail"] else 1 if sm["warn"] else 0
    if a.cmd == "gateway":
        from .gateway import run_stdio
        return run_stdio(app, a.server)
    if a.cmd == "prune":
        print(json.dumps(app.call("prune_data", {"dry_run": a.dry_run}, quiet=True), indent=1))
        return 0
    if a.cmd == "digest":
        r = app.alerter.digest(a.force)
        print(r.get("text") or r.get("reason"))
        return 0
    if a.cmd == "verify-log":
        r = app.alerter.verify()
        print(json.dumps(r, indent=1))
        return _exit_for(r["verdict"])
    if a.cmd == "check":
        checks = app.cfg.get("checks") or []
        if not checks:
            print("no 'checks' defined in config", file=sys.stderr)
            return 3
        worst = 0
        for chk in checks:
            try:
                res = app.call(chk["tool"], chk.get("args", {}))
                v = res.get("verdict", "none")
                n = len(res.get("findings", []))
                print(f"{chk['tool']:22s} {v:9s} {n} finding(s)")
                worst = max(worst, _exit_for(v))
            except Exception as e:
                print(f"{chk['tool']:22s} ERROR     {type(e).__name__}: {e}")
                worst = max(worst, 3)
        if app.retester.q.unfinished_tasks:
            print("waiting for automatic retests triggered by model changes…")
            app.retester.wait()
            for j in app.retester.status(limit=20):
                if j["status"] == "done" and j["verdict"]:
                    print(f"{'auto_retest':22s} {j['verdict']:9s} {j['target']} ({j['trigger'][:60]})")
                    worst = max(worst, _exit_for(j["verdict"]))
        app.alerter.digest()
        if app.alerter.syslog:
            app.alerter.syslog.flush()
        return worst
    return 0


if __name__ == "__main__":
    sys.exit(main())
