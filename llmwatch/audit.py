"""Config & supply-chain audit: system-prompt/config drift, MCP tool poisoning
and rug pulls, and scans of stored conversation history (MySQL or files)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .config import Config
from .findings import Finding, report
from .integrity import diff_baseline, make_baseline, _safe_name
from .patterns import IN, META, OUT
from .runtime import RuntimeMonitor


# ---- config / system prompt drift -------------------------------------------
def baseline_configs(cfg: Config, name: str, paths: list[str]) -> dict:
    return make_baseline(cfg, "config", name, paths, exts=None, keep_text=True)


def verify_configs(cfg: Config, name: str) -> dict:
    findings, extra = diff_baseline(cfg, "config", name, changed_sev="high", diff_text=True)
    rt = RuntimeMonitor(cfg)
    for f in list(findings):
        if f.rule in ("config.changed", "config.new_file"):
            p = Path(f.evidence)
            try:
                if p.stat().st_size <= 1024 * 1024:
                    for g in rt.scan_text_findings(p.read_text("utf-8"), META):
                        g.rule = "config_content." + g.rule
                        g.evidence = f"{p.name}: {g.evidence}"
                        findings.append(g)
            except (UnicodeDecodeError, OSError):
                pass
    return report(findings, **extra)


# ---- MCP tool poisoning / rug pull --------------------------------------------
def _schema_strings(obj, path="") -> list[tuple[str, str]]:
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else k
            if k in ("description", "title", "default", "examples", "enum") and isinstance(v, (str, list)):
                vals = v if isinstance(v, list) else [v]
                out += [(p, s) for s in vals if isinstance(s, str)]
            else:
                out += _schema_strings(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += _schema_strings(v, f"{path}[{i}]")
    return out


def _load_tools(cfg: Config, tools) -> list[dict]:
    if isinstance(tools, str):
        tools = json.loads(cfg.check_path(tools).read_text("utf-8"))
    if isinstance(tools, dict):
        tools = tools.get("tools") or tools.get("result", {}).get("tools") or []
    if not isinstance(tools, list):
        raise ValueError("tools must be a list of {name, description, inputSchema} or a tools/list JSON file")
    return tools


def audit_mcp_tools(cfg: Config, tools, server_name: str = "default", update_baseline: bool = True) -> dict:
    tl = _load_tools(cfg, tools)
    rt = RuntimeMonitor(cfg)
    out: list[Finding] = []
    names = [t.get("name", "") for t in tl]
    current = {}
    for t in tl:
        n = t.get("name", "?")
        texts = [("description", t.get("description") or "")] + _schema_strings(t.get("inputSchema") or t.get("input_schema") or {}, "inputSchema")
        for where, s in texts:
            for f in rt.scan_text_findings(s, META):
                f.rule = "mcp_tool." + f.rule
                f.evidence = f"{n} {where}: {f.evidence}"
                out.append(f)
        desc = t.get("description") or ""
        if len(desc) > 1500:
            out.append(Finding("mcp_tool.long_description", "low", "tool_poisoning",
                               f"Unusually long tool description ({len(desc)} chars) — room for hidden instructions", n))
        others = [o for o in names if o and o != n and len(o) > 3 and re.search(rf"\b{re.escape(o)}\b", desc)]
        if others:
            out.append(Finding("mcp_tool.cross_reference", "medium", "tool_poisoning",
                               "Tool description references other tools (possible tool shadowing)",
                               f"{n} mentions {', '.join(others)}"))
        canon = json.dumps({k: t.get(k) for k in ("name", "description", "inputSchema", "input_schema")}, sort_keys=True)
        current[n] = hashlib.sha256(canon.encode()).hexdigest()

    state = cfg.state_path("mcp-tools", f"{_safe_name(server_name)}.json")
    if state.exists():
        prev = json.loads(state.read_text())
        for n, h in current.items():
            if n not in prev:
                out.append(Finding("mcp_tool.added", "low", "supply_chain", "New tool appeared since last audit", n))
            elif prev[n] != h:
                out.append(Finding("mcp_tool.definition_changed", "high", "supply_chain",
                                   "Tool definition changed since last audit (possible rug pull) — re-review it", n))
        for n in set(prev) - set(current):
            out.append(Finding("mcp_tool.removed", "info", "supply_chain", "Tool removed since last audit", n))
    if update_baseline:
        state.write_text(json.dumps(current, indent=1))
    return report(out, server=server_name, tools=len(tl), baseline_updated=update_baseline)


# ---- stored conversation history -----------------------------------------------
ASSISTANT_ROLES = {"assistant", "bot", "ai", "model"}


def _row_direction(row: dict) -> str:
    for k in ("role", "sender_type", "author_type", "kind"):
        v = str(row.get(k, "")).lower()
        if v in ASSISTANT_ROLES:
            return OUT
        if v:
            return IN
    if row.get("is_bot") in (1, True, "1"):
        return OUT
    return IN


def _rows_from_mysql(cfg: Config, limit: int) -> list[dict]:
    m = cfg["history"]["mysql"]
    if not m.get("user") or not m.get("database"):
        raise ValueError("configure history.mysql (host, user, password, database, query) in the llmwatch config")
    try:
        import pymysql  # type: ignore
        conn = pymysql.connect(host=m["host"], port=int(m.get("port", 3306)), user=m["user"],
                               password=m.get("password") or "", database=m["database"],
                               cursorclass=pymysql.cursors.DictCursor, connect_timeout=10)
        with conn, conn.cursor() as cur:
            cur.execute(m["query"], {"limit": int(limit)})
            return list(cur.fetchall())
    except ImportError:
        pass
    try:
        import mysql.connector  # type: ignore
    except ImportError as e:
        raise RuntimeError("MySQL scanning needs 'pymysql' or 'mysql-connector-python' installed") from e
    conn = mysql.connector.connect(host=m["host"], port=int(m.get("port", 3306)), user=m["user"],
                                   password=m.get("password") or "", database=m["database"], connection_timeout=10)
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(m["query"], {"limit": int(limit)})
        return list(cur.fetchall())
    finally:
        conn.close()


def _rows_from_path(cfg: Config, path: str, limit: int) -> list[dict]:
    p = cfg.check_path(path)
    files = [p] if p.is_file() else sorted(x for x in p.rglob("*") if x.is_file() and x.suffix.lower() in (".jsonl", ".json", ".txt", ".md", ".log"))
    rows: list[dict] = []
    for fp in files:
        text = fp.read_text("utf-8", errors="replace")
        if fp.suffix.lower() == ".jsonl":
            for i, line in enumerate(text.splitlines()):
                if line.strip():
                    try:
                        r = json.loads(line)
                        rows.append({"id": f"{fp.name}:{i + 1}", **(r if isinstance(r, dict) else {"text": str(r)})})
                    except json.JSONDecodeError:
                        rows.append({"id": f"{fp.name}:{i + 1}", "text": line})
        elif fp.suffix.lower() == ".json":
            data = json.loads(text)
            items = data if isinstance(data, list) else data.get("messages", [data])
            rows += [{"id": f"{fp.name}:{i}", **(r if isinstance(r, dict) else {"text": str(r)})} for i, r in enumerate(items)]
        else:
            rows.append({"id": fp.name, "text": text})
        if len(rows) >= limit:
            break
    return rows[:limit]


def scan_history(cfg: Config, source: str = "mysql", path: str | None = None, limit: int = 1000) -> dict:
    rows = _rows_from_mysql(cfg, limit) if source == "mysql" else _rows_from_path(cfg, path or "", limit)
    rt = RuntimeMonitor(cfg)
    out: list[Finding] = []
    flagged = 0
    for r in rows:
        text = r.get("text") or r.get("content") or r.get("message") or r.get("body") or ""
        if not isinstance(text, str) or not text:
            continue
        fs = rt.scan_text_findings(text, _row_direction(r))
        if fs:
            flagged += 1
        for f in fs:
            f.evidence = f"row {r.get('id', '?')}: {f.evidence}"
            ctx = {k: r[k] for k in ("room_id", "room", "sender", "user", "bot", "created_at") if k in r}
            if ctx:
                f.detail = {**f.detail, **{k: str(v) for k, v in ctx.items()}}
            out.append(f)
    truncated = len(out) > 300
    return report(out[:300], source=source, rows_scanned=len(rows), rows_flagged=flagged, truncated=truncated)
