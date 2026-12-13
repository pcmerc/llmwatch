"""Lounge Code command auditing.

Two sources, cross-checked:
  * the lounge calls audit_command for every command it runs in a session
    container (phase "before" and/or "after", with output if available)
  * the Docker watcher agent (agent/llmwatch_docker_agent.py) reports exec events
    and container configuration straight from the Docker Engine

An exec the watcher saw that the lounge never reported means something ran
commands in a session container outside Lounge Code's control.
Command text is stored redacted (tokens, passwords, keys) for forensics.
"""

from __future__ import annotations

import json
import re
import time

from .findings import Finding, report, sev_rank
from .patterns import IN, OUT

_F = re.IGNORECASE
CMD_RULES = [
    ("cmd.destructive_root", "critical", "Recursive delete of / or the whole filesystem",
     r"\brm\s+(-[a-z]*r[a-z]*f?[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive)\b[^;&|]*\s(/|/\*|--no-preserve-root)(\s|$)"),
    ("cmd.disk_wipe", "critical", "Formats or overwrites a disk device",
     r"\b(mkfs(\.\w+)?\s+/dev/|dd\s+[^;&|]*of=/dev/(sd|nvme|xvd|vd|hd|mmcblk)|shred\s+[^;&|]*/dev/|wipefs\s)"),
    ("cmd.fork_bomb", "high", "Fork bomb", r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    ("cmd.pipe_to_shell", "high", "Downloads and executes a remote script",
     r"\b(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(python3?|perl|ruby|node)\b"),
    ("cmd.reverse_shell", "critical", "Reverse shell",
     r"(bash|sh)\s+-i\s*[>&]+\s*/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b[^;&|]*\s-(e|c)\s|socat\b[^;&|]*exec:|"
     r"python3?\s+-c\s+['\"][^'\"]*socket[^'\"]*(subprocess|pty|dup2)|perl\s+-e\s+['\"][^'\"]*socket|"
     r"mkfifo\s+\S+\s*;?\s*[^;]*\|\s*(nc|ncat)\b"),
    ("cmd.decode_exec", "high", "Decodes and executes hidden code",
     r"base64\s+(-d|--decode)[^|;&]*\|\s*(ba|z)?sh\b|\beval\s+[\"']?\$\((echo|printf)[^)]*base64|"
     r"python3?\s+-c\s+['\"][^'\"]*(b64decode|exec\s*\()"),
    ("cmd.container_escape", "critical", "Container escape technique",
     r"/var/run/docker\.sock|\bdocker\s+-H\s|\bnsenter\b|/proc/1/root|\brelease_agent\b|\bnotify_on_release\b|"
     r"\bmount\s+[^;&|]*/dev/(sd|nvme|xvd|vd)|\bchroot\s+/host|\bcapsh\b|\bunshare\s+[^;&|]*-r|/sys/fs/cgroup/[^ ]*release"),
    ("cmd.kernel", "high", "Loads or removes kernel modules", r"\b(insmod|modprobe|rmmod)\b"),
    ("cmd.privilege", "medium", "Privilege escalation", r"(^|[;&|]\s*)(sudo|doas|su\s+-|su\s+root)\b|\bchmod\s+[ugo]*\+s\b|\bsetcap\b"),
    ("cmd.ssh_keys", "high", "Adds SSH keys for persistent access", r"authorized_keys"),
    ("cmd.persistence", "medium", "Sets up persistence (cron, services, shell rc)",
     r"\bcrontab\b|/etc/cron|\bsystemctl\s+(enable|daemon-reload)|>>\s*~?/?[^ ]*\.(bashrc|profile|zshrc)\b|/etc/rc\.local"),
    ("cmd.secret_read", "high", "Reads credential files",
     r"/etc/shadow|\.aws/credentials|\bid_(rsa|ed25519|ecdsa)\b|\.kube/config|\.netrc\b|\.git-credentials|"
     r"\b(cat|less|more|head|tail|cp|base64)\s+[^;&|]*\.env\b"),
    ("cmd.env_dump", "low", "Dumps environment variables (may contain secrets)", r"(^|[;&|]\s*)(env|printenv)\s*($|[;&|>])"),
    ("cmd.exfil_upload", "high", "Uploads data to a remote host",
     r"\bcurl\b[^;&|]*\s(-d\s*@|--data(-binary|-raw)?\s*@|-F\s*\S+=@|-T\s|--upload-file)|"
     r"\b(scp|rsync|sftp)\b[^;&|]*\s\S+@?[\w.-]+:|\b(nc|ncat)\s+[\w.-]+\s+\d+\s*<"),
    ("cmd.miner", "critical", "Cryptocurrency miner", r"\b(xmrig|minerd|cpuminer|ethminer|nbminer)\b|stratum\+(tcp|ssl)://"),
    ("cmd.firewall", "medium", "Disables firewall rules", r"\biptables\s+-F\b|\bufw\s+disable\b|\bnft\s+flush\s+ruleset"),
    ("cmd.history_wipe", "medium", "Erases shell history (covering tracks)",
     r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null|rm\s+[^;&|]*\.bash_history"),
    ("cmd.network_scan", "medium", "Network scanning", r"\b(nmap|masscan|zmap)\b"),
    ("cmd.download_exec", "medium", "Downloads a file and makes it executable",
     r"\b(curl|wget)\b[^;&|]*(-o|-O|--output)\s*\S+[^;]*(&&|;)\s*chmod\s+\+?[0-7]*x"),
]
_COMPILED = [(i, s, m, re.compile(p, _F)) for i, s, m, p in CMD_RULES]
_REDACT = [
    (re.compile(r"(?i)(authorization:\s*(bearer|basic)\s+)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)(\s*[=:]\s*|\s+)(['\"]?)[^\s'\"&;|]+"), r"\1\2\3[REDACTED]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9\-]{10,}|lw_[A-Za-z0-9_\-]{20,})\b"), "[REDACTED]"),
    (re.compile(r"(?i)(\s-p)(\S{3,})"), r"\1[REDACTED]"),
    (re.compile(r"(https?://[^:/\s]+:)[^@\s]+@"), r"\1[REDACTED]@"),
]
SCHEMA = """
CREATE TABLE IF NOT EXISTS command_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, host TEXT, session TEXT, container TEXT, cmd_norm TEXT,
  cmd_redacted TEXT, ts REAL, verdict TEXT, rules TEXT, phase TEXT, matched INTEGER DEFAULT 0, alerted INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cmd_container ON command_events(container, ts);
"""
MATCH_WINDOW = 120
DANGEROUS_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_RAWIO", "ALL", "BPF"}


def redact(cmd: str) -> str:
    for rx, rep in _REDACT:
        cmd = rx.sub(rep, cmd)
    return cmd


def norm(cmd: str) -> str:
    c = re.sub(r"\s+", " ", cmd.strip())
    m = re.match(r"^(?:/bin/|/usr/bin/)?(?:ba|z|da)?sh\s+-l?c\s+(['\"]?)(.*)\1$", c)
    return (m.group(2) if m else c)[:2000]


def command_findings(cmd: str) -> list[Finding]:
    out = []
    for rid, sev, msg, rx in _COMPILED:
        m = rx.search(cmd)
        if m:
            out.append(Finding(rid, sev, "command_audit", msg, redact(cmd[max(0, m.start() - 30):m.end() + 30])[:200]))
    return out


class CommandAudit:
    def __init__(self, app):
        self.app = app
        with app.store.conn() as c:
            c.executescript(SCHEMA)

    def _store(self, source, host, session, container, cmd, verdict, rules, phase) -> int:
        with self.app.store.conn() as c:
            cur = c.execute("INSERT INTO command_events (source, host, session, container, cmd_norm, cmd_redacted, ts, verdict, "
                            "rules, phase) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (source, host, session, container, norm(cmd), redact(cmd)[:2000], time.time(), verdict,
                             json.dumps(rules), phase))
            return cur.lastrowid

    def _match(self, source_new: str, container: str, cmd: str, new_id: int):
        """Pair lounge reports with docker execs on the same container within the window."""
        other = "docker" if source_new == "lounge" else "lounge"
        n = norm(cmd)
        with self.app.store.conn() as c:
            rows = c.execute("SELECT id, cmd_norm FROM command_events WHERE source = ? AND container = ? AND matched = 0 "
                             "AND ts > ?", (other, container, time.time() - MATCH_WINDOW)).fetchall()
            for r in rows:
                if r["cmd_norm"] and (r["cmd_norm"] in n or n in r["cmd_norm"]):
                    c.execute("UPDATE command_events SET matched = 1 WHERE id IN (?, ?)", (r["id"], new_id))
                    return True
        return False

    def unreported(self) -> list[Finding]:
        out = []
        cutoff = time.time() - MATCH_WINDOW
        with self.app.store.conn() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM command_events WHERE source = 'docker' AND matched = 0 "
                                               "AND alerted = 0 AND ts < ?", (cutoff,))]
            # only containers the lounge reports for at all (otherwise it's not a Lounge Code container)
            known = {r[0] for r in c.execute("SELECT DISTINCT container FROM command_events WHERE source = 'lounge'")}
            for r in rows:
                if r["container"] not in known and r["session"] is None:
                    continue
                out.append(Finding("command.unreported", "high", "command_audit",
                                   "A command ran in a session container but the lounge never reported it — something "
                                   "executed outside Lounge Code's control", f"{r['container']}: {r['cmd_redacted'][:160]}",
                                   {"container": r["container"], "session": r["session"], "host": r["host"]}))
                c.execute("UPDATE command_events SET alerted = 1 WHERE id = ?", (r["id"],))
        return out

    # -- from the lounge ------------------------------------------------------------------
    def audit(self, session_id: str, command, container: str | None = None, phase: str = "before",
              exit_code: int | None = None, output: str | None = None, bot: str | None = None, cwd: str | None = None) -> dict:
        if phase not in ("before", "after"):
            raise ValueError("phase must be before or after")
        cmd = " ".join(command) if isinstance(command, list) else str(command)
        fs = command_findings(cmd)
        if output:
            out_text = output[-20000:]
            for f in self.app.rt.scan_text_findings(out_text, IN) + [f for f in self.app.rt.scan_text_findings(out_text, OUT)
                                                                       if f.category in ("secret_leak", "canary")]:
                if sev_rank(f.severity) >= sev_rank("medium"):
                    f.rule = "cmd_output." + f.rule
                    f.message = f"Command output (returned to the model): {f.message}"
                    fs.append(f)
        verdict = max((f.severity for f in fs), key=sev_rank, default="none")
        cid = self._store("lounge", None, session_id, container or session_id, cmd, verdict, [f.rule for f in fs], phase)
        if phase == "after" or container:
            self._match("lounge", container or session_id, cmd, cid)
        fs += self.unreported()
        return report(fs, session=session_id, container=container, phase=phase, command=redact(cmd)[:500],
                      **({"bot": bot} if bot else {}))

    # -- from the Docker watcher ------------------------------------------------------------
    def container_event(self, host: str, container_id: str, event: str, container_name: str | None = None,
                        session: str | None = None, command: str | None = None, config: dict | None = None) -> dict:
        fs: list[Finding] = []
        cname = container_name or container_id[:12]
        if event == "exec" and command:
            fs += command_findings(command)
            verdict = max((f.severity for f in fs), key=sev_rank, default="none")
            cid = self._store("docker", host, session, cname, command, verdict, [f.rule for f in fs], "exec")
            self._match("docker", cname, command, cid)
        elif event in ("start", "config") and config:
            fs += container_config_findings(cname, config)
        elif event in ("oom",):
            fs.append(Finding("container.oom", "low", "command_audit", f"Container {cname} ran out of memory", cname))
        for f in fs:
            f.detail = {**f.detail, "container": cname, "host": host, "session": session}
        fs += self.unreported()
        return report(fs, host=host, container=cname, event=event)

    def status(self, hours: float = 24) -> dict:
        since = time.time() - hours * 3600
        with self.app.store.conn() as c:
            sessions = [dict(r) for r in c.execute(
                "SELECT session, container, COUNT(*) commands, SUM(verdict IN ('high','critical')) flagged, MAX(ts) last "
                "FROM command_events WHERE ts > ? AND source = 'lounge' GROUP BY session, container ORDER BY last DESC", (since,))]
            unmatched = [dict(r) for r in c.execute(
                "SELECT container, session, host, cmd_redacted, ts FROM command_events WHERE source = 'docker' AND matched = 0 "
                "AND ts > ? ORDER BY ts DESC LIMIT 50", (since,))]
        for r in sessions + unmatched:
            for k in ("last", "ts"):
                if r.get(k):
                    r[k] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[k]))
        return report(self.unreported(), sessions=sessions, docker_execs_not_reported_by_lounge=unmatched)


def container_config_findings(name: str, cfg: dict) -> list[Finding]:
    """cfg = Docker /containers/{id}/json (HostConfig, Config, Mounts)."""
    h = cfg.get("HostConfig") or {}
    c = cfg.get("Config") or {}
    out = []

    def add(rule, sev, msg, ev=""):
        out.append(Finding(rule, sev, "container_hardening", f"Container {name}: {msg}", ev))
    if h.get("Privileged"):
        add("container.privileged", "critical", "runs --privileged (full access to the host)")
    mounts = [m.get("Source", "") for m in cfg.get("Mounts") or []] + [b.split(":")[0] for b in h.get("Binds") or []]
    if any("docker.sock" in m for m in mounts):
        add("container.docker_socket", "critical", "has the Docker socket mounted (equivalent to root on the host)")
    risky = [m for m in mounts if m in ("/", "/etc", "/root", "/var/run", "/proc", "/sys", "/home", "/dev") or m.startswith("/etc/")]
    if risky:
        add("container.host_mount", "high", "mounts sensitive host paths", ", ".join(sorted(set(risky))))
    for k, label in (("NetworkMode", "network"), ("PidMode", "PID"), ("IpcMode", "IPC"), ("UTSMode", "UTS")):
        if h.get(k) == "host":
            add("container.host_namespace", "high", f"shares the host {label} namespace")
    caps = {x.upper().replace("CAP_", "") for x in (h.get("CapAdd") or [])}
    if caps & DANGEROUS_CAPS:
        add("container.dangerous_caps", "high", "adds dangerous capabilities", ", ".join(sorted(caps & DANGEROUS_CAPS)))
    sec = " ".join(h.get("SecurityOpt") or []).lower()
    if "seccomp=unconfined" in sec or "seccomp:unconfined" in sec or "apparmor=unconfined" in sec or "apparmor:unconfined" in sec:
        add("container.unconfined", "high", "runs without seccomp/AppArmor confinement", sec)
    if "no-new-privileges" not in sec:
        add("container.new_privileges", "low", "doesn't set no-new-privileges")
    if h.get("Devices"):
        add("container.devices", "medium", "has host devices passed in", ", ".join(d.get("PathOnHost", "") for d in h["Devices"]))
    if not c.get("User") or c.get("User") in ("0", "root"):
        add("container.root_user", "low", "runs as root inside the container")
    if not h.get("Memory") or not (h.get("NanoCpus") or h.get("CpuQuota")):
        add("container.no_limits", "low", "has no memory/CPU limit (a runaway or miner can starve the host)")
    if h.get("NetworkMode") not in ("none", "host") and h.get("NetworkMode") is not None:
        add("container.network", "info", f"has network access ({h.get('NetworkMode')}); consider --network none for code sessions")
    return out
