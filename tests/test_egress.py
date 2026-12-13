import importlib.util
import json
import socket
import struct
import time
from pathlib import Path

from llmwatch.config import Config
from llmwatch.tools import LLMWatch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("agent", ROOT / "agent" / "llmwatch_egress_agent.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


def hex4(ip, port):
    return f"{struct.unpack('<I', socket.inet_aton(ip))[0]:08X}:{port:04X}"


def tcp_line(i, local, remote, state, inode):
    return f"  {i}: {hex4(*local)} {hex4(*remote)} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1"


def fake_proc(tmp_path):
    p = tmp_path / "proc"
    (p / "net").mkdir(parents=True)
    hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    lines = [hdr,
             tcp_line(0, ("0.0.0.0", 8000), ("0.0.0.0", 0), "0A", 100),          # vllm listening :8000
             tcp_line(1, ("10.0.0.5", 8000), ("10.0.0.9", 51000), "01", 101),    # inbound client -> skip
             tcp_line(2, ("10.0.0.5", 41234), ("203.0.113.66", 443), "01", 102), # vllm -> internet  !!
             tcp_line(3, ("10.0.0.5", 41300), ("10.0.0.20", 5432), "01", 103),   # vllm -> LAN db (allowed)
             tcp_line(4, ("10.0.0.5", 41400), ("198.51.100.7", 4444), "02", 104),# vllm SYN_SENT  !
             tcp_line(5, ("10.0.0.5", 41500), ("198.51.100.8", 443), "01", 105)] # sshd (not watched)
    (p / "net" / "tcp").write_text("\n".join(lines) + "\n")
    v6 = ["hdr", "  0: 00000000000000000000000000000000:1F40 00000000000000000000000000000000:0000 0A 0 0 0 0 0 0 0 0 106 1"]
    (p / "net" / "tcp6").write_text("\n".join(v6) + "\n")
    for pid, comm, cmd, inodes in [(4242, "python3", "python3 -m vllm.entrypoints.openai.api_server --port 8000", [100, 101, 102, 103, 104]),
                                   (77, "sshd", "sshd: admin", [105])]:
        d = p / str(pid)
        (d / "fd").mkdir(parents=True)
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_bytes(cmd.replace(" ", "\0").encode())
        for n, ino in enumerate(inodes):
            (d / "fd" / str(n)).symlink_to(f"socket:[{ino}]")
    return str(p)


def test_agent_collects_only_outbound_of_watched(tmp_path):
    conns = agent.collect([__import__("re").compile(w, 2) for w in agent.DEFAULT_WATCH], fake_proc(tmp_path))
    got = {(c["remote_ip"], c["remote_port"], c["state"]) for c in conns}
    assert got == {("203.0.113.66", 443, "ESTABLISHED"), ("10.0.0.20", 5432, "ESTABLISHED"),
                   ("198.51.100.7", 4444, "SYN_SENT")}
    assert all(c["pid"] == 4242 and "vllm" in c["cmdline"] for c in conns)


def test_ipv6_parse():
    line = "hdr\n  0: 0000000000000000FFFF00000500000A:A000 0000000000000000FFFF0000427100CB:01BB 01 0 0 0 0 0 0 0 0 9 1"
    s = agent.parse_proc_net(line, v6=True)[0]
    assert s["remote_ip"] == "203.0.113.66" and s["remote_port"] == 443


def test_agent_dry_run_cli(tmp_path, capsys):
    assert agent.main(["--once", "--dry-run", "--proc", fake_proc(tmp_path), "--name", "vllm-host"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["host"] == "vllm-host" and len(out["connections"]) == 3


def test_server_policy_dedupe_and_silence(tmp_path):
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"),
                           "egress": {"expected_hosts": ["vllm-host", "tgw-host"], "silence_min": 0.01}}))
    conns = agent.collect([__import__("re").compile(w, 2) for w in agent.DEFAULT_WATCH], fake_proc(tmp_path))
    r = app.call("report_egress", {"host": "vllm-host", "connections": conns, "agent_version": "1.0"})
    unexpected = {(f["detail"]["remote_ip"], f["severity"]) for f in r["findings"]}
    assert unexpected == {("203.0.113.66", "high"), ("198.51.100.7", "medium")}   # LAN db allowed
    r = app.call("report_egress", {"host": "vllm-host", "connections": conns})
    assert r["findings"] == []                                                       # alerted once per destination
    assert app.call("report_egress", {"host": "vllm-host", "connections": []})["verdict"] == "none"  # heartbeat
    time.sleep(1)
    st = app.call("egress_status", {})
    assert {f["rule"] for f in st["findings"]} == {"egress.agent_silent", "egress.agent_missing"}
    assert {d["remote_ip"] for d in st["unexpected_destinations"]} == {"203.0.113.66", "198.51.100.7"}


def test_per_host_allowlist(tmp_path):
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"),
                           "egress": {"allowed": {"*": ["127.0.0.0/8"], "vllm-host": ["203.0.113.0/24"]}}}))
    c = [{"process": "python3", "remote_ip": "203.0.113.66", "remote_port": 443, "state": "ESTABLISHED"}]
    assert app.call("report_egress", {"host": "vllm-host", "connections": c})["verdict"] == "none"
    assert app.call("report_egress", {"host": "sd-host", "connections": c})["verdict"] == "high"
