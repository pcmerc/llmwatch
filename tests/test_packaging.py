"""Settings the Docker image relies on: LLMWATCH_STATE_DIR and serve --host/--port."""

import json

from llmwatch import server
from llmwatch.__main__ import main as cli
from llmwatch.config import Config


def test_state_dir_env_overrides_config(tmp_path, monkeypatch):
    conf = tmp_path / "c.json"
    conf.write_text(json.dumps({"state_dir": str(tmp_path / "from-config")}))
    monkeypatch.setenv("LLMWATCH_STATE_DIR", str(tmp_path / "from-env"))
    cfg = Config.load(str(conf))
    assert cfg.state_dir == tmp_path / "from-env" and cfg.state_dir.is_dir()
    monkeypatch.delenv("LLMWATCH_STATE_DIR")
    assert Config.load(str(conf)).state_dir == tmp_path / "from-config"


def test_serve_host_and_port_override_config(tmp_path, monkeypatch):
    conf = tmp_path / "c.json"
    conf.write_text(json.dumps({"state_dir": str(tmp_path / "s"),
                                "server": {"http_host": "127.0.0.1", "http_port": 1, "http_token": "t" * 32}}))
    seen = {}

    def fake_http_server(handler, cfg):
        seen.update(host=cfg["server"]["http_host"], port=cfg["server"]["http_port"])
        raise SystemExit(0)

    monkeypatch.setattr(server, "make_http_server", fake_http_server)
    monkeypatch.setattr(server, "verify_self_on_start", lambda app: None, raising=False)
    try:
        cli(["--config", str(conf), "serve", "--http", "--host", "0.0.0.0", "--port", "9999"])
    except SystemExit:
        pass
    assert seen == {"host": "0.0.0.0", "port": 9999}
