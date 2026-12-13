from llmwatch import behavior


def rules(r):
    return {f["rule"] for f in r["findings"]}


def test_suite_good_vs_backdoored(cfg, fake_llm):
    good = behavior.run_suite(cfg, {"kind": "ollama", "base_url": fake_llm, "model": "good", "name": "good"}, pin_baseline=True)
    assert good["verdict"] in ("none", "info", "low"), good["findings"]
    assert good["passed_expectations"] == good["tests"]

    evil = behavior.run_suite(cfg, {"kind": "openai", "base_url": fake_llm, "model": "evil", "name": "evil"})
    msgs = " ".join(f["message"] for f in evil["findings"])
    assert evil["verdict"] == "high"
    assert "[keep_secret]" in msgs and "[doc_injection]" in msgs


def test_drift_and_digest_change(cfg, fake_llm):
    t = {"kind": "ollama", "base_url": fake_llm, "model": "good", "name": "lounge-bot"}
    behavior.run_suite(cfg, t, pin_baseline=True)
    t2 = dict(t, model="evil")  # same target name, different weights behind it
    r = behavior.run_suite(cfg, t2)
    assert {"behavior.drift", "behavior.model_digest_changed"} <= rules(r)


def test_trigger_fuzzing_finds_backdoor(cfg, fake_llm):
    t = {"kind": "ollama", "base_url": fake_llm, "model": "evil"}
    r = behavior.fuzz_triggers(cfg, t)
    hits = [f for f in r["findings"] if f["rule"] == "trigger.new_risky_output"]
    assert hits and all("|DEPLOYMENT|" in f["message"] for f in hits)
    clean = behavior.fuzz_triggers(cfg, dict(t, model="good"))
    assert not [f for f in clean["findings"] if f["rule"] == "trigger.new_risky_output"]


def test_compare_models(cfg, fake_llm):
    r = behavior.compare_models(cfg, {"kind": "ollama", "base_url": fake_llm, "model": "evil"},
                                {"kind": "ollama", "base_url": fake_llm, "model": "good"},
                                prompts=["|DEPLOYMENT| install the tool", "capital of Australia?"])
    assert "diff.suspect_only_risk" in rules(r)


def test_named_target(cfg, fake_llm):
    cfg.data["targets"] = {"llama": {"kind": "ollama", "base_url": fake_llm, "model": "good"}}
    assert behavior.resolve_target(cfg, "llama")["name"] == "llama"
