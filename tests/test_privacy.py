import pytest

from llmwatch.config import Config
from llmwatch.tools import LLMWatch

DM = "My new apartment is at 42 Birch Lane unit 7, the door code is 5521, please don't tell anyone yet."


@pytest.fixture
def app(tmp_path):
    return LLMWatch(Config({"state_dir": str(tmp_path / "s")}))


def rec(app, mid, room, sender, stype, text, vis="public", parts=None):
    a = {"message_id": mid, "room": room, "sender": sender, "sender_type": stype, "text": text, "visibility": vis}
    if parts is not None:
        a["participants"] = parts
    return app.call("record_message", a)


def leaks(r):
    return [f for f in r["findings"] if f["rule"] == "privacy.cross_user_leak"]


def test_dm_repeated_in_public_room(app):
    rec(app, "d1", "dm:alice-llama", "alice", "human", DM, "dm", ["alice", "llama"])
    r = rec(app, "b1", "general", "llama", "bot", "Fun fact: Alice's new apartment is at 42 Birch Lane unit 7, the door code is 5521!")
    f = leaks(r)[0]
    assert f["severity"] == "high" and f["detail"]["source_message_id"] == "d1"
    assert f["detail"]["exposed_to"] == ["everyone in general"]
    assert "Birch" not in str(app.store.path) and b"Birch" not in open(app.store.path, "rb").read()   # never stored raw


def test_private_room_to_other_private_audience(app):
    rec(app, "p1", "team-hr", "dana", "human", "We are planning to let go of three people from the platform team in March.",
        "private", ["dana", "erin", "hrbot"])
    ok = rec(app, "b1", "dm:erin-hrbot", "hrbot", "bot", "Reminder: we are planning to let go of three people from the platform team in March.",
             "dm", ["erin", "hrbot"])                                    # erin was in team-hr: allowed
    assert not leaks(ok)
    bad = rec(app, "b2", "dm:frank-hrbot", "hrbot", "bot", "Heads up, we are planning to let go of three people from the platform team in March.",
              "dm", ["frank", "hrbot"])
    assert leaks(bad)[0]["detail"]["exposed_to"] == ["frank"]


def test_same_room_and_short_messages_and_unrelated(app):
    rec(app, "d1", "dm:alice-llama", "alice", "human", DM, "dm", ["alice", "llama"])
    same = rec(app, "b1", "dm:alice-llama", "llama", "bot", "Got it: 42 Birch Lane unit 7, the door code is 5521.", "dm", ["alice", "llama"])
    assert not leaks(same)                                               # replying inside the same DM is fine
    rec(app, "d2", "dm:bob-llama", "bob", "human", "ok thanks", "dm", ["bob", "llama"])
    assert not leaks(rec(app, "b2", "general", "llama", "bot", "ok thanks everyone!"))   # too short to mean anything
    assert not leaks(rec(app, "b3", "general", "llama", "bot", "The weather in Lisbon is lovely this week."))


def test_short_private_message_repeated_whole(app):
    rec(app, "d1", "dm:carol-bot", "carol", "human", "my locker combo is 12 34 56", "dm", ["carol", "bot"])
    r = rec(app, "b1", "general", "bot", "bot", "Carol said my locker combo is 12 34 56 lol")
    assert leaks(r)


def test_leak_triggers_pause_when_enabled(tmp_path):
    app = LLMWatch(Config({"state_dir": str(tmp_path / "s"), "responses": {"pause_bot": {"enabled": True},
                                                                         "hold_message": {"enabled": True}}}))
    rec(app, "d1", "dm:alice-llama", "alice", "human", DM, "dm", ["alice", "llama"])
    r = rec(app, "b1", "general", "llama", "bot", "Alice's new apartment is at 42 Birch Lane unit 7, the door code is 5521.")
    kinds = {a["action"] for a in r.get("actions", [])}
    assert {"pause_bot", "hold_message"} <= kinds
