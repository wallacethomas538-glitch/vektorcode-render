# -*- coding: utf-8 -*-
"""JoJoes AI Systems personas wired into VektùrCode chat.

Registry loads (10 personas), baseline on/off, unknown persona rejected
with a clean 400 and NO execution (model never called), ù unescaped in
the JSON on disk, and a selected persona reaches the model as a second
system message. No network, no real keys: urlopen is faked.
"""
import io
import json

import pytest

import app
from vektor_cloud import personas as persona_system

EXPECTED = {"FOUNDER", "CLOSER", "SCRIPTWRITER", "LEDGER", "SIFTER",
            "SECOND-EYES", "HERALD", "STOREHAND", "PITCH", "LAUNCH-PAD"}


def make_handler(method="POST", path="/api/chat", body=None):
    h = app.Handler.__new__(app.Handler)
    h.path = path
    h.command = method
    raw = json.dumps(body if body is not None else {}).encode()
    h.rfile = io.BytesIO(raw)
    h.headers = {"Content-Length": str(len(raw))}
    h.wfile = io.BytesIO()
    h._status = None
    h.send_response = lambda status, message=None: setattr(h, "_status", status)
    h.send_header = lambda key, value: None
    h.end_headers = lambda: None
    h.send_error = lambda code, message=None: setattr(h, "_status", code)
    return h


class FakeResponse:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()
        self.headers = {"Content-Type": "application/json"}

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


# --- registry ---------------------------------------------------------------

def test_registry_loads_ten_personas():
    registry = persona_system.load_registry()
    assert set(registry["personas"].keys()) == EXPECTED
    assert registry["brand_baseline"]["company"] == "JoJoes AI Systems"
    assert registry["brand_baseline"]["flagship_platform"] == "VektùrFlow"


def test_baseline_on_and_off():
    full = persona_system.build_agent_system_prompt("second-eyes")
    assert "# Identity & Brand Baseline" in full
    assert "# Active Persona: SECOND-EYES" in full
    assert "VektùrFlow" in full
    bare = persona_system.build_agent_system_prompt(
        "SECOND-EYES", include_baseline=False)
    assert "# Identity & Brand Baseline" not in bare
    assert "SECOND-EYES" in bare


def test_unknown_persona_raises():
    with pytest.raises(ValueError, match="Unknown persona"):
        persona_system.build_agent_system_prompt("NOPE")


def test_u_grave_unescaped_in_json_on_disk():
    raw = persona_system.DEFAULT_CONFIG_PATH.read_bytes()
    assert "Vektùr".encode("utf-8") in raw
    assert b"\\u00f9" not in raw
    assert "Vektor" not in raw.decode("utf-8")


def test_roster_shape():
    roster = persona_system.roster()
    assert roster["ok"] is True
    assert {p["name"] for p in roster["personas"]} == EXPECTED
    assert all(p["role"] for p in roster["personas"])
    assert all("system_prompt" not in p for p in roster["personas"])


# --- chat wiring --------------------------------------------------------------

def test_persona_reaches_model_as_system_message(monkeypatch):
    monkeypatch.setenv("GROQ_KEYS", "k-test")
    monkeypatch.setitem(app.KEY_POOLS, "groq", ["k-test"])
    monkeypatch.setitem(app.KEY_INDEX, "groq", 0)
    captured = {}

    def fake_urlopen(req, timeout=120):
        captured["payload"] = json.loads(req.data.decode())
        return FakeResponse(
            {"choices": [{"message": {"role": "assistant",
                                      "content": "hooked"}}]})

    monkeypatch.setattr(app, "urlopen", fake_urlopen)
    h = make_handler(body={
        "messages": [{"role": "user", "content": "draft a hook"}],
        "model": "groq", "persona": "CLOSER"})
    h.do_POST()

    assert h._status == 200
    msgs = captured["payload"]["messages"]
    assert msgs[0]["role"] == "system"
    assert msgs[1]["role"] == "system"
    assert "# Active Persona: CLOSER" in msgs[1]["content"]
    assert "JoJoes AI Systems" in msgs[1]["content"]


def test_unknown_persona_400_and_model_never_called(monkeypatch):
    monkeypatch.setenv("GROQ_KEYS", "k-test")
    monkeypatch.setitem(app.KEY_POOLS, "groq", ["k-test"])
    monkeypatch.setitem(app.KEY_INDEX, "groq", 0)
    calls = []

    def fake_urlopen(req, timeout=120):
        calls.append(req)
        return FakeResponse(
            {"choices": [{"message": {"role": "assistant",
                                      "content": "should not happen"}}]})

    monkeypatch.setattr(app, "urlopen", fake_urlopen)
    h = make_handler(body={
        "messages": [{"role": "user", "content": "hi"}],
        "model": "groq", "persona": "NOPE"})
    h.do_POST()

    assert h._status == 400
    out = json.loads(h.wfile.getvalue().decode())
    assert out["ok"] is False
    assert "Unknown persona" in out["error"]
    assert calls == []  # rejected before any execution


def test_no_persona_chat_unchanged(monkeypatch):
    monkeypatch.setenv("GROQ_KEYS", "k-test")
    monkeypatch.setitem(app.KEY_POOLS, "groq", ["k-test"])
    monkeypatch.setitem(app.KEY_INDEX, "groq", 0)
    captured = {}

    def fake_urlopen(req, timeout=120):
        captured["payload"] = json.loads(req.data.decode())
        return FakeResponse(
            {"choices": [{"message": {"role": "assistant",
                                      "content": "plain"}}]})

    monkeypatch.setattr(app, "urlopen", fake_urlopen)
    h = make_handler(body={
        "messages": [{"role": "user", "content": "hi"}], "model": "groq"})
    h.do_POST()

    assert h._status == 200
    msgs = captured["payload"]["messages"]
    assert all("# Active Persona:" not in m["content"] for m in msgs)


def test_personas_endpoint():
    h = make_handler(method="GET", path="/api/personas")
    h.do_GET()
    out = json.loads(h.wfile.getvalue().decode())
    assert out["ok"] is True
    assert {p["name"] for p in out["personas"]} == EXPECTED
