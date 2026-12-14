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
    name, full = persona_system.build_agent_system_prompt("second-eyes")
    assert name == "SECOND-EYES"  # canonical registry key, for audit
    assert "# Identity & Brand Baseline" in full
    assert "# Active Persona: SECOND-EYES" in full
    assert "VektùrFlow" in full
    name, bare = persona_system.build_agent_system_prompt(
        "SECOND-EYES", include_baseline=False)
    assert name == "SECOND-EYES"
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


# --- Phase 4 P3 fixes ---------------------------------------------------------

@pytest.fixture
def chat_env(monkeypatch, tmp_path):
    """Temp DB + Groq faked, so chat-path tests never touch the real
    store (the rowid failure before was pre-existing on main)."""
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.setattr(app, "DB", tmp_path / "test.db")
    monkeypatch.setattr(app, "VEKTOR_STATE", tmp_path / "state")
    monkeypatch.setenv("GROQ_KEYS", "k-test")
    monkeypatch.setitem(app.KEY_POOLS, "groq", ["k-test"])
    monkeypatch.setitem(app.KEY_INDEX, "groq", 0)
    return tmp_path


def _fake_ok(captured):
    def fake_urlopen(req, timeout=120):
        captured["payload"] = json.loads(req.data.decode())
        return FakeResponse(
            {"choices": [{"message": {"role": "assistant",
                                      "content": "ok"}}]})
    return fake_urlopen


def test_persona_turn_is_receipted_with_canonical_attribution(
        monkeypatch, chat_env):
    """Audit attribution: a persona-colored turn leaves a persona_chat
    receipt with the CANONICAL registry name, model, session, and
    session-derived approver — the raw client string (mixed case +
    whitespace) never lands in the trail."""
    captured = {}
    monkeypatch.setattr(app, "urlopen", _fake_ok(captured))
    h = make_handler(body={
        "messages": [{"role": "user", "content": "draft a hook"}],
        "model": "groq", "persona": "  cLoSeR  ",
        "session_id": "persona-audit-test"})
    h.do_POST()
    assert h._status == 200, h.wfile.getvalue().decode()

    rows = [r for r in app.store().list_receipts(50)
            if r.get("action") == "persona_chat"]
    assert len(rows) == 1, rows
    detail = rows[0]["detail"]
    if isinstance(detail, str):
        detail = json.loads(detail)
    assert detail["persona"] == "CLOSER"          # canonical, not raw
    assert detail["session_id"] == "persona-audit-test"
    assert detail["model"].startswith("groq:")
    assert "approver" in detail                    # session-derived
    assert "cLoSeR" not in json.dumps(detail)


def test_overlong_persona_rejected_before_model_call(monkeypatch, chat_env):
    """Input length limit: >64 chars is a clean 400 and the model is
    never called — rejected before the registry is even read."""
    calls = []
    monkeypatch.setattr(
        app, "urlopen",
        lambda req, timeout=120: calls.append(req) or FakeResponse({}))
    h = make_handler(body={
        "messages": [{"role": "user", "content": "hi"}],
        "model": "groq", "persona": "X" * 65})
    h.do_POST()
    assert h._status == 400
    out = json.loads(h.wfile.getvalue().decode())
    assert "too long" in out["error"]
    assert calls == []


def test_malformed_registry_is_clean_500_not_traceback(monkeypatch, chat_env):
    """Malformed registry graceful: invalid JSON, non-object, and
    malformed entries all surface as PersonaRegistryError in the
    loader and a clean 500 'Persona registry unavailable' at both
    endpoints — never a traceback."""
    bad_json = chat_env / "bad-personas.json"
    bad_json.write_text("{not json", encoding="utf-8")
    for cfg in (bad_json,):
        with pytest.raises(persona_system.PersonaRegistryError):
            persona_system.load_registry(cfg)
        with pytest.raises(persona_system.PersonaRegistryError):
            persona_system.build_agent_system_prompt("CLOSER", cfg)

    not_object = chat_env / "list-personas.json"
    not_object.write_text('["CLOSER"]', encoding="utf-8")
    with pytest.raises(persona_system.PersonaRegistryError):
        persona_system.load_registry(not_object)

    bad_entry = chat_env / "entry-personas.json"
    bad_entry.write_text(
        json.dumps({"personas": {"CLOSER": {"role": "no prompt"}}}),
        encoding="utf-8")
    with pytest.raises(persona_system.PersonaRegistryError):
        persona_system.load_registry(bad_entry)

    with pytest.raises(persona_system.PersonaRegistryError):
        persona_system.load_registry(chat_env / "missing.json")

    # Endpoint level: feed the endpoints a registry error (the loader
    # itself is proven above) and assert clean 500s, no model call.
    # NOTE: DEFAULT_CONFIG_PATH is a default-arg binding, so patching
    # the module attribute would not redirect load_registry.
    def _boom(config_path=None):
        raise persona_system.PersonaRegistryError("test registry down")

    monkeypatch.setattr(persona_system, "load_registry", _boom)
    calls = []
    monkeypatch.setattr(
        app, "urlopen",
        lambda req, timeout=120: calls.append(req) or FakeResponse({}))
    h = make_handler(body={
        "messages": [{"role": "user", "content": "hi"}],
        "model": "groq", "persona": "CLOSER"})
    h.do_POST()
    assert h._status == 500
    out = json.loads(h.wfile.getvalue().decode())
    assert out["error"] == "Persona registry unavailable"
    assert calls == []

    h = make_handler(method="GET", path="/api/personas")
    h.do_GET()
    assert h._status == 500
    out = json.loads(h.wfile.getvalue().decode())
    assert out["error"] == "Persona registry unavailable"
