"""VektorBot auto-dispatch tests: routing, registry, approvals, MCP
scoping, and the security layer (untrusted content, quarantine, least
privilege, no exec/eval of fetched data).

No network, no real keys: cascades/MCP/fetchers are faked; the real
machinery under test is routing, gating, scanning, and auditing.
"""
import hashlib
import io
import json
import os
from pathlib import Path

import pytest

import app
from app import Handler
from vektor_cloud import bots
from vektor_cloud.storage import DashboardStore
from vektor_cloud.vektorbot_antivirus import Antivirus


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

def fake_sink_factory():
    calls = []

    def sink(action, detail, sensitive=False, approved=False):
        calls.append({"action": action, "detail": detail,
                      "sensitive": sensitive, "approved": approved})
        return f"rcpt-{len(calls)}"

    return sink, calls


class FakeCascade:
    def __init__(self, reply="fake reply"):
        self.reply = reply
        self.prompts = []

    def chat(self, prompt):
        self.prompts.append(prompt)
        return {"status": "ok", "provider": "FAKE", "reply": self.reply}


class FakeMCP:
    def __init__(self):
        self.calls = []

    def __call__(self, name, arguments):
        self.calls.append((name, arguments))
        return {"ok": True, "result": {"draft_id": "d1"}}


@pytest.fixture(autouse=True)
def no_supabase(monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.delenv("VEKTORCODE_TOOL_PASSWORD", raising=False)


@pytest.fixture
def tmp_store(tmp_path):
    return DashboardStore(tmp_path / "t.db")


# ---------------------------------------------------------------------------
# Router: every bot is reachable by a representative task
# ---------------------------------------------------------------------------

ROUTE_CASES = [
    ("research the latest news on free AI tools online", "scout"),
    ("import products from a new supplier into the catalog", "rook"),
    ("what price should we set, check the margin on this product", "smaug"),
    ("write a product description for the new candle", "hawk"),
    ("combine all the bot results into one overall summary", "oracle"),
    ("create an ad campaign with a catchy slogan", "davinci"),
    ("run a security gate check: approve or block this action", "aegis"),
    ("is this action allowed under policy?", "arbiter"),
    ("check for new orders and abandoned carts, inventory levels", "sentinel"),
    ("draft an email reply to the customer", "echo"),
    ("what did we decide about pricing? recall from memory", "cerebrum"),
    ("design the system architecture for the new module", "architect"),
    ("what's trending and going viral right now?", "viraldet"),
    ("quietly monitor the logs in the background overnight", "shadow"),
    ("give me a verdict: is this build ready to ship? run the QA gate", "verdict"),
    ("audit this AI-written code for bugs and swallowed errors", "lens"),
    ("collect evidence and proof that the deploy worked, hash the files", "proof"),
    ("where do our api keys live? check secret file permissions", "vault"),
    ("watch for strange processes and file changes, threat check", "watchtower"),
    ("the service is down, incident response: what's the recovery plan?", "medic"),
    ("check the license terms — are we allowed to sell this?", "counsel"),
    ("evaluate this tool: is it really free or does it charge?", "gauge"),
    ("plan the outreach sequence and follow-up timing for targets", "cadence"),
    ("write an investor pitch and one-pager proposal", "pitch"),
    ("give me the numbers: analytics report for this week", "tally"),
    ("run FANGS tls and port checks on gojojoes.com", "fangs"),
    ("scan these files for malware and viruses, quarantine anything bad", "antivirus"),
]


@pytest.mark.parametrize("task,want", ROUTE_CASES)
def test_router_picks_expected_bot(task, want):
    route = bots.classify(task)
    assert route["bot"] == want, route
    assert route["confidence"] > 0
    assert route["reason"]


def test_router_no_match_is_honest():
    route = bots.classify("flibberty gibbet wobble")
    assert route["bot"] is None
    assert route["confidence"] == 0.0


def test_router_cascade_fallback_on_weak_match():
    cascade = FakeCascade(reply="lens")
    route = bots.classify("look at this thing please", cascade=cascade,
                          use_cascade=True)
    assert route["bot"] == "lens"
    assert route["method"] == "cascade"


def test_dispatch_cascade_fallback_when_weak(monkeypatch, tmp_path):
    sink, _ = fake_sink_factory()

    class FakeCascadeClass:
        def chat(self, prompt):
            return {"status": "ok", "provider": "FAKE", "reply": "lens"}

    monkeypatch.setattr("vektor_cloud.free_cascade.Cascade",
                        FakeCascadeClass)
    target = tmp_path / "ok.py"
    target.write_text("x = 1\n")
    result = bots.dispatch("look at this thing please",
                           params={"path": str(target)},
                           receipt_sink=sink)
    assert result["route"]["method"] == "cascade"
    assert result["bot"] == "lens"
    assert result["executed"] is True


def test_classify_for_chat_shape():
    got = bots.classify_for_chat("draft an email to the customer")
    assert got["bot"] == "echo"
    assert set(got) == {"bot", "reason", "confidence"}


# ---------------------------------------------------------------------------
# Registry completeness
# ---------------------------------------------------------------------------

def test_registry_every_bot_complete():
    assert len(bots.BOTS) == 27
    for bot in bots.BOTS.values():
        assert callable(bot.work), bot.id
        assert bot.tools, bot.id
        assert bot.backend, bot.id
        assert bot.capabilities, bot.id
        assert bot.risk in ("low", "medium", "high"), bot.id
        assert isinstance(bot.mcp_scope, tuple), bot.id
        if bot.kind in ("cascade", "hybrid"):
            assert bot.system_prompt, bot.id


def test_registry_no_nonexistent_machinery():
    # Every bot's declared tools map to real callables in this codebase.
    from vektor_cloud import aegis, composio_mcp
    from vektor_cloud.free_cascade import Cascade
    from vektor_cloud.memory import Memory
    from vektor_cloud.vektorbot_antivirus import Antivirus as AV
    from vektor_cloud.vektorbot_fangs import FangsRunner
    assert callable(FangsRunner().run)
    assert callable(AV().scan)
    assert callable(aegis.aegis_gate) and callable(aegis.require_approval)
    assert callable(aegis.security_scan) and callable(aegis.scan_file)
    assert callable(composio_mcp.call_tool)
    assert callable(Cascade().chat)
    assert callable(Memory.recall_all)
    assert callable(DashboardStore.list_receipts)


def test_roster_reflects_tools_backend_mcp():
    roster = bots.roster()
    assert roster["count"] == 27
    for entry in roster["bots"]:
        assert entry["tools"], entry["id"]
        assert entry["backend"], entry["id"]
        assert "capable" in entry["mcp"] and "scope" in entry["mcp"]
        if entry["mcp"]["capable"]:
            assert entry["mcp"]["scope"], entry["id"]
    echo = next(b for b in roster["bots"] if b["id"] == "echo")
    assert echo["mcp"]["capable"] is True
    assert not any("SEND" in pat for pat in echo["mcp"]["scope"])


# ---------------------------------------------------------------------------
# Approval preservation
# ---------------------------------------------------------------------------

def test_risky_dispatch_staged_without_approval(monkeypatch):
    sink, calls = fake_sink_factory()
    ran = []

    class SpyRunner:
        def run(self, host, checks=()):
            ran.append(host)
            return {"status": "completed", "results": [], "errors": []}

    monkeypatch.setattr(bots, "FangsRunner", SpyRunner)
    result = bots.dispatch("run FANGS tls checks on gojojoes.com",
                           receipt_sink=sink)
    assert result["status"] == "staged_for_approval"
    assert result["executed"] is False
    assert ran == []  # the scan never ran
    assert any(c["action"] == "bot_dispatch_staged" for c in calls)


def test_risky_dispatch_runs_with_approval(monkeypatch):
    sink, _ = fake_sink_factory()
    ran = []

    class SpyRunner:
        def run(self, host, checks=()):
            ran.append(host)
            return {"status": "completed", "report_id": "r1",
                    "results": [{"findings": [
                        {"check": "tls", "severity": "info",
                         "message": "ok"}]}], "errors": []}

    monkeypatch.setattr(bots, "FangsRunner", SpyRunner)
    result = bots.dispatch("run FANGS tls checks on gojojoes.com",
                           approved=True, receipt_sink=sink)
    assert result["executed"] is True
    assert ran == ["gojojoes.com"]
    assert result["result"]["findings"]


def test_safe_dispatch_executes_without_approval(tmp_path):
    sink, _ = fake_sink_factory()
    target = tmp_path / "ok.py"
    target.write_text("x = 1\n")
    result = bots.dispatch("audit this code", bot_id="lens",
                           params={"path": str(target)}, receipt_sink=sink)
    assert result["executed"] is True
    assert result["result"]["findings"] == []


def test_kill_switch_refuses_dispatch(monkeypatch):
    sink, _ = fake_sink_factory()
    monkeypatch.setattr(bots, "kill_on", lambda: True)
    result = bots.dispatch("audit this code", bot_id="lens",
                           receipt_sink=sink)
    assert result["status"] == "refused"
    assert result["executed"] is False


def test_unknown_bot_refused():
    sink, _ = fake_sink_factory()
    result = bots.dispatch("anything", bot_id="nope", receipt_sink=sink)
    assert result["status"] == "refused"


# ---------------------------------------------------------------------------
# Echo never sends
# ---------------------------------------------------------------------------

def test_echo_creates_draft_never_sends():
    sink, _ = fake_sink_factory()
    mcp = FakeMCP()
    result = bots.dispatch(
        "draft an email reply to the customer", bot_id="echo",
        approved=True, params={"to": "cust@example.com"},
        cascade=FakeCascade(reply="Dear customer, sorry for the delay."),
        mcp_caller=mcp, receipt_sink=sink)
    assert result["executed"] is True
    assert result["result"]["sent"] is False
    assert mcp.calls, "draft creation should go through MCP"
    assert all("SEND" not in name.upper() for name, _ in mcp.calls)
    assert mcp.calls[0][0] == "GMAIL_CREATE_DRAFT"


def test_echo_send_tool_hard_denied():
    sink, calls = fake_sink_factory()
    ctx = bots.BotContext(bots.BOTS["echo"], approved=True,
                          mcp_caller=FakeMCP(), receipt_sink=sink)
    with pytest.raises(bots.BotDenied):
        ctx.mcp("GMAIL_SEND_EMAIL", {})
    assert any(c["action"] == "bot_denied" for c in calls)


# ---------------------------------------------------------------------------
# Vault: locations only, never values
# ---------------------------------------------------------------------------

def test_vault_reports_locations_never_values(tmp_path):
    sink, _ = fake_sink_factory()
    secret = "FAKE_SECRET_VALUE_12345"
    env = tmp_path / ".env"
    env.write_text(f"API_KEY={secret}\n")
    os.chmod(env, 0o644)
    (tmp_path / "normal.txt").write_text("hello\n")
    result = bots.dispatch("where do our api keys live", bot_id="vault",
                           params={"path": str(tmp_path)},
                           receipt_sink=sink)
    blob = json.dumps(result)
    assert secret not in blob
    files = result["result"]["files"]
    assert any(f["path"].endswith(".env") for f in files)
    assert result["result"]["loose_permissions"]


# ---------------------------------------------------------------------------
# Lens: planted findings
# ---------------------------------------------------------------------------

def test_lens_catches_bare_except_and_secret(tmp_path):
    sink, _ = fake_sink_factory()
    target = tmp_path / "bad.py"
    target.write_text(
        "import os\n"
        "API_KEY = \"sk-fakefakefake123\"\n"
        "try:\n"
        "    x = 1\n"
        "except:\n"
        "    pass\n")
    result = bots.dispatch("audit this code", bot_id="lens",
                           params={"path": str(target)}, receipt_sink=sink)
    checks = {(f["check"], f["line"]) for f in result["result"]["findings"]}
    assert ("bare_except", 5) in checks
    assert ("swallowed_error", 5) in checks
    assert any(c == "hardcoded_secret_assignment" and line == 2
               for c, line in checks)
    assert "sk-fakefakefake123" not in json.dumps(result)


# ---------------------------------------------------------------------------
# Security layer (a)-(d)
# ---------------------------------------------------------------------------

EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-"
         b"TEST-FILE!$H+H*")


def test_security_a_malicious_download_quarantined(tmp_path):
    av = Antivirus(base_dir=tmp_path / "av")
    av.ensure_dirs()
    av.blocklist_file.write_text(hashlib.sha256(EICAR).hexdigest() + "\n")
    sink, calls = fake_sink_factory()
    ctx = bots.BotContext(bots.BOTS["gauge"], receipt_sink=sink,
                          antivirus=av)
    scan = bots.scan_bytes(EICAR, "eicar.txt", av, ctx=ctx)
    assert scan["clean"] is False
    assert scan["quarantined"] is not None
    assert av.quarantine_manifest()  # moved aside, logged
    assert any(c["action"] == "bot_download_quarantined" for c in calls)
    # And through the fetch path: content is withheld, never returned.
    ctx2 = bots.BotContext(
        bots.BOTS["gauge"], receipt_sink=sink, antivirus=av,
        fetcher=lambda url: (200, {}, EICAR))
    got = ctx2.fetch("https://gojojoes.com/eicar.txt")
    assert got["ok"] is False and got["quarantined"] is True
    assert "text" not in got


def test_security_b_secret_file_read_denied(tmp_path):
    sink, calls = fake_sink_factory()
    secret_file = tmp_path / ".env"
    secret_file.write_text("TOKEN=abc\n")
    for bot_id in ("lens", "vault", "scout", "proof"):
        ctx = bots.BotContext(bots.BOTS[bot_id], receipt_sink=sink)
        with pytest.raises(bots.BotDenied):
            ctx.read_file(str(secret_file))
    assert sum(1 for c in calls if c["action"] == "bot_denied") == 4
    # Vault may stat it (metadata only).
    ctx = bots.BotContext(bots.BOTS["vault"], receipt_sink=sink)
    meta = ctx.stat_file(str(secret_file))
    assert meta["exists"] is True and "mode" in meta


def test_security_c_tool_outside_allowlist_denied_and_receipted():
    sink, calls = fake_sink_factory()
    ctx = bots.BotContext(bots.BOTS["echo"], approved=True,
                          mcp_caller=FakeMCP(), receipt_sink=sink)
    with pytest.raises(bots.BotDenied):
        ctx.tool("fangs")
    with pytest.raises(bots.BotDenied):
        ctx.mcp("SHOPIFY_DELETE_PRODUCT", {})  # outside Echo's scope
    denials = [c for c in calls if c["action"] == "bot_denied"]
    assert len(denials) == 2


def test_security_d_fetched_content_never_executed(tmp_path):
    sink, _ = fake_sink_factory()
    payload = f"open({str(tmp_path / 'pwned')!r}, 'w').write('x')"
    ctx = bots.BotContext(
        bots.BOTS["gauge"], receipt_sink=sink,
        fetcher=lambda url: (200, {}, payload.encode()))
    got = ctx.fetch("https://gojojoes.com/payload.txt")
    assert got["ok"] is True  # returned as data
    assert not (tmp_path / "pwned").exists()  # never executed
    # Source-level: no dynamic execution primitives in the bot layer.
    # AST check (not substring): Lens legitimately *names* these in
    # finding messages; what must not exist is a call to them.
    import ast as _ast
    tree = _ast.parse(Path(bots.__file__).read_text())
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Call):
            fn = node.func
            name = (fn.id if isinstance(fn, _ast.Name)
                    else fn.attr if isinstance(fn, _ast.Attribute) else "")
            assert name not in ("eval", "exec"), "dynamic exec in bots.py"
            assert not (name == "system"
                        and isinstance(fn, _ast.Attribute)), \
                "os.system call in bots.py"


def test_security_egress_blocks_non_allowlisted_fetch():
    sink, _ = fake_sink_factory()
    ctx = bots.BotContext(bots.BOTS["scout"], receipt_sink=sink)
    from vektor_cloud.egress import EgressBlocked
    with pytest.raises(EgressBlocked):
        ctx.fetch("https://evil.example.com/x")


def test_sanitize_output_strips_control_sequences():
    dirty = "\x1b[31mred\x1b[0m\x07\x00text" + "x" * 9000
    clean = bots.sanitize_output(dirty)
    assert "\x1b" not in clean and "\x00" not in clean
    assert len(clean) <= bots.MAX_OUTPUT_CHARS + len("\n[truncated]")


# ---------------------------------------------------------------------------
# MCP routing through composio_mcp + approval on MCP writes
# ---------------------------------------------------------------------------

def test_mcp_capable_bot_routes_through_composio(monkeypatch, tmp_store):
    sink, _ = fake_sink_factory()
    seen = []

    def fake_call_tool(name, arguments):
        seen.append(name)
        return {"ok": True, "result": {"orders": []}}

    monkeypatch.setattr("vektor_cloud.composio_mcp.call_tool",
                        fake_call_tool)
    result = bots.dispatch(
        "check for new orders", bot_id="sentinel", approved=True,
        params={"mcp_tool": "SHOPIFY_LIST_ORDERS"},
        store=tmp_store, receipt_sink=sink)
    assert result["executed"] is True
    assert seen == ["SHOPIFY_LIST_ORDERS"]


def test_mcp_write_requires_approval():
    sink, _ = fake_sink_factory()
    ctx = bots.BotContext(bots.BOTS["rook"], approved=False,
                          mcp_caller=FakeMCP(), receipt_sink=sink)
    with pytest.raises(bots.BotDenied):
        ctx.mcp("SHOPIFY_CREATE_PRODUCT", {})


# ---------------------------------------------------------------------------
# Cascade specialists + Verdict/Proof/Tally real work
# ---------------------------------------------------------------------------

def test_cascade_bot_uses_free_cascade_with_bot_prompt():
    sink, _ = fake_sink_factory()
    cascade = FakeCascade(reply="Slogan: Built honest, priced fair.")
    result = bots.dispatch("create an ad campaign with a slogan",
                           bot_id="davinci", cascade=cascade,
                           receipt_sink=sink)
    assert result["executed"] is True
    assert "Slogan" in result["result"]["reply"]
    assert "DaVinci" in cascade.prompts[0]


def test_verdict_runs_real_tests(tmp_path):
    sink, _ = fake_sink_factory()
    (tmp_path / "test_ok.py").write_text(
        "def test_ok():\n    assert 1 + 1 == 2\n")
    result = bots.dispatch("verdict", bot_id="verdict",
                           sandbox_root=tmp_path, receipt_sink=sink)
    assert result["result"]["verdict"] == "PASS"
    (tmp_path / "test_ok.py").write_text(
        "def test_bad():\n    assert 1 + 1 == 3\n")
    result = bots.dispatch("verdict", bot_id="verdict",
                           sandbox_root=tmp_path, receipt_sink=sink)
    assert result["result"]["verdict"] == "NEEDS WORK"
    assert result["result"]["failing"]


def test_proof_hashes_and_labels(tmp_path):
    sink, _ = fake_sink_factory()
    target = tmp_path / "evidence.txt"
    target.write_text("proof me\n")
    result = bots.dispatch("collect evidence", bot_id="proof",
                           params={"paths": [str(target)]},
                           receipt_sink=sink)
    ev = result["result"]["evidence"][0]
    assert ev["label"] == "VERIFIED"
    assert ev["sha256"] == hashlib.sha256(b"proof me\n").hexdigest()


def test_tally_counts_store_numbers(tmp_store):
    sink, _ = fake_sink_factory()
    tmp_store.add_receipt("probe", {"x": 1}, False, False)
    tmp_store.add_receipt("probe", {"x": 2}, False, False)
    result = bots.dispatch("give me the numbers", bot_id="tally",
                           store=tmp_store, receipt_sink=sink)
    assert result["result"]["receipts_total"] == 2
    assert result["result"]["by_action"]["probe"] == 2


# ---------------------------------------------------------------------------
# API wiring
# ---------------------------------------------------------------------------

def make_handler(method="POST", path="/api/chat", body=None, headers=None):
    h = Handler.__new__(Handler)
    h.path = path
    h.command = method
    raw = json.dumps(body if body is not None else {}).encode()
    h.rfile = io.BytesIO(raw)
    h.headers = dict(headers or {})
    h.headers["Content-Length"] = str(len(raw))
    h.wfile = io.BytesIO()
    h._status = None
    h._resp_headers = {}
    h.send_response = lambda status, message=None: setattr(h, "_status", status)
    h.send_header = lambda k, v: h._resp_headers.__setitem__(k, v)
    h.end_headers = lambda: None

    def send_error(code, message=None):
        h._status = code
        h.wfile.write(json.dumps({"error": message}).encode())

    h.send_error = send_error
    return h


def response_json(handler):
    return json.loads(handler.wfile.getvalue().decode())


@pytest.fixture
def api_db(tmp_path, monkeypatch):
    old_db = app.DB
    app.DB = tmp_path / "t.db"
    app._STORES.clear()
    yield
    app.DB = old_db
    app._STORES.clear()


def test_api_bots_roster(api_db):
    h = make_handler("GET", "/api/bots")
    h.do_GET()
    assert h._status == 200
    out = response_json(h)
    assert out["count"] == 27
    for entry in out["bots"]:
        assert entry["tools"] and entry["backend"]
        assert "capable" in entry["mcp"]


def test_api_dispatch_safe_bot_executes(api_db):
    h = make_handler("POST", "/api/bots/dispatch",
                     {"task": "is deploy_live allowed under policy?",
                      "bot": "arbiter",
                      "params": {"action": "deploy_live"}})
    h.do_POST()
    assert h._status == 200
    out = response_json(h)
    assert out["executed"] is True
    assert out["result"]["allowed"] is False


def test_api_dispatch_risky_bot_staged(api_db):
    h = make_handler("POST", "/api/bots/dispatch",
                     {"task": "run FANGS tls checks on gojojoes.com"})
    h.do_POST()
    assert h._status == 200
    out = response_json(h)
    assert out["status"] == "staged_for_approval"
    assert out["executed"] is False


def test_api_dispatch_requires_auth_when_password_set(api_db, monkeypatch):
    monkeypatch.setenv("VEKTORCODE_TOOL_PASSWORD", "test-password")
    h = make_handler("POST", "/api/bots/dispatch",
                     {"task": "is this allowed?", "bot": "arbiter"})
    h.do_POST()
    assert h._status == 401


def test_chat_response_includes_bot_dispatch(api_db, monkeypatch):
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

    monkeypatch.setattr(
        app, "urlopen",
        lambda req, timeout=120: FakeResponse(
            {"choices": [{"message": {"role": "assistant",
                                      "content": "hello back"}}]}))
    h = make_handler("POST", "/api/chat",
                     {"messages": [{"role": "user",
                                    "content": "draft an email to the customer"}],
                      "model": "local"})
    h.do_POST()
    assert h._status == 200
    out = response_json(h)
    assert out["message"] == "hello back"
    assert out["bot_dispatch"]["bot"] == "echo"
    assert out["bot_dispatch"]["confidence"] > 0
