"""Remediation round 2 tests (Big Chat re-review of 6a9f199, Dec 5 2026).

Covers the five findings: (1) MCP guarded transport — per-hop egress +
DNS checks, auth headers never cross hosts; (2) expanded redact();
(3) bot filesystem boundary; (4) subject claim in auth tokens +
approver identity; (5) /api/receipt cannot claim approval.

Fake transports/resolvers only — no live network, no real secrets
(every planted credential below is a synthetic fake).
"""
import hashlib
import hmac
import io
import json
import time

import pytest

import app
from app import Handler
from vektor_cloud import bots, mcp_client
from vektor_cloud.egress import EgressBlocked
from vektor_cloud.mcp_client import MCPServerConfig
from vektor_cloud.receipts import ReceiptLog, redact


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_KEY", raising=False)
    monkeypatch.delenv("VEKTORCODE_TOOL_PASSWORD", raising=False)
    monkeypatch.delenv("RENDER", raising=False)
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


@pytest.fixture
def api_db(tmp_path, monkeypatch):
    old_db = app.DB
    app.DB = tmp_path / "t.db"
    app._STORES.clear()
    yield
    app.DB = old_db
    app._STORES.clear()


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


def fake_sink_factory():
    calls = []

    def sink(action, detail, sensitive=False, approved=False):
        calls.append({"action": action, "detail": detail,
                      "sensitive": sensitive, "approved": approved})
        return f"r{len(calls)}"

    return sink, calls


# ---------------------------------------------------------------------------
# 1. MCP guarded transport
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, body=b""):
        self._body = body

    def read(self, *args):
        return self._body

    def close(self):
        pass


def install_fake_transport(monkeypatch, routes, resolver=None):
    """routes: url -> (status, headers, body_bytes). Records calls."""
    calls = []

    def fake_request_once(method, url, headers, body, timeout, address):
        calls.append({"method": method, "url": url,
                      "headers": dict(headers), "body": body,
                      "address": address})
        status, resp_headers, resp_body = routes[url]
        return status, resp_headers, FakeResponse(resp_body)

    monkeypatch.setattr(mcp_client, "_request_once", fake_request_once)
    monkeypatch.setattr(mcp_client, "_resolve_host",
                        resolver or (lambda host: ["93.184.216.34"]))
    return calls


def composio_cfg(monkeypatch, **kw):
    monkeypatch.setenv("FAKE_MCP_KEY", "fake-key-not-real")
    cfg = {"id": "fake", "url": "https://connect.composio.dev/mcp",
           "transport": "streamable-http", "auth_kind": "bearer",
           "auth_env": "FAKE_MCP_KEY"}
    cfg.update(kw)
    return MCPServerConfig(**cfg)


def test_mcp_redirect_to_unauthorized_host_blocked(monkeypatch):
    cfg = composio_cfg(monkeypatch)
    calls = install_fake_transport(monkeypatch, {
        "https://connect.composio.dev/mcp": (
            302, {"location": "https://evil.example.com/steal"}, b""),
    })
    with pytest.raises(EgressBlocked):
        mcp_client._post_http(cfg, {"jsonrpc": "2.0", "id": 1,
                                    "method": "tools/list"})
    # The redirect target was never requested.
    assert [c["url"] for c in calls] == ["https://connect.composio.dev/mcp"]


def test_mcp_redirect_to_loopback_blocked(monkeypatch):
    cfg = composio_cfg(monkeypatch)
    calls = install_fake_transport(monkeypatch, {
        "https://connect.composio.dev/mcp": (
            302, {"location": "http://127.0.0.1:9999/admin"}, b""),
    })
    with pytest.raises(EgressBlocked):
        mcp_client._post_http(cfg, {"jsonrpc": "2.0", "id": 1,
                                    "method": "tools/list"})
    assert len(calls) == 1


def test_mcp_dns_private_address_blocked(monkeypatch):
    cfg = composio_cfg(monkeypatch)
    calls = install_fake_transport(
        monkeypatch, {}, resolver=lambda host: ["10.0.0.5"])
    with pytest.raises(EgressBlocked):
        mcp_client._post_http(cfg, {"jsonrpc": "2.0", "id": 1,
                                    "method": "tools/list"})
    assert calls == []


def test_mcp_auth_header_not_forwarded_cross_host(monkeypatch):
    cfg = composio_cfg(monkeypatch)
    ok = json.dumps({"jsonrpc": "2.0", "id": 1,
                     "result": {"tools": []}}).encode()
    calls = install_fake_transport(monkeypatch, {
        "https://connect.composio.dev/mcp": (
            307, {"location": "https://api.github.com/mcp"}, b""),
        "https://api.github.com/mcp": (
            200, {"content-type": "application/json"}, ok),
    })
    result, _session = mcp_client._post_http(
        cfg, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        session_id="sess-123")
    assert result["result"] == {"tools": []}
    first, second = calls
    assert first["headers"]["Authorization"] == "Bearer fake-key-not-real"
    assert first["headers"]["Mcp-Session-Id"] == "sess-123"
    # Cross-host hop: credentials stripped.
    assert "Authorization" not in second["headers"]
    assert "Mcp-Session-Id" not in second["headers"]


def test_mcp_auth_header_kept_same_host_redirect(monkeypatch):
    cfg = composio_cfg(monkeypatch)
    ok = json.dumps({"jsonrpc": "2.0", "id": 1,
                     "result": {"tools": []}}).encode()
    calls = install_fake_transport(monkeypatch, {
        "https://connect.composio.dev/mcp": (
            307, {"location": "https://connect.composio.dev/mcp2"}, b""),
        "https://connect.composio.dev/mcp2": (
            200, {"content-type": "application/json"}, ok),
    })
    mcp_client._post_http(cfg, {"jsonrpc": "2.0", "id": 1,
                                "method": "tools/list"})
    assert calls[1]["headers"]["Authorization"] == "Bearer fake-key-not-real"


def test_mcp_normal_post_works_fake_transport(monkeypatch):
    cfg = composio_cfg(monkeypatch)
    ok = json.dumps({"jsonrpc": "2.0", "id": 7,
                     "result": {"ok": True}}).encode()
    install_fake_transport(monkeypatch, {
        "https://connect.composio.dev/mcp": (
            200, {"content-type": "application/json",
                  "mcp-session-id": "sess-9"}, ok),
    })
    result, session = mcp_client._post_http(
        cfg, {"jsonrpc": "2.0", "id": 7, "method": "tools/call"})
    assert result["result"] == {"ok": True}
    assert session == "sess-9"


def test_mcp_redirect_cap(monkeypatch):
    cfg = composio_cfg(monkeypatch)
    calls = install_fake_transport(monkeypatch, {
        "https://connect.composio.dev/mcp": (
            302, {"location": "https://connect.composio.dev/mcp"}, b""),
    })
    with pytest.raises(EgressBlocked):
        mcp_client._post_http(cfg, {"jsonrpc": "2.0", "id": 1,
                                    "method": "tools/list"})
    assert len(calls) == mcp_client.MAX_REDIRECTS + 1


def test_mcp_sse_server_named_endpoint_guarded(monkeypatch):
    cfg = composio_cfg(monkeypatch, transport="sse",
                       url="https://connect.composio.dev/sse")
    calls = install_fake_transport(monkeypatch, {})
    conn = mcp_client._SSEConnection(cfg)
    conn.endpoint = "https://evil.example.com/messages"
    with pytest.raises(EgressBlocked):
        conn.call({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert calls == []


# ---------------------------------------------------------------------------
# 2. Expanded redact()
# ---------------------------------------------------------------------------

# Shape-based tokens that redact standalone. Context-dependent fakes
# (password=..., PEM bodies) are covered with their context in
# test_redact_assignments_and_bearer below.
FAKE_SECRETS = [
    "ghp_" + "aB3" * 12,
    "github_pat_" + "xY9_" * 10,
    "AKIA" + "Z" * 16,
    "ASIA" + "Z" * 16,
    "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,
    "xoxb-123456789012-abcdefghijkl",
    "AIza" + "Q" * 35,
    "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789abcdEF",
]


@pytest.mark.parametrize("secret", FAKE_SECRETS)
def test_redact_catches_each_shape(secret):
    assert secret not in redact(f"leaked value: {secret} end")


def test_redact_assignments_and_bearer():
    assert "hunter2secretvalue" not in redact("password=hunter2secretvalue")
    assert "abcdef123456789" not in redact("client_secret: abcdef123456789")
    assert "rt_1234567890abcdef" not in redact(
        "refresh_token=rt_1234567890abcdef")
    out = redact("Authorization: Bearer abcdef1234567890XYZ")
    assert "abcdef1234567890XYZ" not in out
    assert "Bearer [REDACTED]" in out
    pem = ("-----BEGIN RSA PRIVATE KEY-----\n"
           "MIIEowIBAAKCAQEA7fakekeymaterialhere\n"
           "-----END RSA PRIVATE KEY-----")
    assert "fakekeymaterialhere" not in redact(pem)


def test_redact_keeps_json_valid():
    blob = json.dumps({"api_key": "supersecretvalue123", "note": "ok"})
    out = redact(blob)
    assert "supersecretvalue123" not in out
    assert json.loads(out)["note"] == "ok"


def test_redact_leaves_prose_and_fingerprints_alone():
    prose = ("The password is stored safely and the token economy is "
             "interesting. My secretary moved the meeting to Friday.")
    assert redact(prose) == prose
    fp = ("fingerprint=fd64782e4815dffb6eb43a4b2b5f3f19fdc7f486"
          "f4a49e50dae2e3482d2a7d37")
    assert redact(fp) == fp


def test_redact_receipt_and_mcp_paths(tmp_path):
    secret = "ghp_" + "aB3" * 12
    log = ReceiptLog(str(tmp_path / "r.jsonl"))
    log.issue("test_action", {"allowed": True, "mode": "x"},
              {"note": f"leaked {secret}"})
    assert secret not in (tmp_path / "r.jsonl").read_text()
    sanitized = bots._sanitize_mcp_result(
        {"result": {"text": f"token is {secret}"}})
    assert secret not in json.dumps(sanitized)


# ---------------------------------------------------------------------------
# 3. Filesystem boundary
# ---------------------------------------------------------------------------

def test_fs_read_inside_boundary_ok(tmp_path):
    sink, _ = fake_sink_factory()
    (tmp_path / "ok.txt").write_text("inside\n")
    ctx = bots.BotContext(bots.BOTS["lens"], sandbox_root=tmp_path,
                          receipt_sink=sink)
    assert "inside" in ctx.read_file(str(tmp_path / "ok.txt"))


def test_fs_read_outside_boundary_denied(tmp_path):
    sink, calls = fake_sink_factory()
    ctx = bots.BotContext(bots.BOTS["lens"], sandbox_root=tmp_path,
                          receipt_sink=sink)
    with pytest.raises(bots.BotDenied):
        ctx.read_file("/etc/passwd")
    outside = tmp_path.parent / "outside.txt"
    with pytest.raises(bots.BotDenied):
        ctx.read_file(str(outside))
    with pytest.raises(bots.BotDenied):
        ctx.read_source(str(tmp_path / ".." / ".." / "etc" / "passwd"))
    assert any(c["action"] == "bot_denied" for c in calls)


def test_fs_symlink_escape_denied(tmp_path):
    sink, _ = fake_sink_factory()
    (tmp_path / "link.txt").symlink_to("/etc/passwd")
    ctx = bots.BotContext(bots.BOTS["lens"], sandbox_root=tmp_path,
                          receipt_sink=sink)
    with pytest.raises(bots.BotDenied):
        ctx.read_file(str(tmp_path / "link.txt"))


def test_fs_vault_metadata_boundary(tmp_path):
    sink, _ = fake_sink_factory()
    (tmp_path / ".env").write_text("API_KEY=fake\n")
    ctx = bots.BotContext(bots.BOTS["vault"], sandbox_root=tmp_path,
                          receipt_sink=sink)
    meta = ctx.stat_file(str(tmp_path / ".env"))
    assert meta["exists"] is True
    assert "fake" not in json.dumps(meta)
    with pytest.raises(bots.BotDenied):
        ctx.stat_file("/etc/passwd")


def test_fs_walk_outside_boundary_denied(tmp_path):
    sink, _ = fake_sink_factory()
    ctx = bots.BotContext(bots.BOTS["vault"], sandbox_root=tmp_path,
                          receipt_sink=sink)
    with pytest.raises(bots.BotDenied):
        ctx.walk_files("/etc")


def test_fs_env_workspace_root(tmp_path, monkeypatch):
    sink, _ = fake_sink_factory()
    other = tmp_path / "elsewhere"
    other.mkdir()
    (other / "note.txt").write_text("workspace note\n")
    monkeypatch.setenv("VEKTOR_BOT_FS_ROOTS", str(other))
    ctx = bots.BotContext(bots.BOTS["lens"], receipt_sink=sink)
    assert "workspace note" in ctx.read_file(str(other / "note.txt"))


# ---------------------------------------------------------------------------
# 4. Subject claim + approver identity
# ---------------------------------------------------------------------------

def _legacy_token():
    payload = json.dumps({"exp": int(time.time()) + 3600},
                         separators=(",", ":")).encode()
    body = app._b64url(payload)
    sig = app._b64url(hmac.new(app._session_secret(), body.encode("ascii"),
                               hashlib.sha256).digest())
    return body + "." + sig


def _handler_with_cookie(token):
    h = make_handler("POST", "/api/bots/approve", {},
                     headers={"Cookie": f"{app.AUTH_COOKIE}={token}"})
    return h


def test_new_token_carries_subject():
    token = app.issue_auth_token()
    assert app.verify_auth_token(token) is True
    assert app.token_subject(token) == "owner"
    identity = app._approver_identity(_handler_with_cookie(token))
    assert identity.startswith("vc-auth:owner:")


def test_legacy_token_still_verifies_fingerprint_only():
    token = _legacy_token()
    assert app.verify_auth_token(token) is True
    assert app.token_subject(token) is None
    identity = app._approver_identity(_handler_with_cookie(token))
    assert identity.startswith("vc-auth:session:")


def test_approve_endpoint_records_subject_approver(monkeypatch, api_db):
    monkeypatch.setenv("VEKTORCODE_TOOL_PASSWORD", "test-password-123")
    ran = []

    class SpyRunner:
        def run(self, host, checks=()):
            ran.append(host)
            return {"status": "completed", "report_id": "r1",
                    "results": [], "errors": []}

    monkeypatch.setattr(bots, "FangsRunner", SpyRunner)
    staged = bots.dispatch("run FANGS tls checks on gojojoes.com",
                           receipt_sink=app.receipt)
    h = make_handler("POST", "/api/bots/approve",
                     {"staged_id": staged["staged_id"]},
                     headers={"Cookie":
                              f"{app.AUTH_COOKIE}={app.issue_auth_token()}"})
    h.do_POST()
    payload = response_json(h)
    assert h._status == 200, payload
    assert payload["executed"] is True
    assert payload["approver"].startswith("vc-auth:owner:")


# ---------------------------------------------------------------------------
# 5. Receipt integrity
# ---------------------------------------------------------------------------

def test_receipt_endpoint_cannot_claim_approval(api_db):
    h = make_handler("POST", "/api/receipt",
                     {"action": "manual note",
                      "detail": {"note": "hi"}, "approved": True})
    h.do_POST()
    assert h._status == 200
    rows = app.store().list_receipts()
    assert rows, "receipt was not stored"
    row = rows[0]
    assert not row["approved"]
    detail = row["detail"]
    if isinstance(detail, str):
        detail = json.loads(detail)
    assert detail["source"] == "client_manual"
    assert detail["note"] == "hi"


def test_server_side_receipt_still_records_approval(api_db):
    app.receipt("bot_dispatch", {"bot": "fangs"}, False, True)
    rows = app.store().list_receipts()
    assert rows and rows[0]["approved"]
