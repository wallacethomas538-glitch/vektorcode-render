'use strict';
/* VektorCode Nexus UI — every panel reads the real backend (/api/state,
   /api/health, /health, /api/mcp/status). Nothing here is mocked: when the
   backend does not provide a field yet, the UI says so instead of faking it.
   The parallel backend contract (session_id on /api/chat, GET
   /api/session/<id>/messages, tools_used[], SSE when stream:true) is
   consumed when present and degraded gracefully when absent. */

let state = null;
let currentSessionId = localStorage.getItem('vc_session_id') || null;
let chatHistory = [];          // [{role, content}] for the current session
let lastUserText = null;       // for the Retry button on retryable errors
let paletteItems = [];
let paletteSelected = 0;
let loginPromptShown = false;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));

/* ---------- low-level fetch ---------- */

// Returns {status, data}; data is null when the body is not JSON
// (e.g. 204 login success, or the 404 HTML page for an unimplemented route).
async function apiRaw(path, data = null, method = 'GET') {
    const options = { method, headers: { 'Content-Type': 'application/json' } };
    if (data) options.body = JSON.stringify(data);
    const res = await fetch(path, options);
    let parsed = null;
    try { parsed = await res.json(); } catch (_) { parsed = null; }
    return { status: res.status, data: parsed };
}

// Convenience wrapper for JSON endpoints. Returns the parsed body, or null
// on 401 (after opening the login prompt) / network failure.
async function api(path, data = null, method = 'GET') {
    let raw;
    try {
        raw = await apiRaw(path, data, method);
    } catch (err) {
        toast('Network error: could not reach the server.');
        return null;
    }
    if (raw.status === 401) {
        openLogin('Authentication required — unlock to continue.');
        return null;
    }
    if (raw.status >= 400) {
        return raw.data || { ok: false, error: 'HTTP ' + raw.status };
    }
    return raw.data;
}

function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.style.display = 'block';
    clearTimeout(t._timer);
    t._timer = setTimeout(() => { t.style.display = 'none'; }, 2600);
}

/* ---------- state loading & rendering ---------- */

async function refreshState() {
    const next = await api('/api/state');
    if (!next) return; // 401/network: api() already surfaced it
    state = next;
    if (!state.models) { renderSettingsBits(); return; } // unauthenticated minimal state: login only
    renderModels();
    renderSessions();
    renderSkills();
    renderActivity();
    renderVitals();
    renderSettingsBits();
    await loadMcpServers();
    renderMcpServers();
    renderMood();
    await loadMemories();
    await loadMemoryFile();
    await loadInstructions();
    await loadApprovals();
}

function renderModels() {
    const select = $('active-model');
    select.innerHTML = state.models.map((m) =>
        `<option value="${esc(m.id)}" ${m.id === state.active_model ? 'selected' : ''}>` +
        `${esc(m.name)}${m.configured ? '' : ' — key needed'}</option>`
    ).join('');
    renderModelNameSelect($('active-model-name'));
    renderModelNameSelect($('mobile-model'));
    loadPersonas();
    const mp = $('mobile-provider');
    if (mp) {
        mp.innerHTML = select.innerHTML;
        mp.value = state.active_model;
    }
    const active = state.models.find((m) => m.id === state.active_model) || {};
    const modelLabel = active.name || state.active_model;
    const modelName = state.active_model_name || active.model || '';
    $('agent-status-model').textContent = modelLabel + (modelName ? ' · ' + modelName : '');
    $('settings-model').textContent = modelLabel + (modelName ? ' (' + modelName + ')' : '');
}

async function loadPersonas() {
    const select = $('active-persona');
    if (!select || select.dataset.loaded) return;
    try {
        const res = await fetch('/api/personas');
        const data = await res.json();
        if (!data.ok || !Array.isArray(data.personas)) return;
        const current = select.value;
        select.innerHTML = '<option value="">No persona (VektùrCode)</option>' +
            data.personas.map((p) =>
                `<option value="${esc(p.name)}">${esc(p.name)} — ${esc(p.role)}</option>`
            ).join('');
        select.value = current;
        select.dataset.loaded = '1';
    } catch (_) { /* persona picker stays at default; chat still works */ }
}

function renderModelNameSelect(select) {
    if (!select) return;
    const active = state.models.find((m) => m.id === state.active_model) || {};
    const models = active.models || [];
    const current = state.active_model_name || active.model || '';
    if (!models.length) {
        select.innerHTML = `<option value="">No free models for this provider</option>`;
        select.disabled = true;
        return;
    }
    select.disabled = false;
    select.innerHTML = models.map((name) =>
        `<option value="${esc(name)}" ${name === current ? 'selected' : ''}>${esc(name)}</option>`
    ).join('');
}

function renderSessions() {
    const list = $('session-list');
    // Defensive: minimal unauthenticated state has no sessions array.
    // Any caller (init, refresh, resume) must be safe to run logged out.
    const sessions = (state && state.sessions) || [];
    if (!sessions.length) {
        list.innerHTML = '<div class="muted">No sessions yet.</div>';
        return;
    }
    list.innerHTML = sessions.map((s) =>
        `<div class="session-item ${s.id === currentSessionId ? 'active' : ''}" onclick="resumeSession('${esc(s.id)}')" title="${esc(s.title)} — ${esc(s.model)} · ${s.tokens || 0} tokens">` +
        `<span class="session-title">${esc(s.title)}</span>` +
        `<button class="session-del" aria-label="Delete session ${esc(s.title)}" onclick="event.stopPropagation(); deleteSession('${esc(s.id)}')">×</button>` +
        `</div>`
    ).join('');
}

function renderSkills() {
    const list = $('skill-list');
    // Status is live from /api/state (t.status): "Wired — native
    // fetch/search", "Wired — N tools" / "Offline — <reason>", or
    // "Registered, not executable". Never hardcoded here.
    list.innerHTML = state.tools.map((t) => {
        const note = t.status || 'Registered, not executable';
        const locked = t.locked && !state.auth.authenticated;
        return `<label class="skill-row ${t.enabled ? 'enabled' : ''}" title="${esc(t.description)}">
            <input type="checkbox" ${t.enabled ? 'checked' : ''} ${locked ? 'disabled' : ''}
                onchange="toggleTool('${esc(t.id)}', this.checked, this)">
            <span class="skill-body"><b>${esc(t.name)}</b>
            <small>${esc(t.description)}</small>
            <small class="skill-note">${esc(note)}${locked ? ' · login required' : ''}${t.approval_required ? ' · approval-gated' : ''}</small></span>
        </label>`;
    }).join('');
}

/* ---------- MCP servers (universal MCP, 2026-11-07) ---------- */

// Registry rows from GET /api/mcp/servers. The live list itself comes
// from /api/state (state.mcp_servers); the registry only decides which
// rows show a Delete button (defaults are not registry rows; composio
// can never be deleted).
let mcpRegistry = [];

async function loadMcpServers() {
    const res = await api('/api/mcp/servers');
    if (!res || !res.ok) { mcpRegistry = []; return; }
    mcpRegistry = res.servers || [];
}

function renderMcpServers() {
    const list = $('mcp-list');
    const servers = state.mcp_servers || [];
    if (!servers.length) {
        list.innerHTML = '<div class="muted">No MCP servers configured yet.</div>';
        return;
    }
    const registryIds = new Set(mcpRegistry.map((s) => s.id));
    list.innerHTML = servers.map((s) => {
        const status = s.connected ? `Online — ${s.tool_count} tools`
            : `Offline — ${s.error || 'not configured'}`;
        const flags = `${s.enabled ? '' : ' · disabled'}${s.expose_to_model ? '' : ' · hidden from model'}`;
        const canDelete = registryIds.has(s.id) && s.id !== 'composio';
        return `<div class="skill-row ${s.connected ? 'enabled' : ''}">
            <span class="skill-body"><b>${esc(s.name)}</b>
            <small>${esc(s.url)} · ${esc(s.transport)}</small>
            <small class="skill-note">${esc(status)}${esc(flags)}</small></span>
            <span style="margin-left:auto; display:flex; gap:6px; align-items:flex-start;">
            <button class="btn-mini" onclick="testMcpServer('${esc(s.id)}')">Test</button>
            ${canDelete ? `<button class="btn-mini btn-danger" onclick="deleteMcpServer('${esc(s.id)}')">Delete</button>` : ''}
            </span>
        </div>`;
    }).join('');
}

async function testMcpServer(id) {
    const res = await api('/api/mcp/status?server=' + encodeURIComponent(id) + '&force=1');
    if (!res) return;
    toast(res.connected ? `${id}: online, ${res.tool_count} tools`
        : `${id}: offline — ${res.error || 'unknown error'}`);
    await refreshState();
}

async function addMcpServer() {
    const body = {
        id: $('mcp-id').value.trim(),
        url: $('mcp-url').value.trim(),
        transport: $('mcp-transport').value,
        auth_kind: $('mcp-auth-kind').value,
        auth_header: $('mcp-auth-header').value.trim(),
        auth_env: $('mcp-auth-env').value.trim(),
    };
    if (!body.id || !body.url) { toast('Server id and URL are required.'); return; }
    const res = await api('/api/mcp/servers', body, 'POST');
    if (!res || res.ok === false) {
        toast('Add server failed: ' + ((res && res.error) || 'server error'));
        return;
    }
    ['mcp-id', 'mcp-url', 'mcp-auth-header', 'mcp-auth-env'].forEach((f) => { $(f).value = ''; });
    toast('Server saved: ' + res.server.id);
    await refreshState();
}

async function deleteMcpServer(id) {
    if (!confirm(`Delete MCP server "${id}"? The model will lose its tools. This cannot be undone.`)) return;
    const res = await api('/api/mcp/servers', { id }, 'DELETE');
    if (!res || res.ok === false) {
        toast('Delete failed: ' + ((res && res.error) || 'server error'));
        return;
    }
    toast(res.deleted ? `Server deleted: ${id}` : `Server not found: ${id}`);
    await refreshState();
}

function renderActivity() {
    const feed = $('activity-feed');
    if (!state.receipts.length) {
        feed.innerHTML = '<div class="muted">No recorded activity yet.</div>';
        return;
    }
    feed.innerHTML = state.receipts.map((r) => {
        let detail = '';
        try {
            const d = typeof r.detail === 'string' ? JSON.parse(r.detail) : r.detail;
            detail = typeof d === 'object' ? Object.entries(d).map(([k, v]) => `${k}=${v}`).join(' ') : String(d);
        } catch (_) { detail = String(r.detail || ''); }
        const when = r.created ? new Date(r.created * 1000).toLocaleString() : '';
        return `<div class="activity-item"><span class="activity-time">${esc(when)}</span>
            <span class="activity-action">${esc(r.action)}</span>
            ${r.sensitive ? '<span class="activity-badge">Aegis Gate</span>' : ''}
            ${detail ? `<span class="activity-detail">${esc(detail.slice(0, 140))}</span>` : ''}</div>`;
    }).join('');
}

/* ---------- long-term memory ---------- */

// Durable memories (DB-backed). Only Wallace writes them — from this
// panel, from "save to memory" in chat, or from a model suggestion he
// approves. The model never writes memory silently.
async function loadMemories() {
    const res = await api('/api/memory');
    if (!res || !res.ok) return;
    renderMemories(res.memories || []);
}

function renderMemories(memories) {
    const list = $('memory-list');
    if (!list) return;
    const count = $('memory-count');
    if (count) count.textContent = memories.length ? `(${memories.length})` : '';
    // Wallace (2026-12-02): saved memories stay stored and keep working,
    // but the entries do not sit in the sidebar — once saved, they
    // disappear from the side. The full list lives in the MEMORY FILE
    // section below.
    list.innerHTML = memories.length
        ? `<div class="muted">${memories.length} memor${memories.length === 1 ? 'y' : 'ies'} stored — see MEMORY FILE below.</div>`
        : '<div class="muted">No memories saved yet.</div>';
}

async function saveMemory() {
    const kind = $('memory-kind').value;
    let key = $('memory-key').value.trim();
    const value = $('memory-value').value.trim();
    if (!value) { toast('Enter something for VektorCode to remember.'); return; }
    // No key typed: auto-key from the first words of the value. A repeated
    // key never replaces — the server saves it as a new memory ("key (2)").
    if (!key) {
        key = value.toLowerCase().replace(/[^a-z0-9 ]+/g, '').split(/\s+/).slice(0, 5).join('-').slice(0, 100) || 'note';
    }
    const res = await api('/api/memory', { kind, key, value, mode: 'new' }, 'POST');
    if (res && res.ok) {
        $('memory-key').value = '';
        $('memory-value').value = '';
        toast(res.memory && res.memory.key !== key ? `Memory saved as "${res.memory.key}".` : 'Memory saved.');
        await loadMemories();
        await refreshState(); // pick up the memory_saved receipt
    } else {
        toast('Could not save memory: ' + ((res && res.error) || 'unknown error'));
    }
}

/* ---------- memory file (MEMORY.md), instructions, mood ---------- */

// The editable MEMORY.md mirror: one plain file with every memory.
async function loadMemoryFile() {
    const box = $('memory-file');
    if (!box) return;
    const res = await api('/api/memory/file');
    if (!res || !res.ok) return;
    box.value = res.content || '';
    const pathEl = $('memory-file-path');
    if (pathEl && res.path) pathEl.textContent = res.path;
}

async function saveMemoryFile() {
    const box = $('memory-file');
    if (!box) return;
    const res = await api('/api/memory/file', { content: box.value }, 'POST');
    if (res && res.ok) {
        toast(`File saved: ${res.imported} memories loaded, ${res.skipped} skipped.`);
        await loadMemories();
        await loadMemoryFile();
    } else {
        toast('Could not save file: ' + ((res && res.error) || 'unknown error'));
    }
}

async function importMemoryFile() {
    const res = await api('/api/memory/file/import', {}, 'POST');
    if (res && res.ok) {
        toast(`Reloaded from file: ${res.imported} memories, ${res.skipped} skipped.`);
        await loadMemories();
        await loadMemoryFile();
    } else {
        toast('Could not reload file: ' + ((res && res.error) || 'unknown error'));
    }
}

function downloadMemoryFile() {
    const box = $('memory-file');
    if (!box) return;
    const blob = new Blob([box.value], { type: 'text/markdown' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'MEMORY.md';
    a.click();
    URL.revokeObjectURL(a.href);
}

// WORKING.md: how VektorCode works with Wallace, loaded into every chat.
async function loadInstructions() {
    const box = $('instructions-text');
    if (!box) return;
    const res = await api('/api/instructions');
    if (!res || !res.ok) return;
    box.value = res.content || '';
}

async function saveInstructions() {
    const box = $('instructions-text');
    if (!box) return;
    const res = await api('/api/instructions', { content: box.value }, 'POST');
    toast(res && res.ok ? 'Instructions saved.' : 'Could not save instructions: ' + ((res && res.error) || 'unknown error'));
}

// Mood: a fixed set of tones, saved in the database.
function renderMood() {
    const select = $('mood-select');
    if (!select || !state.moods) return;
    const current = state.mood || 'focused';
    select.innerHTML = state.moods.map((m) =>
        `<option value="${esc(m)}" ${m === current ? 'selected' : ''}>${esc(m)}</option>`
    ).join('');
}

async function setMood(mood) {
    const res = await api('/api/mood', { mood }, 'POST');
    if (res && res.ok) {
        state.mood = res.mood;
        toast(`Mood set to ${res.mood}.`);
    } else {
        toast('Could not set mood: ' + ((res && res.error) || 'unknown error'));
        renderMood();
    }
}

async function deleteMemory(kind, key) {
    const res = await api('/api/memory', { kind, key }, 'DELETE');
    if (res && res.ok) {
        toast('Memory deleted.');
        await loadMemories();
        await refreshState();
    } else {
        toast('Could not delete memory: ' + ((res && res.error) || 'unknown error'));
    }
}

function setVital(dotId, textId, text, ok) {
    $(textId).textContent = text;
    $(dotId).className = 'dot' + (ok ? ' online' : '');
}

function renderVitals() {
    // MCP status is real (from /api/state): N/M servers online. Falls
    // back to the single-server shape when mcp_servers is absent.
    const servers = state.mcp_servers || [];
    const online = servers.filter((s) => s.connected).length;
    const mcpText = servers.length
        ? (online > 0 ? `Online (${online}/${servers.length} servers)`
                      : `Offline (0/${servers.length} servers)`)
        : (state.mcp.connected ? `Online (${state.mcp.tool_count} tools)` : 'Offline');
    const mcpOk = servers.length ? online > 0 : state.mcp.connected;
    setVital('vital-mcp-dot', 'vital-mcp', mcpText, mcpOk);
    setVital('vital-kill-dot', 'vital-kill',
        state.kill_switch ? 'ACTIVE — chat stopped' : 'Off', !state.kill_switch);
    setVital('vital-auth-dot', 'vital-auth',
        !state.auth.enabled ? 'Not configured (open)'
            : state.auth.authenticated ? 'Unlocked' : 'Locked — login required',
        !state.auth.enabled || state.auth.authenticated);
}

async function updateStatus() {
    // GET /health is the real service liveness check.
    try {
        const res = await fetch('/health');
        const data = await res.json().catch(() => null);
        const ok = res.ok && data && data.ok;
        setVital('vital-api-dot', 'vital-api', ok ? 'Online' : 'Unreachable', !!ok);
        $('health-service').textContent = ok ? 'Online (' + (data.service || 'vektorcode') + ')' : 'Unreachable';
    } catch (_) {
        setVital('vital-api-dot', 'vital-api', 'Unreachable', false);
        $('health-service').textContent = 'Unreachable';
    }
}

/* ---------- models & sessions ---------- */

async function changeModel(val) {
    const res = await api('/api/model', { model: val }, 'POST');
    if (!res || res.ok === false) {
        toast('Model change failed: ' + ((res && res.error) || 'server error'));
        await refreshState(); // restore the select to the real active model
        return;
    }
    await refreshState();
}

async function changeModelName(val) {
    if (!val) return;
    const res = await api('/api/model', { model: state.active_model, model_name: val }, 'POST');
    if (!res || res.ok === false) {
        toast('Model change failed: ' + ((res && res.error) || 'server error'));
        await refreshState();
        return;
    }
    await refreshState();
}

function currentModelName() {
    const sel = $('active-model-name');
    return sel && !sel.disabled && sel.value ? sel.value : null;
}

async function newSession() {
    const body = { title: 'New session', model: $('active-model').value };
    const mn = currentModelName();
    if (mn) body.model_name = mn;
    const res = await api('/api/session', body, 'POST');
    if (!res || !res.ok || !res.id) {
        toast('Could not create session: ' + ((res && res.error) || 'server error'));
        return;
    }
    setCurrentSession(res.id);
    clearChatView();
    await refreshState();
    toast('New session started');
}

function setCurrentSession(id) {
    currentSessionId = id;
    if (id) localStorage.setItem('vc_session_id', id);
    else localStorage.removeItem('vc_session_id');
}

async function resumeSession(id) {
    setCurrentSession(id);
    clearChatView();
    // Restore this session's stored provider:model selection (sessions
    // store "provider:model", older ones store just the provider id).
    const sess = (state.sessions || []).find((x) => x.id === id);
    if (sess && sess.model) {
        const parts = String(sess.model).split(':');
        const pid = parts[0];
        const mname = parts.slice(1).join(':');
        const entry = (state.models || []).find((m) => m.id === pid);
        if (entry) {
            state.active_model = pid;
            state.active_model_name = mname || entry.model || '';
            renderModels();
        }
    }
    // Preferred: real history from the backend (GET /api/session/<id>/messages).
    // Fallback: POST /api/session/resume, which also returns the messages.
    // Last resort: resume without history and say so honestly.
    let loaded = false;
    try {
        const raw = await apiRaw('/api/session/' + encodeURIComponent(id) + '/messages');
        const msgs = raw.data && (Array.isArray(raw.data) ? raw.data : raw.data.messages);
        if (raw.status === 200 && Array.isArray(msgs)) {
            renderHistory(msgs);
            loaded = true;
        } else if (raw.status === 401) {
            openLogin('Login required to load session history.');
        }
    } catch (_) { loaded = false; }
    if (!loaded) {
        const res = await api('/api/session/resume', { id }, 'POST');
        if (res && Array.isArray(res.messages) && res.messages.length) {
            renderHistory(res.messages);
            loaded = true;
        }
    }
    if (!loaded) {
        addMessage('system', 'Session resumed. Message history is unavailable — the backend returned no history for this session.');
    }
    renderSessions();
}

function renderHistory(msgs) {
    chatHistory = msgs.filter((m) => m && typeof m.content === 'string')
        .map((m) => ({ role: m.role || 'user', content: m.content }));
    chatHistory.forEach((m) => addMessage(m.role === 'assistant' ? 'agent' : m.role, m.content));
    if (!chatHistory.length) {
        addMessage('system', 'Session resumed — no messages in this session yet.');
    }
}

async function deleteSession(id) {
    const res = await api('/api/session/delete', { id }, 'POST');
    if (!res || res.ok === false) {
        toast('Delete failed: ' + ((res && res.error) || 'server error'));
        return;
    }
    if (id === currentSessionId) {
        setCurrentSession(null);
        clearChatView();
    }
    await refreshState();
    toast('Session deleted');
}

/* ---------- skills / tools ---------- */

async function toggleTool(id, enabled, checkbox) {
    let raw;
    try {
        raw = await apiRaw('/api/tool', { tool: id, enabled }, 'POST');
    } catch (_) {
        checkbox.checked = !enabled;
        toast('Network error — tool toggle did not reach the server.');
        return;
    }
    if (raw.status === 401) {
        checkbox.checked = !enabled;
        openLogin('Login required to toggle auth-gated tools.');
        return;
    }
    if (raw.status !== 200 || (raw.data && raw.data.ok === false)) {
        checkbox.checked = !enabled;
        toast('Tool toggle failed: ' + ((raw.data && raw.data.error) || ('HTTP ' + raw.status)));
        return;
    }
    toast(enabled ? 'Tool enabled' : 'Tool disabled');
    await refreshState();
}

// Command view: full-screen big-text page for talking to the agent.
// Moves the real approvals panel + input area into the overlay (same IDs,
// same handlers) and puts them back on close — nothing is duplicated.
let commandViewHome = null;
function toggleCommandView() {
    const view = $('command-view');
    const slot = $('command-slot');
    const panel = $('approvals-panel');
    const input = document.querySelector('.input-area');
    if (!view || !slot || !panel || !input) return;
    if (view.classList.contains('open')) {
        if (commandViewHome) {
            commandViewHome.parent.insertBefore(input, commandViewHome.afterInput);
            commandViewHome.parent.insertBefore(panel, input);
            commandViewHome = null;
        }
        view.classList.remove('open');
    } else {
        commandViewHome = { parent: input.parentNode, afterInput: input.nextSibling };
        slot.appendChild(panel);
        slot.appendChild(input);
        view.classList.add('open');
        const ta = $('user-input');
        if (ta) ta.focus();
    }
}

function toggleSkills() {
    // The tool-toggle button jumps to the skills panel (left drawer on mobile).
    const panel = $('mind-panel');
    if (window.innerWidth <= 900) panel.classList.add('open');
    const list = $('skill-list');
    if (list.scrollIntoView) list.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    list.classList.add('flash');
    setTimeout(() => list.classList.remove('flash'), 1200);
}

/* ---------- chat ---------- */

function clearChatView() {
    $('chat-flow').innerHTML = '';
    chatHistory = [];
    lastUserText = null;
}

function clearChat() {
    clearChatView();
    toast('Chat view cleared (session history on the server is untouched).');
}

// Turn plain-text URLs into safe links. Escape FIRST, then linkify —
// the inserted <a> tags are the only HTML in the output, and the URL
// regex excludes <>"' so a URL can never break out of the href
// attribute. Trailing punctuation stays outside the link.
function linkify(text) {
    const escaped = esc(text);
    return escaped.replace(/https?:\/\/[^\s<>"']+/g, (url) => {
        let clean = url;
        let trail = '';
        while (clean.length && '.,;:!?'.includes(clean[clean.length - 1])) {
            trail = clean[clean.length - 1] + trail;
            clean = clean.slice(0, -1);
        }
        return `<a href="${clean}" target="_blank" rel="noopener">${clean}</a>${trail}`;
    });
}

function addMessage(role, text) {
    const flow = $('chat-flow');
    const msg = document.createElement('div');
    msg.className = `message ${role}`;
    msg.innerHTML = linkify(text);
    flow.appendChild(msg);
    flow.scrollTop = flow.scrollHeight;
    return msg;
}

function addToolResults(toolsUsed) {
    // The backend returns tools_used as tool NAMES (strings); older/other
    // shapes may carry objects with name + content. Render both honestly:
    // a bare name means the backend returned no result detail.
    const flow = $('chat-flow');
    const box = document.createElement('div');
    box.className = 'tool-results';
    box.innerHTML = '<div class="tool-results-title">Tool results</div>' + toolsUsed.map((t) => {
        if (typeof t === 'string') {
            return `<div class="tool-result"><b>${esc(t)}</b><pre>Tool ran — no result detail returned by the backend.</pre></div>`;
        }
        const name = esc(t.name || t.tool || 'tool');
        // Structured web results carry a verbatim URL + summary: render
        // them as a titled link, never as raw model text. Only http(s)
        // URLs become links.
        if (typeof t.url === 'string' && /^https?:\/\//.test(t.url)) {
            const title = esc(t.title || t.url);
            const summary = typeof t.summary === 'string' ? t.summary : '';
            return `<div class="tool-result"><b>${name}</b><a href="${esc(t.url)}" target="_blank" rel="noopener">${title}</a>${summary ? `<pre>${esc(summary.slice(0, 500))}</pre>` : ''}</div>`;
        }
        // Search results have a title + summary but no single URL.
        if (typeof t.title === 'string' && t.title) {
            const summary = typeof t.summary === 'string' ? t.summary : '';
            return `<div class="tool-result"><b>${name}</b>${esc(t.title)}${summary ? `<pre>${esc(summary.slice(0, 500))}</pre>` : ''}</div>`;
        }
        let content = t.content;
        if (typeof content !== 'string') {
            try { content = JSON.stringify(content); } catch (_) { content = String(content ?? ''); }
        }
        return `<div class="tool-result"><b>${name}</b><pre>${esc((content || '').slice(0, 2000))}</pre></div>`;
    }).join('');
    flow.appendChild(box);
    flow.scrollTop = flow.scrollHeight;
}

/* ---------- Approval Window (Wallace, 2026-12-12) ---------- */

// A separate window that opens on its own when anything stages — a
// shell command or a bot dispatch. It shows the exact staged action
// word-for-word, who staged it, the fingerprint, and a live expiry
// countdown. Nothing runs until Wallace taps Approve in this window;
// approval executes live on the server and the real output comes
// back in the response. Deny kills the staged action for good. The
// audit section lists the server receipts (staged / approved /
// denied / executed + approver + time). All text is escaped / set via
// textContent — staged commands are model output, never markup.

let approvalPending = [];
let approvalSeenIds = new Set();
let approvalPollStarted = false;

function openApprovalWindow() {
    const win = $('approval-window');
    if (win) win.style.display = 'flex';
    loadApprovalReceipts();
}

function closeApprovalWindow() {
    const win = $('approval-window');
    if (win) win.style.display = 'none';
}

function approvalCountdown(expires) {
    const left = Math.max(0, Math.round((expires || 0) - Date.now() / 1000));
    const mins = Math.floor(left / 60);
    const secs = left % 60;
    return mins + ':' + String(secs).padStart(2, '0');
}

function renderApprovalWindow() {
    const list = $('approval-list');
    const badge = $('approval-badge');
    if (badge) {
        badge.textContent = approvalPending.length
            ? 'Approvals (' + approvalPending.length + ')'
            : 'Approvals';
        badge.classList.toggle('has-pending', approvalPending.length > 0);
    }
    if (!list) return;
    list.innerHTML = '';
    if (!approvalPending.length) {
        const empty = document.createElement('p');
        empty.className = 'muted';
        empty.textContent = 'Nothing staged. When VektùrCode wants to run a command or a bot action, it appears here for your tap — nothing runs without it.';
        list.appendChild(empty);
        return;
    }
    for (const item of approvalPending) {
        const card = document.createElement('div');
        card.className = 'approval-card';
        const title = document.createElement('div');
        title.className = 'approval-title';
        title.textContent = item.kind === 'shell'
            ? 'Approval needed — shell command:'
            : 'Approval needed — bot action (' + (item.bot || 'bot') + '):';
        const detail = document.createElement('pre');
        detail.className = 'approval-command';
        detail.textContent = item.kind === 'shell'
            ? (item.command || '')
            : (item.task || '') + (item.params && Object.keys(item.params).length
                ? '\nparams: ' + JSON.stringify(item.params) : '');
        const meta = document.createElement('div');
        meta.className = 'approval-meta';
        const stagedAt = item.created
            ? new Date(item.created * 1000).toLocaleTimeString() : '—';
        meta.textContent = 'Staged by ' + (item.staged_by || 'VektùrCode')
            + ' at ' + stagedAt
            + ' · fingerprint ' + String(item.fingerprint || '').slice(0, 16) + '…'
            + ' · single use · ';
        const countdown = document.createElement('span');
        countdown.className = 'approval-countdown';
        countdown.dataset.expires = item.expires || 0;
        countdown.textContent = 'expires in ' + approvalCountdown(item.expires);
        meta.appendChild(countdown);
        const actions = document.createElement('div');
        actions.className = 'approval-actions';
        const approveBtn = document.createElement('button');
        approveBtn.className = 'approval-approve';
        approveBtn.textContent = 'Approve — run it';
        const denyBtn = document.createElement('button');
        denyBtn.className = 'approval-deny';
        denyBtn.textContent = 'Deny';
        approveBtn.addEventListener('click',
            () => decideApproval(item, true, approveBtn, denyBtn));
        denyBtn.addEventListener('click',
            () => decideApproval(item, false, approveBtn, denyBtn));
        actions.appendChild(approveBtn);
        actions.appendChild(denyBtn);
        card.appendChild(title);
        card.appendChild(detail);
        card.appendChild(meta);
        card.appendChild(actions);
        list.appendChild(card);
    }
}

async function decideApproval(item, approve, approveBtn, denyBtn) {
    approveBtn.disabled = true;
    denyBtn.disabled = true;
    const path = item.kind === 'shell'
        ? (approve ? '/api/shell/approve' : '/api/shell/deny')
        : (approve ? '/api/bots/approve' : '/api/bots/deny');
    const payload = item.kind === 'shell'
        ? { approval_id: item.id } : { staged_id: item.id };
    const res = await api(path, payload, 'POST');
    if (res && res.ok) {
        if (approve && item.kind === 'shell') {
            const out = (res.stdout || '').trim();
            toast('Approved and executed live (exit ' + res.returncode + ')'
                + (out ? ': ' + out.slice(0, 120) : '.'));
            addMessage('system', 'Approval Window: command approved by you and executed live.\n$ '
                + (res.command || '') + '\nexit ' + res.returncode
                + (res.stdout ? '\n' + res.stdout : '')
                + (res.stderr ? '\n[stderr] ' + res.stderr : ''));
        } else if (approve) {
            toast('Approved and executed live.');
            // Show the REAL bot execution result — server-computed
            // result_detail (findings/detail lines, redacted + capped
            // server-side) first, then the headline summary. Status is
            // context only, never the whole answer. Rendered escaped
            // via addMessage (linkify escapes first), capped 1200.
            const summary = (typeof res.result_summary === 'string'
                && res.result_summary.trim())
                ? res.result_summary.trim().slice(0, 500)
                : ((res.result && typeof res.result.summary === 'string'
                    && res.result.summary.trim())
                    ? res.result.summary.trim().slice(0, 500) : '');
            const detail = (typeof res.result_detail === 'string'
                && res.result_detail.trim())
                ? res.result_detail.trim().slice(0, 1200) : '';
            addMessage('system', 'Approval Window: bot action approved by you and executed live ('
                + (res.bot || item.bot || 'bot') + ', status '
                + ((res.result && res.result.status) || res.status || 'done') + ').'
                + (summary ? '\n' + summary : '')
                + (detail ? '\nResult:\n' + detail : ''));
        } else {
            toast('Denied — that action will not run.');
        }
    } else {
        toast((approve ? 'Approve' : 'Deny') + ' failed: '
            + ((res && (res.error || res.reason)) || 'unknown error'));
    }
    await loadApprovals();
    await loadApprovalReceipts();
}

async function loadApprovalReceipts() {
    const box = $('approval-receipts');
    if (!box) return;
    let raw;
    try { raw = await apiRaw('/api/approvals/receipts'); }
    catch (_) { return; }
    if (raw.status !== 200 || !raw.data || !Array.isArray(raw.data.receipts)) return;
    box.innerHTML = '';
    if (!raw.data.receipts.length) {
        const empty = document.createElement('p');
        empty.className = 'muted';
        empty.textContent = 'No approval receipts yet.';
        box.appendChild(empty);
        return;
    }
    for (const row of raw.data.receipts) {
        const line = document.createElement('div');
        line.className = 'approval-receipt';
        const detail = row.detail || {};
        const when = row.created
            ? new Date(row.created * 1000).toLocaleString() : '';
        const what = detail.command || detail.task || detail.bot || '';
        // Bot receipts carry the real result summary + detail
        // (redacted + capped server-side); show them capped here
        // too. textContent keeps any markup in bot output inert.
        const summary = typeof detail.result_summary === 'string'
            ? detail.result_summary.slice(0, 300) : '';
        const rdetail = typeof detail.result_detail === 'string'
            ? detail.result_detail.slice(0, 300) : '';
        line.textContent = when + ' · ' + row.action
            + (detail.approver ? ' · approver ' + detail.approver : '')
            + (what ? ' · ' + String(what).slice(0, 140) : '')
            + (summary ? ' · ' + summary : '')
            + (rdetail ? ' · ' + rdetail : '');
        box.appendChild(line);
    }
}

async function loadApprovals() {
    let raw;
    try { raw = await apiRaw('/api/approvals/pending'); }
    catch (_) { return; }
    if (raw.status !== 200 || !raw.data || !Array.isArray(raw.data.pending)) {
        approvalPending = [];
        renderApprovalWindow();
        return;
    }
    approvalPending = raw.data.pending;
    const fresh = approvalPending.filter((item) => !approvalSeenIds.has(item.id));
    for (const item of approvalPending) approvalSeenIds.add(item.id);
    renderApprovalWindow();
    // The window opens on its own the moment something new stages.
    if (fresh.length) openApprovalWindow();
}

function startApprovalPolling() {
    if (approvalPollStarted) return;
    approvalPollStarted = true;
    setInterval(loadApprovals, 3000);
    setInterval(() => {
        document.querySelectorAll('.approval-countdown').forEach((el) => {
            el.textContent = 'expires in '
                + approvalCountdown(Number(el.dataset.expires || 0));
        });
    }, 1000);
}

function errorTextFor(status, serverError) {
    switch (status) {
        case 400: return 'Request rejected (400): ' + (serverError || 'bad request');
        case 401: return 'Authentication required (401). Unlock in Settings and retry.';
        case 423: return 'Kill switch is active (423): chat is stopped until the kill switch is cleared server-side.';
        case 429: return 'Rate limited (429): ' + (serverError || 'all provider keys exhausted') + '. You can retry.';
        case 502: return 'LLM unavailable (502): ' + (serverError || 'the model endpoint could not be reached') + '. You can retry.';
        default: return 'Error' + (status ? ' (' + status + ')' : '') + ': ' + (serverError || 'unknown failure');
    }
}

function addErrorBubble(status, serverError, retryable) {
    const flow = $('chat-flow');
    const msg = document.createElement('div');
    msg.className = 'message error';
    const text = document.createElement('span');
    text.textContent = errorTextFor(status, serverError);
    msg.appendChild(text);
    if (retryable) {
        const btn = document.createElement('button');
        btn.className = 'btn-retry';
        btn.textContent = 'Retry';
        btn.onclick = () => { msg.remove(); sendChat(lastUserText, true); };
        msg.appendChild(btn);
    }
    flow.appendChild(msg);
    flow.scrollTop = flow.scrollHeight;
}

function speak(text) {
    if (!$('speak-toggle').checked) return;
    if (!('speechSynthesis' in window)) return;
    // Don't read code blocks aloud.
    const clean = text.replace(/```[\s\S]*?```/g, ' [code block] ').replace(/`[^`]*`/g, '').trim();
    if (!clean) return;
    speechSynthesis.cancel();
    speechSynthesis.speak(new SpeechSynthesisUtterance(clean));
}

async function ensureSession() {
    if (currentSessionId) return currentSessionId;
    const body = { title: 'New session', model: $('active-model').value };
    const mn = currentModelName();
    if (mn) body.model_name = mn;
    const res = await api('/api/session', body, 'POST');
    if (res && res.ok && res.id) {
        setCurrentSession(res.id);
        await refreshState(); // pick up the new session so it shows in the list at once
        return res.id;
    }
    return null; // chat proceeds without a session id; backend degrades
}

async function sendMessage() {
    const input = $('user-input');
    const text = input.value.trim();
    if (!text) return;
    input.value = '';
    addMessage('user', text);
    chatHistory.push({ role: 'user', content: text });
    lastUserText = text;
    await sendChat(text, false);
}

async function sendChat(text, isRetry) {
    const sendBtn = $('send-btn');
    sendBtn.disabled = true;
    const sessionId = await ensureSession();
    // The user turn must be the last history entry (a failed turn pops it,
    // so Retry re-adds it here instead of sending a history without it).
    const last = chatHistory[chatHistory.length - 1];
    if (!last || last.role !== 'user' || last.content !== text) {
        chatHistory.push({ role: 'user', content: text });
    }
    const payload = {
        messages: chatHistory,
        model: $('active-model').value,
        stream: true
    };
    const modelName = $('active-model-name') && $('active-model-name').value;
    if (modelName) payload.model_name = modelName;
    const persona = $('active-persona') && $('active-persona').value;
    if (persona) payload.persona = persona;
    if (sessionId) payload.session_id = sessionId;

    let res;
    try {
        res = await fetch('/api/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream' },
            body: JSON.stringify(payload)
        });
    } catch (_) {
        addErrorBubble(0, 'could not reach the VektorCode server', true);
        sendBtn.disabled = false;
        return;
    }

    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('text/event-stream')) {
        await readSseReply(res);
        sendBtn.disabled = false;
        return;
    }

    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (res.ok && data && data.ok) {
        finishReply(data.message || '', data);
    } else {
        const status = res.status;
        if (status === 401) openLogin('Authentication required — unlock to continue.');
        const retryable = data && typeof data.retryable === 'boolean'
            ? data.retryable : (status === 429 || status === 502);
        addErrorBubble(status, data && data.error, retryable);
        chatHistory.pop(); // keep history consistent: failed turn is not stored
    }
    sendBtn.disabled = false;
}

async function readSseReply(res) {
    // Streaming path, per the backend contract (Track A):
    //   {"type":"delta","content":piece}  — accumulate, show live
    //   {"type":"done","message":FULL,"tools_used":[...],"session_id":...}
    //       — the done message REPEATS the streamed text; never append it
    //   {"type":"error","error":...,"retryable":bool}
    // Only used when the backend actually returns an event stream.
    const flow = $('chat-flow');
    const bubble = document.createElement('div');
    bubble.className = 'message agent';
    bubble.textContent = '';
    flow.appendChild(bubble);
    let full = '';
    let doneData = null;
    let streamError = null;
    try {
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buf = '';
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            let idx;
            while ((idx = buf.indexOf('\n\n')) !== -1) {
                const chunk = buf.slice(0, idx);
                buf = buf.slice(idx + 2);
                for (const line of chunk.split('\n')) {
                    if (!line.startsWith('data:')) continue;
                    const raw = line.slice(5).trim();
                    if (!raw || raw === '[DONE]') continue;
                    let evt;
                    try { evt = JSON.parse(raw); } catch (_) { continue; }
                    if (evt.type === 'delta') {
                        const piece = typeof evt.content === 'string' ? evt.content
                            : (typeof evt.delta === 'string' ? evt.delta : '');
                        if (piece) {
                            full += piece;
                            bubble.textContent = full;
                            flow.scrollTop = flow.scrollHeight;
                        }
                    } else if (evt.type === 'done') {
                        doneData = evt;
                    } else if (evt.type === 'error') {
                        streamError = evt;
                    }
                }
            }
        }
    } catch (_) {
        if (!full && !doneData) {
            bubble.remove();
            addErrorBubble(502, 'stream interrupted', true);
            chatHistory.pop();
            return;
        }
    }
    if (streamError) {
        bubble.remove();
        addErrorBubble(502, streamError.error || 'stream failed',
            streamError.retryable !== false);
        chatHistory.pop();
        return;
    }
    // The done event carries the full message; prefer the streamed text
    // (identical), falling back to done.message if no deltas arrived.
    const text = full.trim() ? full : (doneData && doneData.message) || '';
    if (!text.trim()) {
        bubble.remove();
        addErrorBubble(502, 'empty streamed reply', true);
        chatHistory.pop();
        return;
    }
    bubble.remove(); // finishReply renders the final bubble once
    finishReply(text, doneData);
}

// Show the REAL bot result in chat (P2): the server returns
// bot_dispatch {bot, status, executed, result_summary,
// result_detail} on chat replies. Render the real execution
// detail (findings/detail lines) escaped via addMessage (never
// HTML), capped — status alone is not evidence. Staged bots say
// so honestly; no_route/refused show nothing extra.
function addBotDispatchNotice(botDispatch) {
    if (!botDispatch || typeof botDispatch !== 'object') return;
    const bot = typeof botDispatch.bot === 'string' && botDispatch.bot
        ? botDispatch.bot : 'bot';
    if (botDispatch.executed) {
        const summary = typeof botDispatch.result_summary === 'string'
            ? botDispatch.result_summary.trim().slice(0, 500) : '';
        const detail = typeof botDispatch.result_detail === 'string'
            ? botDispatch.result_detail.trim().slice(0, 1200) : '';
        const status = typeof botDispatch.status === 'string'
            && botDispatch.status ? botDispatch.status : 'completed';
        addMessage('system', 'Bot ' + bot + ' ran — status ' + status
            + (summary ? ':\n' + summary : ' (no summary returned).')
            + (detail ? '\nResult:\n' + detail : ''));
    } else if (botDispatch.status === 'staged_for_approval') {
        addMessage('system', 'Bot ' + bot
            + ' is staged for your approval in the Approval Window — it has not run yet.');
    }
}

function finishReply(text, data) {
    chatHistory.push({ role: 'assistant', content: text });
    addMessage('agent', text);
    if (data && data.bot_dispatch) {
        addBotDispatchNotice(data.bot_dispatch);
    }
    if (data && Array.isArray(data.tools_used) && data.tools_used.length) {
        addToolResults(data.tools_used);
    }
    if (data && data.session_id && data.session_id !== currentSessionId) {
        setCurrentSession(data.session_id);
        renderSessions();
    }
    checkForCode(text);
    speak(text);
    refreshState().catch(() => {}); // receipts/sessions may have changed
}

function checkForCode(text) {
    const codeRegex = /```(?:[a-z]+)?\n([\s\S]*?)\n```/g;
    const match = codeRegex.exec(text);
    if (match) {
        document.getElementById('forge-code').textContent = match[1];
        document.getElementById('forge-meta').textContent = 'Code synthesized in The Forge';
    }
}

function handleInput(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        sendMessage();
    }
}

/* ---------- settings / login / kill / health ---------- */

function openSettings() {
    renderSettingsBits();
    $('settings-modal').style.display = 'flex';
}

function closeSettings() {
    $('settings-modal').style.display = 'none';
}

function renderLoginBits() {
    // Only what the login form needs; safe on the minimal
    // unauthenticated state ({auth} only).
    $('login-status').textContent = state.auth.setup_required
        ? 'This server requires a password, but none is configured — set VEKTORCODE_TOOL_PASSWORD on the server.'
        : !state.auth.enabled
            ? 'Auth is not configured on this server — tools are open, no login needed.'
            : state.auth.authenticated
                ? 'Logged in (session cookie set).'
                : 'Not logged in — auth-gated tools are locked until you unlock.';
    $('login-form').style.display = state.auth.enabled && !state.auth.authenticated ? 'block' : 'none';
}

function renderSettingsBits() {
    if (!state) return;
    renderLoginBits();
    if (!state.models) return; // unauthenticated minimal state: login only
    const active = state.models.find((m) => m.id === state.active_model) || {};
    $('settings-model').textContent =
        (active.name || state.active_model) + ((state.active_model_name || active.model) ? ' (' + (state.active_model_name || active.model) + ')' : '');
    // Ollama + Qwen endpoint fields (effective values: saved setting wins over env).
    const ollamaInput = $('ollama-base-url');
    if (ollamaInput && document.activeElement !== ollamaInput) ollamaInput.value = state.ollama_base_url || '';
    const qwenInput = $('qwen-api-url');
    if (qwenInput && document.activeElement !== qwenInput) qwenInput.value = state.qwen_api_url || '';
    // Providers table: every provider with its real API URL, key env, status.
    const pt = $('providers-table');
    if (pt) {
        pt.innerHTML = '<table class="health-grid"><thead><tr><th>Provider</th><th>API URL</th><th>Key env</th><th>Status</th></tr></thead><tbody>' +
            state.models.map((m) =>
                '<tr><td>' + esc(m.name) + (m.id === 'qwen' && m.source ? '<br><small><a href="' + esc(m.source) + '" target="_blank" rel="noopener">Qwen3 fork (model source)</a></small>' : '') + '</td>' +
                '<td style="word-break:break-all;">' + esc(m.api_url || '—') + '</td>' +
                '<td>' + esc(m.key_env || '—') + '</td>' +
                '<td>' + (m.configured ? 'Configured' : 'Not configured') + '</td></tr>'
            ).join('') + '</tbody></table>' +
            '<p class="muted">Qwen routes: Groq-hosted Qwen3 first, local Ollama Qwen when Groq keys are absent, DashScope compat third. The fork itself does not run on Render.</p>';
    }
    $('kill-status').textContent = state.kill_switch
        ? 'ACTIVE — chat is stopped (server returns 423)'
        : 'Off';
    $('kill-btn').disabled = !!state.kill_switch;
    $('meta-status').textContent = !state.meta.configured
        ? 'Meta OAuth is not configured on this server (add META_APP_ID / META_APP_SECRET).'
        : state.meta.profile
            ? 'Connected as ' + state.meta.profile.name
            : 'Meta OAuth ready — click Connect Meta below.';
    const metaBtn = $('meta-connect-btn');
    if (metaBtn) metaBtn.style.display = state.meta.configured && !state.meta.profile ? 'inline-block' : 'none';
    if (state.health && state.health.providers) renderHealthTable(state.health);
}

function openLogin(note) {
    if (note) toast(note);
    openSettings();
    const pw = $('login-password');
    if (pw) pw.focus();
    loginPromptShown = true;
}

async function submitLogin(e) {
    e.preventDefault();
    const pw = $('login-password').value;
    const errEl = $('login-error');
    errEl.textContent = '';
    let res;
    try {
        res = await fetch('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password: pw })
        });
    } catch (_) {
        errEl.textContent = 'Network error — could not reach the server.';
        return;
    }
    if (res.status === 204 || res.status === 200) {
        $('login-password').value = '';
        toast('Unlocked.');
        await refreshState();
    } else if (res.status === 401) {
        errEl.textContent = 'Wrong password.';
    } else {
        errEl.textContent = 'Login failed (HTTP ' + res.status + ').';
    }
}

async function activateKill() {
    if (!confirm('Activate the kill switch? Chat will stop (server returns 423). This cannot be undone from this UI.')) return;
    const res = await api('/api/kill', {}, 'POST');
    if (!res || res.ok === false) {
        toast('Kill switch failed: ' + ((res && res.error) || 'server error'));
        return;
    }
    toast('Kill switch ACTIVE — chat is stopped.');
    await refreshState();
}

function renderHealthTable(health) {
    const box = $('health-table');
    if (!health.providers || !health.providers.length) {
        box.innerHTML = '<p class="muted">Health check returned no providers.</p>';
        return;
    }
    box.innerHTML = '<table class="health-grid"><thead><tr><th>Provider</th><th>Configured</th><th>Status</th><th>Latency</th><th>Note</th></tr></thead><tbody>' +
        health.providers.map((p) =>
            `<tr><td>${esc(p.provider)}</td><td>${p.configured ? 'Yes' : 'No'}</td>` +
            `<td>${esc(p.status)}</td><td>${p.latency_ms == null ? '—' : p.latency_ms + ' ms'}</td>` +
            `<td>${esc(p.uptime || p.error_rate || '—')}</td></tr>`
        ).join('') + '</tbody></table>';
}

async function saveOllamaSettings() {
    const status = $('ollama-save-status');
    const body = {};
    const base = $('ollama-base-url').value.trim();
    const qwenUrl = $('qwen-api-url').value.trim();
    body.ollama_base_url = base;
    body.qwen_api_url = qwenUrl;
    const res = await api('/api/settings', body, 'POST');
    if (!res || res.ok === false) {
        if (status) status.textContent = 'Save failed: ' + ((res && res.error) || 'server error');
        toast('Ollama settings save failed');
        return;
    }
    if (status) status.textContent = 'Saved. Ollama base URL and Qwen API URL are now in effect.';
    await refreshState();
}

async function saveQwenModelSetting() {
    const status = $('qwen-model-status');
    const model = $('qwen-model-setting').value;
    const res = await api('/api/model', { model: 'qwen', model_name: model }, 'POST');
    if (!res || res.ok === false) {
        if (status) status.textContent = 'Failed: ' + ((res && res.error) || 'server error');
        return;
    }
    if (status) status.textContent = 'Qwen model set to ' + model + ' (local Ollama route).';
    await refreshState();
}

/* ---------- voice chat: mic input + spoken replies ---------- */

let recog = null;
let listening = false;

function speechRecognitionCtor() {
    return window.SpeechRecognition || window.webkitSpeechRecognition || null;
}

function initMic() {
    const btn = $('mic-btn');
    if (!btn) return;
    const Ctor = speechRecognitionCtor();
    if (!Ctor) {
        btn.disabled = true;
        btn.title = 'Speech recognition is not supported in this browser — type your message instead.';
        btn.setAttribute('aria-disabled', 'true');
        return;
    }
    if (!window.isSecureContext) {
        btn.disabled = true;
        btn.title = 'Speech recognition needs a secure page (HTTPS) — type your message instead.';
        btn.setAttribute('aria-disabled', 'true');
        return;
    }
    btn.disabled = false;
    btn.title = 'Speak your message';
}

function toggleMic() {
    const Ctor = speechRecognitionCtor();
    if (!Ctor || !window.isSecureContext) {
        toast('Speech recognition is not available here — type your message instead.');
        return;
    }
    if (listening) {
        try { recog.stop(); } catch (_) {}
        return;
    }
    recog = new Ctor();
    recog.lang = 'en-US';
    recog.interimResults = true;
    recog.continuous = false;
    let finalText = '';
    recog.onresult = (e) => {
        let interim = '';
        for (let i = e.resultIndex; i < e.results.length; i++) {
            const r = e.results[i];
            if (r.isFinal) finalText += r[0].transcript;
            else interim += r[0].transcript;
        }
        $('user-input').value = (finalText + interim).trim();
    };
    recog.onerror = (e) => {
        listening = false;
        $('mic-btn').classList.remove('listening');
        toast('Microphone failed: ' + (e.error || 'unknown error') + ' — type your message instead.');
    };
    recog.onend = () => {
        listening = false;
        $('mic-btn').classList.remove('listening');
        const input = $('user-input');
        if (finalText.trim()) {
            input.value = finalText.trim();
            sendMessage(); // transcribed speech is sent as a chat message
        }
    };
    try {
        recog.start();
        listening = true;
        $('mic-btn').classList.add('listening');
        toast('Listening… speak now.');
    } catch (err) {
        listening = false;
        toast('Could not start the microphone: ' + err.message);
    }
}

async function refreshHealth() {
    const box = $('health-table');
    box.innerHTML = '<p class="muted">Checking…</p>';
    const res = await api('/api/health', {}, 'POST');
    if (!res || res.ok === false || !res.health) {
        box.innerHTML = '<p class="muted">Health check unavailable: ' + esc((res && res.error) || 'server error') + '</p>';
        return;
    }
    renderHealthTable(res.health);
    await updateStatus();
}

/* ---------- command palette ---------- */

function paletteActions() {
    const actions = [
        { label: 'New session', hint: 'Create a chat session', run: () => newSession() },
        { label: 'Clear chat view', hint: 'Empty the message pane', run: () => clearChat() },
        { label: 'Open settings', hint: 'Login, kill switch, health', run: () => openSettings() },
        { label: 'Refresh health', hint: 'Re-check every provider', run: () => { openSettings(); refreshHealth(); } },
        { label: 'Show skills / tools', hint: 'Jump to the skills panel', run: () => toggleSkills() },
        { label: 'Copy forge code', hint: 'Copy the code in The Forge', run: () => copyForge() },
        { label: 'Toggle voice replies', hint: 'Read replies aloud on/off', run: () => { setSpeak(!$('speak-toggle').checked); } },
    ];
    if (state) {
        state.sessions.forEach((s) => actions.push({
            label: 'Resume: ' + s.title, hint: 'Session · ' + s.model,
            run: () => resumeSession(s.id)
        }));
        state.models.forEach((m) => actions.push({
            label: 'Switch model: ' + m.name, hint: m.configured ? 'Configured' : 'Key needed',
            run: () => changeModel(m.id)
        }));
        state.tools.forEach((t) => actions.push({
            label: (t.enabled ? 'Disable tool: ' : 'Enable tool: ') + t.name,
            hint: t.status || 'Registered, not executable',
            run: () => toggleTool(t.id, !t.enabled, { checked: t.enabled })
        }));
    }
    return actions;
}

function togglePalette() {
    const p = $('command-palette');
    const opening = p.style.display === 'none';
    p.style.display = opening ? 'flex' : 'none';
    if (opening) {
        paletteItems = paletteActions();
        paletteSelected = 0;
        $('palette-search').value = '';
        filterPalette();
        $('palette-search').focus();
    }
}

function filterPalette() {
    const q = $('palette-search').value.trim().toLowerCase();
    const items = paletteItems.filter((it) =>
        !q || it.label.toLowerCase().includes(q) || (it.hint || '').toLowerCase().includes(q));
    paletteSelected = Math.max(0, Math.min(paletteSelected, items.length - 1));
    const box = $('palette-results');
    if (!items.length) {
        box.innerHTML = '<div class="palette-item">No matching actions.</div>';
        return;
    }
    box.innerHTML = items.map((it, i) =>
        `<div class="palette-item ${i === paletteSelected ? 'selected' : ''}" data-idx="${i}" onclick="runPaletteItem(${i})">` +
        `<b>${esc(it.label)}</b>${it.hint ? `<small>${esc(it.hint)}</small>` : ''}</div>`
    ).join('');
    box._items = items;
}

function runPaletteItem(i) {
    const items = $('palette-results')._items || [];
    const item = items[i];
    if (!item) return;
    $('command-palette').style.display = 'none';
    item.run();
}

function paletteKey(e) {
    const items = $('palette-results')._items || [];
    if (e.key === 'ArrowDown') {
        e.preventDefault();
        paletteSelected = Math.min(paletteSelected + 1, items.length - 1);
        filterPalette();
    } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        paletteSelected = Math.max(paletteSelected - 1, 0);
        filterPalette();
    } else if (e.key === 'Enter') {
        e.preventDefault();
        runPaletteItem(paletteSelected);
    } else if (e.key === 'Escape') {
        $('command-palette').style.display = 'none';
    }
}

/* ---------- forge ---------- */

function copyForge() {
    const code = document.getElementById('forge-code').textContent;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(code).then(
            () => toast('Copied to clipboard.'),
            () => toast('Copy failed — select the code manually.'));
    } else {
        const ta = document.createElement('textarea');
        ta.value = code;
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand('copy'); toast('Copied to clipboard.'); }
        catch (_) { toast('Copy failed — select the code manually.'); }
        ta.remove();
    }
}
// NOTE: applyForge() was removed on purpose. It used to be an alert() mock and
// the backend has no /api/apply endpoint, so the Apply button is disabled
// with an honest note instead of a fake action.

/* ---------- voice ---------- */

function setSpeak(on) {
    $('speak-toggle').checked = on;
    $('speak-toggle-settings').checked = on;
    localStorage.setItem('vc_speak', on ? '1' : '0');
    if (!on && 'speechSynthesis' in window) speechSynthesis.cancel();
}

function initVoice() {
    const saved = localStorage.getItem('vc_speak');
    const on = saved === null ? true : saved === '1'; // default on, like the Nov 1 backup
    $('speak-toggle').checked = on;
    $('speak-toggle-settings').checked = on;
    $('speak-toggle').addEventListener('change', (e) => setSpeak(e.target.checked));
    $('speak-toggle-settings').addEventListener('change', (e) => setSpeak(e.target.checked));
    const voiceStatus = $('voice-status');
    if (!('speechSynthesis' in window)) {
        document.querySelectorAll('.voice-toggle').forEach((el) => {
            el.title = 'Voice output is not supported in this browser.';
        });
        if (voiceStatus) voiceStatus.textContent = 'Voice output is not supported in this browser — replies will show as text only.';
    } else if (voiceStatus) {
        voiceStatus.textContent = 'Voice output ready — replies are read aloud when the Voice toggle is on.';
    }
    initMic();
}

/* ---------- mobile drawers (PR #11 pattern, kept) ---------- */

function syncBackdrop() {
    const anyOpen = document.getElementById('mind-panel').classList.contains('open')
        || document.getElementById('forge-panel').classList.contains('open');
    document.getElementById('panel-backdrop').style.display = (anyOpen && window.innerWidth <= 900) ? 'block' : 'none';
}

function togglePanel(which) {
    const mind = document.getElementById('mind-panel');
    const forge = document.getElementById('forge-panel');
    if (which === 'mind') {
        mind.classList.toggle('open');
        forge.classList.remove('open');
    } else {
        forge.classList.toggle('open');
        mind.classList.remove('open');
    }
    syncBackdrop();
}

function closeMind() {
    document.getElementById('mind-panel').classList.remove('open');
    syncBackdrop();
}

function closeForge() {
    document.getElementById('forge-panel').classList.remove('open');
    syncBackdrop();
}

function closePanels() {
    document.getElementById('mind-panel').classList.remove('open');
    document.getElementById('forge-panel').classList.remove('open');
    syncBackdrop();
}

// Close panels when tapping outside on mobile
document.addEventListener('click', (e) => {
    if (window.innerWidth > 900) return;
    const mind = document.getElementById('mind-panel');
    const forge = document.getElementById('forge-panel');
    if (!e.target.closest('.mind-panel') && !e.target.closest('.forge-panel') && !e.target.closest('.mobile-bar')) {
        mind.classList.remove('open');
        forge.classList.remove('open');
        syncBackdrop();
    }
});

/* ---------- global keys & init ---------- */

window.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        togglePalette();
    } else if (e.key === 'Escape') {
        if ($('command-palette').style.display !== 'none') $('command-palette').style.display = 'none';
        else if ($('settings-modal').style.display !== 'none') closeSettings();
    }
});

document.addEventListener('DOMContentLoaded', () => {
    $('palette-search').addEventListener('keydown', paletteKey);
    $('settings-modal').addEventListener('click', (e) => {
        if (e.target === $('settings-modal')) closeSettings();
    });
});

async function init() {
    initVoice();
    startApprovalPolling();
    await refreshState();
    await updateStatus();
    // Unauthenticated minimal state ({auth} only): the login screen is
    // the whole UI. Nothing below may assume full state — state.sessions
    // is undefined here, and a stored session id from an earlier login
    // would otherwise crash on state.sessions.some().
    if (!state || !state.sessions) return;
    if (currentSessionId && !state.sessions.some((s) => s.id === currentSessionId)) {
        setCurrentSession(null); // stored session no longer exists server-side
    }
    renderSessions();
}

init();
