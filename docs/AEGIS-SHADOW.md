# Aegis Shadow Integration (Dec 25, 2026)
Big Chat CONDITIONAL GO: shadow observation only. Wallace authorized
branch build. Enforcement NO-GO. No merge/deploy without Wallace word.
- Flag: AEGIS_SHADOW_ENABLED=1 enables; OFF by default.
- Hook: bots.dispatch / bots.approve_staged wrappers; production runs
  first unchanged; observation enqueued non-blocking (bounded queue
  256, records ring 512, supervisor timeout 2s).
- Fail-open production / fail-closed monitoring (incomplete records).
- Data minimization: salted hashes + statuses only, no raw task/args/
  secrets/page content. Decision comparison fields separate.
- Approvals read-only (verifier over empty store, cannot mint).
- Identity: server-side bot registry + single tenant "vektorcode" +
  authenticated approver; param claims never trusted.
- network_verified never claimed in shadow (no host resolver).
- Vendored gate: vektor_cloud/aegis_shadow/ from standalone Aegis
  Phase 1 (187/187 verified). Quarantine recommendation only.
- F-2 HOLD and ChatBot #2-#9 untouched, separate workstreams.
Residuals: in-memory records only (no persistence/export yet);
mock supervisor; single-process budgets; tool mapping is coarse
(bot_dispatch) until per-tool events are wired in a later phase.
