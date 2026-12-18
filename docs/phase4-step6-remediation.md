# VektorBots Phase 4 — Step 6 remediation (Dec 18, 2026)

Base: main 46083ba. Branch: fix/phase4-step6-remediation.
HOLD remains: no merge, deploy, release, or sale from this branch.
Wallace final authority; Big Chat review + Mewsa independent test owed.

## Fixed in code
- F-1: PID + IPC + UTS namespaces added to mount/net unshare (command
  is PID 1 in its namespace; host pids unsignalable), seccomp denylist
  (kill/ptrace/keyctl/bpf/io_uring/mount/module/time/clone3...),
  optional dedicated-UID drop via VEKTORCODE_SANDBOX_UID/_GID.
- F-2: command child sweeps all inherited fds > stderr before exec;
  supervisor report pipe and /proc descriptor never reach it.
- F-3: bounded streaming output (64 KiB retained/stream, tree killed
  past 1 MiB total spew); parent RAM not proportional to output.
- F-4: environment allowlist (PATH/LANG/TERM/TZ/...), deny by
  default; canary leak check is allowlist-based.
- F-6: mountinfo parser fail-closed on any malformed line;
  \040/\011/\012/\134 unescaping.
- F-14: guarded_urlopen validates every redirect hop (app provider
  paths, Meta OAuth named host, Supabase configured host,
  free_cascade), strips Authorization cross-host, refuses loopback
  and scheme downgrades. No host added to the egress allowlist.
- F-15: secret guard denies app DB (.db/.sqlite), .envrc, id_ecdsa,
  .p12/.pfx, .npmrc, token.json, secrets/ dir, wallet.dat, .sql,
  .git-credentials, .kdbx/.keystore/.jks; resolve error fails closed.
- F-19: RLIMIT_NPROC (<=512) + RLIMIT_NOFILE 256, all rlimits
  fail-closed, aggregate tree process-count cap 128 in watchdog.
- F-21a: probe exceptions return unavailable in-module.

## Not faked / remaining
- Path A (Render): shell stays disabled fail-closed — unprivileged
  unshare refuses at staging. That is the supported Render posture.
- Path B (privileged Linux host): code now establishes the stronger
  boundary, but runtime proof on a privileged host is NOT TESTED
  here (VM unprivileged, real-jail tests skip/BLOCKED). Dedicated
  UID drop needs the host to provision the user and workspace
  ownership; unset UID = server UID + PID ns + seccomp.
- Cgroup aggregate memory/disk quota: not implemented (watchdog +
  rlimits + process cap are the bounds).
- F-10/F-11 (shared principal, audit forgery), F-17/F-18 (ClamAV
  hermeticity, CI sudo coverage): outside this fix scope, still owed.

## Big Chat conditional rejection — authoritative fd bound (Dec 18, 2026)

Branch: `fix/phase4-step6-f2-fd-closure`, candidate
`1624c79dfc4a970a6afb2f25c4e2fe9ebd451d81`. HOLD unchanged: no merge,
deploy, release, or sale. Main untouched; prior evidence preserved.

- `_compute_fd_close_bound()` now uses ONLY `/proc/sys/fs/nr_open`.
  Unreadable/missing/unparseable nr_open returns `None`, which makes
  fd closure return `False` and the command child exit 126 without
  exec. `RLIMIT_NOFILE` and `SC_OPEN_MAX` were removed as bounds: a
  process can open a high-numbered descriptor and then lower its limit,
  so those values can underestimate what must be closed.
- Regression: fd 2048 opened before lowering NOFILE to 1024, nr_open
  hidden, other complete mechanisms forced unavailable — closure must
  report `False`, never success.
- Labels: VERIFIED locally for the bound/fail-closed unit paths;
  SUPPORTED by code inspection for launcher wiring; the CI-reported
  full suite (795 passed, 44 skipped) and privileged real-jail result
  (2 passed, 0 skipped) were reported by Big Chat, NOT performed by
  this agent; privileged runtime verification is therefore NOT claimed
  here. Mewsa independent test and Big Chat re-review are still owed.

## Big Chat conditional rejection — no bounded sweep (Dec 18, 2026)

Candidate `9af711954d1d0fdd3a3f13f949259e0b734faa20` was rejected:
`nr_open` is a CURRENT allocation ceiling, not proof of the highest
descriptor already open. Lowering it does not close a previously opened
fd, so a sweep to the smaller bound can leave fd 2048 open and still
report success. The nr_open-only bound above is therefore withdrawn.

- Removed entirely: `_compute_fd_close_bound()`, `_fd_close_bound()`,
  `_FD_CLOSE_BOUND`, the `os.closerange` bounded sweep, and the bound
  capture in `main()`. No numeric bound is computed or trusted.
- `_close_inherited_fds()` now returns success ONLY from a complete
  mechanism: `close_range(3, UINT_MAX, 0)` (segmented around keep), or
  `/proc/self/fd` enumeration. If both are unavailable it returns
  `False` and the command child exits 126 without exec.
- Regression: fd 2048 opened first, nr_open simulated lowered to 1024,
  `/proc/self/fd` hidden, close_range disabled — the launcher exits 126
  and never reaches exec (canary exit 99), proving the descriptor
  cannot survive into the command and no false success is claimed.
  Source assertions prove the bounded sweep is gone.
- Mewsa's latest independent results are reconciled in
  `evidence/NO-BOUNDED-SWEEP-REVIEW.md`: focused 18 passed; full 770
  passed, 21 failed, 44 skipped, all 21 pre-existing on the parent —
  labeled Mewsa-reported, NOT performed by this agent.
