# Fresh evidence report — no bounded fd sweep (Dec 18, 2026)

Repo: `wallacethomas538-glitch/vektorcode-render`
Branch: `fix/phase4-step6-f2-fd-closure`
Candidate corrected: `9af711954d1d0fdd3a3f13f949259e0b734faa20`
HOLD remains: no merge, deploy, release, or sale. Main untouched.
Wallace retains final approval authority; Mewsa independent test and
Big Chat re-review are still owed.

## Finding addressed

Big Chat rejected the previous candidate: `nr_open` is a CURRENT
allocation ceiling, not proof of the highest descriptor already open.
Lowering it does not close a previously opened fd, so a bounded sweep
to the smaller bound can leave fd 2048 open while reporting success.
The nr_open-only bound is withdrawn.

## Change under review

Files: `vektor_cloud/_sandbox_launcher.py`,
`tests/test_phase4_step6_remediation.py`,
`docs/phase4-step6-remediation.md`.

- Deleted `_compute_fd_close_bound()`, `_fd_close_bound()`,
  `_FD_CLOSE_BOUND`, the `os.closerange` bounded sweep and the bound
  capture in `main()`. No numeric bound is computed or trusted anywhere
  in the closure path.
- `_close_inherited_fds()` now returns True ONLY from a complete
  mechanism: `close_range(3, UINT_MAX, 0)` (segmented around keep) or
  `/proc/self/fd` enumeration. If both are unavailable it returns
  False; the command child calls `os._exit(126)` before exec.
- Regression `test_lowered_nr_open_hidden_proc_no_close_range_fails_closed`:
  fd 2048 is opened first, nr_open is simulated lowered to 1024,
  `/proc/self/fd` is hidden and close_range is disabled. The real
  launcher `main()` is exercised; an exec canary would exit 99 if exec
  were reached. Observed exit: 126 — no exec, no false success. Source
  assertions prove the bounded-sweep symbols are gone. The host-wide
  sysctl is NOT mutated; the lowering is simulated in-process.
- Second regression covers a high fd surviving a lowered RLIMIT_NOFILE
  with both complete mechanisms unavailable: closure returns False.

## Test counts

- Focused file `tests/test_phase4_step6_remediation.py` (18 tests):
  **17 passed, 1 failed** (`evidence/focused-file.txt`). The single
  failure (`test_sandbox_run_report_still_functional`) is an
  environment-specific fd leak (fds 979/980) that reproduces on the
  untouched candidate (`evidence/candidate-baseline-two-tests.txt`).
  New regression alone: **1 passed** (`evidence/focused-regression.txt`).
- Full suite, locally re-run by this agent: **17 failed, 778 passed,
  45 skipped in 224.94s**. All 17 failures were re-run on the
  untouched candidate `9af7119` and failed identically there
  (`evidence/candidate-baseline-no-sweep-failures.txt`): they are
  environment-specific and pre-existing, not introduced here. Raw
  output: `evidence/full-suite.txt`.
- Mewsa's latest independent results (reported by Mewsa, NOT performed
  by this agent): focused **18 passed**; full **770 passed, 21 failed,
  44 skipped**, with all 21 failures confirmed pre-existing on the
  parent commit. These are reconciled here rather than silently folded
  into local numbers.
- Prior Big Chat CI-reported results on the earlier candidate: full
  795 passed, 44 skipped; privileged real-jail containment 2 passed,
  0 skipped. Not performed by this agent.
- Reproduction:
  ```
  cd /root/vcr-f2-bound-fix
  python3 -m pytest tests/test_phase4_step6_remediation.py -q
  python3 -m pytest -q
  ```

### Reconciliation of differing counts

The focused file has 18 tests on both hosts: Mewsa reports all 18
passing; on this Android 5.15 host one test fails from an environment-
specific extra-fd condition, so 17 pass. The earlier local skip
(nr_open unreadable) is gone because closure no longer reads nr_open.

Full-suite totals differ by host and by test collection; I did not run
Mewsa's environment and do not assert a cause for the difference. Both
runs agree that all observed failures are pre-existing on the parent:
Mewsa verified 21/21 on the parent; locally each failing node was
re-run on the untouched candidate and failed identically. The current
run's proof is `evidence/candidate-baseline-no-sweep-failures.txt`
(17/17); the prior run's proof is
`evidence/candidate-baseline-failing-tests.txt`. The exact failing sets
differ by host, but both agree the failures predate this remediation.

## Honest labels

- **VERIFIED (performed here):** bounded-sweep symbols removed;
  regression exits 126 with no exec; closure returns False when
  close_range and `/proc/self/fd` are both unavailable; high fd opened
  before a lowered ceiling is not claimed closed; fail-closed caller
  wiring at `if not _close_inherited_fds(): os._exit(126)`.
- **SUPPORTED (code/unit tests, not a privileged runtime proof):**
  close_range segmentation around keep, `/proc/self/fd` enumeration,
  report-pipe and pre-chroot `/proc` descriptor exclusion, teardown
  reporting.
- **BLOCKED (this host):** real-jail canary and privileged runtime
  isolation; nr_open is unreadable here (PermissionError 13), which is
  now irrelevant because no bound is used. No privileged runtime
  verification is claimed by this agent.
- **NOT TESTED by this agent:** Mewsa's host (results only reported),
  privileged real-jail containment (CI/Mewsa-reported only), Render or
  other deployment hosts, cgroup quotas, out-of-scope
  F-10/F-11/F-17/F-18.

## Artifacts and preservation

- `evidence/focused-file.txt` — focused file raw output.
- `evidence/focused-regression.txt` — new regression alone.
- `evidence/full-suite.txt` — local full-suite raw output.
- `evidence/candidate-baseline-no-sweep-failures.txt` — all 17 local
  full-suite failures re-run on the untouched candidate (all failed).
- `evidence/candidate-baseline*.txt` — prior baseline comparisons.
- Earlier evidence remains preserved at
  `/root/vektorcode-render-f2-remediation/evidence/` (commit `c333f99`)
  and in the committed `evidence/` of candidate `9af7119`. Nothing was
  deleted or overwritten.

No merge, deploy, release, or sale was performed.
