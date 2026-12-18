# Fresh evidence report — authoritative fd-closure bound (Dec 18, 2026)

Repo: `wallacethomas538-glitch/vektorcode-render`
Branch: `fix/phase4-step6-f2-fd-closure`
Candidate: `1624c79dfc4a970a6afb2f25c4e2fe9ebd451d81`
HOLD remains: no merge, deploy, release, or sale. Main untouched.
Wallace retains final approval authority; Mewsa independent test and
Big Chat re-review still owed.

## Change under review

`vektor_cloud/_sandbox_launcher.py::_compute_fd_close_bound()` now
uses ONLY `/proc/sys/fs/nr_open`. Unreadable, missing or unparseable
nr_open returns `None`; the bounded sweep then returns `False` and
the command child exits 126 without exec. `RLIMIT_NOFILE` and
`SC_OPEN_MAX` were removed as bound sources: a descriptor can be
opened under a higher limit and survive a later lowering, so those
values can underestimate what must be closed.

Regression test added: fd 2048 opened BEFORE lowering RLIMIT_NOFILE
to 1024, nr_open hidden, close_range and /proc/self/fd forced
unavailable — `_close_inherited_fds()` must return `False`, never a
false success. The pre-existing bound-sweep test now skips honestly
when nr_open is unreadable rather than asserting an unavailable bound.

## Test counts

- Focused file `tests/test_phase4_step6_remediation.py`: **16 passed,
  1 skipped, 1 failed** (`evidence/focused-file.txt`). The single
  failure (`test_sandbox_run_report_still_functional`) is
  environment-specific and reproduces identically on the untouched
  candidate commit (`evidence/candidate-baseline-two-tests.txt`).
  The new regression test alone: **1 passed**.
- Full suite, as reported by Big Chat CI on the candidate: **795
  passed, 44 skipped**. Privileged real-jail containment, as reported
  by Big Chat CI: **2 passed, 0 skipped**. These were NOT performed by
  this agent and are not claimed as personal verification.
- Full suite, locally re-run by this agent: **17 failed, 777 passed,
  46 skipped in 214.74s**. All 17 failures were re-run on the
  untouched candidate commit and failed identically
  (`evidence/candidate-baseline-failing-tests.txt`); they are
  environment-specific and pre-existing, not introduced here. Raw
  output: `evidence/full-suite.txt`.
- Reproduction:
  ```
  cd /root/vcr-f2-bound-fix
  python3 -m pytest tests/test_phase4_step6_remediation.py -q
  python3 -m pytest -q
  ```

## Honest labels

- **VERIFIED (performed here):** authoritative-only bound returns
  `None` when nr_open is hidden; closure returns `False` with fd 2048
  + NOFILE 1024; fail-closed caller wiring present; focused regression
  test passes; nr_open is unreadable on this host (PermissionError 13),
  so the bound-sweep path is correctly BLOCKED here.
- **SUPPORTED (code/unit tests, not a privileged runtime proof):**
  complete closure via close_range/procfs/sweep, report-pipe and
  /proc-descriptor exclusion, teardown reporting.
- **BLOCKED (this host):** `/proc/sys/fs/nr_open` unreadable; the
  authoritative bound cannot be computed, so the bounded sweep must
  fail closed. Real jail canary remains environment-dependent here;
  no privileged runtime verification is claimed by this agent.
- **NOT TESTED by this agent:** privileged real-jail containment
  (CI-reported 2/2 only), Render/other deployment hosts, cgroup
  quotas, out-of-scope F-10/F-11/F-17/F-18.

## Artifacts and preservation

- `evidence/focused-file.txt` — focused file raw output.
- `evidence/candidate-baseline-two-tests.txt` — two focused tests on
  the untouched candidate (one pre-existing failure).
- `evidence/candidate-baseline-failing-tests.txt` — all 17 local
  full-suite failures re-run on the untouched candidate.
- `evidence/full-suite.txt` — local full-suite raw output.
- Prior evidence from the earlier F-2 branch remains preserved at
  `/root/vektorcode-render-f2-remediation/evidence/` (commit
  `c333f99`); nothing was deleted or overwritten.

No merge, deploy, release, or sale was performed.
