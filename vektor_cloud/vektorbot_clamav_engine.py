"""ClamAV engine adapter for the VektorBots antivirus.

Wires the real ClamAV scanner (clamscan) into the antivirus module when it
is installed on the host. Honest by design:

- If clamscan is not on PATH, scan() returns a "staged" result and the
  caller falls back to the builtin hash+heuristic scan. A scan is NEVER
  faked — absent engine, absent scan.
- Signature updates come from freshclam, ClamAV's own updater. This module
  never runs freshclam and never auto-updates anything.
- Findings map to the same shape as the builtin scan, so quarantine and
  reporting work unchanged: quarantine still moves files aside and never
  deletes.

Scope: local filesystem only. clamscan runs as a subprocess against explicit
file arguments the caller validated — never a bare directory, so it cannot
recurse into files the caller excluded. No network calls from this module, ever.
Install: `sudo apt install clamav` then `sudo freshclam`.
"""
import errno
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .vektorbot_antivirus import (
    has_multiple_hard_links, is_secret_scan_path, open_verified,
    sha256_of_fd)

# Seconds allowed per clamscan run before we call it stuck and stage it.
CLAMSCAN_TIMEOUT = 300

# Files handed to one clamscan invocation. Explicit file arguments (not a
# recursive directory) keep the scan scope exact; batching bounds argv.
_CLAMSCAN_BATCH = 200

# clamscan prints "<path>: <SignatureName> FOUND" for infected files.
_FOUND_RE = re.compile(r"^(?P<path>.+?): (?P<sig>.+?) FOUND$")


# --- Sealed-memfd staging (round 2.5, Big Chat P1) -------------------------
#
# A sealed memfd is the immutable staging mechanism: once sealed with
# F_SEAL_WRITE/SHRINK/GROW/SEAL, the anonymous file cannot be written to
# by ANY process — not the creator, and not a same-UID scanner subprocess
# holding the path — so the bytes clamscan examines cannot be modified
# in place, whatever the metadata says. memfd_create is Linux-only and
# needs the raw syscall (no stdlib binding); the syscall number is
# architecture-dependent. When memfd is unavailable the engine falls
# back to a private file copy (detection only, see _stage_file).
_MEMFD_CREATE_NR = {
    "x86_64": 319,
    "aarch64": 279,
    "armv7l": 385,
    "armv6l": 385,
    "i386": 356,
    "i686": 356,
}
_MFD_ALLOW_SEALING = 0x0002
_F_ADD_SEALS = 1033
_F_SEAL_SEAL = 0x0001
_F_SEAL_SHRINK = 0x0002
_F_SEAL_GROW = 0x0004
_F_SEAL_WRITE = 0x0008


class MemfdUnavailableError(OSError):
    """Raised only when a sealed memfd cannot exist on this platform:
    not Linux, unknown architecture, or the memfd_create syscall
    itself failed. It is a documented CAPABILITY-unavailable
    condition — the only memfd failure that permits the detection-only
    file-copy fallback (round 2.6, Big Chat follow-up P2). Any other
    staging failure (write, seal, fstat, digest) is an unexpected
    security/integrity initialization failure and must fail closed
    with no fallback. It subclasses OSError so existing except
    OSError handlers still catch it; callers that must distinguish
    the two catch this class first."""


def _memfd_create(name):
    """Create an anonymous memfd (Linux only). Raises
    MemfdUnavailableError ONLY when the platform genuinely cannot
    provide one: non-Linux OS (round 2.6, Big Chat P2 — the raw Linux
    syscall number is not portable, and x86_64 also occurs on Intel
    macOS), unknown architecture, or a failed syscall with ENOSYS
    (the kernel does not implement memfd_create).
    Any other syscall failure raises the original OSError: EMFILE /
    ENFILE (descriptor exhaustion) and ENOMEM (memory exhaustion)
    are resource failures, and EINVAL / EINTR / EPERM are unexpected
    operational failures — none of them proves the capability is
    unavailable, so none of them may authorize the weaker
    detection-only fallback. The caller fails closed on those
    (round 2.7, Big Chat P1)."""
    import ctypes
    if sys.platform != "linux":
        raise MemfdUnavailableError(
            f"memfd unavailable: not Linux (sys.platform={sys.platform!r})")
    nr = _MEMFD_CREATE_NR.get(platform.machine())
    if nr is None:
        raise MemfdUnavailableError(
            f"memfd unavailable: unknown architecture {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(nr, name.encode("utf-8"), _MFD_ALLOW_SEALING)
    if fd < 0:
        err = ctypes.get_errno()
        if err == errno.ENOSYS:
            raise MemfdUnavailableError(err, os.strerror(err))
        raise OSError(err, os.strerror(err))
    return fd


def _seal_memfd(fd):
    """Seal a memfd against all writes, truncation, and further seals.
    After this call the memfd is immutable."""
    import fcntl
    fcntl.fcntl(fd, _F_ADD_SEALS,
                _F_SEAL_SEAL | _F_SEAL_SHRINK | _F_SEAL_GROW | _F_SEAL_WRITE)


def _write_all(fd, data):
    """Write every byte (os.write may write partially)."""
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def _stage_memfd(orig, vfd):
    """Stage verified bytes in a sealed memfd. Returns a record.
    Raises MemfdUnavailableError only when _memfd_create cannot
    provide a memfd (capability-unavailable — the caller may fall
    back). Raises plain OSError for any other initialization failure
    (write, seal, fstat, digest) — those are unexpected
    security/integrity failures and the caller must fail closed
    with no fallback (round 2.6, Big Chat follow-up P2).
    Never closes vfd (the caller owns it). Closes the memfd on every
    failed initialization path (round 2.5 P2).

    The memfd descriptor is deliberately set NON-inheritable in the
    parent (round 2.6, Big Chat P2): the raw syscall returns a
    descriptor WITHOUT close-on-exec, so merely removing the old
    set_inheritable(True) call is not enough — it must be set False
    explicitly. subprocess.run() receives it through pass_fds, which
    exposes it to the intended scanner child only — unrelated child
    processes never inherit it."""
    mfd = _memfd_create(f"clamav-stage-{Path(orig).name}")
    try:
        os.set_inheritable(mfd, False)
        os.lseek(vfd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(vfd, 65536)
            if not chunk:
                break
            _write_all(mfd, chunk)
        _seal_memfd(mfd)
        rst = os.fstat(mfd)
        os.lseek(mfd, 0, os.SEEK_SET)
        pre_digest = sha256_of_fd(mfd)
    except OSError:
        try:
            os.close(mfd)
        except OSError:
            pass
        raise
    return {
        "orig": str(orig), "argv_path": f"/dev/fd/{mfd}", "fd": mfd,
        "dev": rst.st_dev, "ino": rst.st_ino,
        "size": rst.st_size, "mtime_ns": rst.st_mtime_ns,
        "pre_digest": pre_digest, "backend": "memfd",
    }


def _stage_file(orig, vfd, stage_dir, index):
    """Fall back to a private file copy. Returns a record or raises
    OSError. Never closes vfd. The record descriptor is closed on
    every failed initialization path (round 2.5 P2: the os.open /
    os.fstat leak Big Chat flagged).

    Honest scope: this path is DETECTION only, not protection. The
    round 2.4 identity checks (device/inode/size/mtime) plus the
    pre/post content digest catch a same-UID writer that modifies the
    copy — even one that preserves the size and restores the mtime —
    but a writer that modifies the copy, lets clamscan flag it, and
    restores the original bytes before the post-scan hash cannot be
    caught by any after-the-fact check. Only the sealed memfd is
    genuine protection."""
    staged = stage_dir / f"{index}_{Path(orig).name}"
    with open(staged, "wb") as out:
        os.lseek(vfd, 0, os.SEEK_SET)
        while True:
            chunk = os.read(vfd, 65536)
            if not chunk:
                break
            out.write(chunk)
    os.chmod(staged, 0o600)
    rfd = os.open(staged, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        rst = os.fstat(rfd)
        os.lseek(rfd, 0, os.SEEK_SET)
        pre_digest = sha256_of_fd(rfd)
    except OSError:
        try:
            os.close(rfd)
        except OSError:
            pass
        raise
    return {
        "orig": str(orig), "argv_path": str(staged), "fd": rfd,
        "dev": rst.st_dev, "ino": rst.st_ino,
        "size": rst.st_size, "mtime_ns": rst.st_mtime_ns,
        "pre_digest": pre_digest, "backend": "file",
    }


class ClamAVEngine:
    """Adapter around the clamscan CLI."""

    def __init__(self, binary=None, timeout=CLAMSCAN_TIMEOUT):
        self.binary = binary or shutil.which("clamscan")
        self.timeout = timeout

    def available(self):
        """True only when the binary exists and is executable."""
        return (bool(self.binary)
                and os.path.isfile(self.binary)
                and os.access(self.binary, os.X_OK))

    def scan(self, target):
        """Scan target: a single file, or a directory's non-secret files.

        Secret-bearing files are never handed to clamscan and never
        hashed (round 2.1). Files with multiple hard links are never
        handed over either (round 2.2): a hard-link alias can expose a
        secret file under a harmless name. A directory is enumerated
        first and only its non-secret, single-link files are passed as
        explicit arguments — clamscan never receives the directory
        itself, so it cannot recurse into secret files on its own. Any
        FOUND line naming a secret-bearing or multi-link path is dropped
        without hashing (defense in depth).

        Round 2.3 (Big Chat P1): clamscan never receives an original
        path at all. Each file is opened once with open_verified, its
        verified bytes are staged, and clamscan is handed only the
        staged copy — so a path swap between validation and the
        external scan cannot substitute another file's contents.
        FOUND lines are mapped back through the staging map; a line
        naming a path outside the map (a lying line) is dropped
        without hashing, and the digest is taken from the staged copy.

        Round 2.6 (Big Chat P1 + follow-up P2): the detection-only
        fallback is permitted ONLY when the memfd is genuinely
        unavailable on this platform (MemfdUnavailableError: not
        Linux, unknown architecture, failed memfd_create syscall).
        Any other staging initialization failure (write, seal,
        fstat, digest — in either backend) fails closed: the file is
        skipped, no fallback is attempted, and the whole scan is
        reported staged/incomplete with no findings claimed. The
        completed result also carries an "integrity" field
        ("sealed-memfd" or "detection-only") so callers never have
        to parse the reason string to learn which guarantee held.

        Returns {"engine": "clamav", "staged": bool, "reason": str|None,
        "integrity": "sealed-memfd"|"detection-only"|absent,
        "findings": [...]}. Never raises on scan problems — problems become
        staged results, never fabricated findings.
        """
        target = Path(target)
        if not self.available():
            return {"engine": "clamav", "staged": True,
                    "reason": ("staged: clamscan not installed; install ClamAV "
                               "(e.g. `sudo apt install clamav`) and update "
                               "signatures with freshclam"),
                    "findings": []}
        if target.is_file():
            if is_secret_scan_path(target):
                # Defense in depth: a secret-bearing file is never handed
                # to clamscan, even when named directly.
                return {"engine": "clamav", "staged": True,
                        "reason": "staged: secret-bearing file; scanning refused",
                        "findings": []}
            try:
                multi_link = has_multiple_hard_links(target)
            except OSError:
                return {"engine": "clamav", "staged": True,
                        "reason": ("staged: cannot determine link count; "
                                   "scanning refused (could alias a secret file)"),
                        "findings": []}
            if multi_link:
                return {"engine": "clamav", "staged": True,
                        "reason": ("staged: file has multiple hard links; "
                                   "scanning refused (could alias a secret file)"),
                        "findings": []}
            files = [target]
        elif target.is_dir():
            files = []
            for p in sorted(target.rglob("*")):
                if not p.is_file() or p.is_symlink():
                    continue
                if is_secret_scan_path(p):
                    continue
                try:
                    multi_link = has_multiple_hard_links(p)
                except OSError:
                    # Link count unknown: fail closed, exclude the file.
                    continue
                if multi_link:
                    continue
                files.append(p)
        else:
            return {"engine": "clamav", "staged": True,
                    "reason": f"staged: scan target does not exist: {target}",
                    "findings": []}
        if not files:
            return {"engine": "clamav", "staged": False,
                    "reason": ("no scannable files under target "
                               "(secret-bearing and multi-link files excluded)"),
                    "findings": []}
        # Round 2.3 (P1): stage verified bytes and hand clamscan only
        # the staged copies — never an original path, which could be
        # swapped between validation and the scan.
        # Round 2.5 (P1): staging is a SEALED memfd when the platform
        # supports it. A sealed memfd is immutable — not even the
        # creator, and not a same-UID scanner subprocess holding the
        # path, can write to it — so the bytes clamscan examines cannot
        # be modified in place, whatever the metadata says. clamscan
        # receives the inherited descriptor as /dev/fd/N. A pre-scan
        # digest (from the sealed descriptor) is compared with a
        # post-scan digest; they must match or the finding is dropped
        # (defense in depth). When memfd is unavailable, staging falls
        # back to a private file copy with the round 2.4 identity
        # checks plus the same pre/post digest comparison — that path
        # is DETECTION only, not protection, and is reported honestly
        # in the result reason.
        stage_dir = Path(tempfile.mkdtemp(prefix="clamav-stage-"))
        os.chmod(stage_dir, 0o700)
        staged_records = {}
        staged_files = []
        fallback_used = False
        staging_init_failed = False
        staging_init_error = None
        try:
            for i, orig in enumerate(files):
                try:
                    fd, _st, _parent_fd = open_verified(orig)
                except (ValueError, OSError):
                    continue  # fail closed: never stage unverified bytes
                try:
                    memfd_unavailable = False
                    try:
                        rec = _stage_memfd(orig, fd)
                    except MemfdUnavailableError:
                        # Genuine capability-unavailable: the documented
                        # detection-only fallback applies.
                        rec = None
                        memfd_unavailable = True
                    except OSError as exc:
                        # Unexpected staging initialization failure
                        # (write, seal, fstat, digest): fail closed —
                        # no fallback for this file. Keep the first
                        # failure so the report can show which errno
                        # caused it (round 2.8, Big Chat: errno
                        # preservation must be verifiable at engine
                        # level, not just in _memfd_create).
                        rec = None
                        staging_init_failed = True
                        if staging_init_error is None:
                            staging_init_error = exc
                    if rec is None and memfd_unavailable:
                        try:
                            rec = _stage_file(orig, fd, stage_dir, i)
                            fallback_used = True
                        except OSError as exc:
                            # The fallback backend itself failed to
                            # initialize: also fail closed.
                            rec = None
                            staging_init_failed = True
                            if staging_init_error is None:
                                staging_init_error = exc
                finally:
                    os.close(fd)
                    os.close(_parent_fd)
                if rec is None:
                    continue
                staged_records[rec["argv_path"]] = rec
                staged_files.append(rec["argv_path"])
            if staging_init_failed:
                # At least one file could not be staged because its
                # staging initialization failed unexpectedly. The scan
                # is incomplete: claim no findings rather than present
                # a partial scan as complete. The errno of the first
                # failure is included so the cause is diagnosable
                # from the report alone.
                detail = ""
                if (staging_init_error is not None
                        and staging_init_error.errno is not None):
                    err_no = staging_init_error.errno
                    detail = (
                        f" (errno {err_no} "
                        f"{errno.errorcode.get(err_no, 'UNKNOWN')}: "
                        f"{staging_init_error.strerror or os.strerror(err_no)})")
                return {"engine": "clamav", "staged": True,
                        "reason": ("staged: staging initialization failed "
                                   f"for at least one file{detail}; scan incomplete "
                                   "— no findings claimed"),
                        "findings": []}
            if not staged_files:
                return {"engine": "clamav", "staged": False,
                        "reason": ("no scannable files under target "
                                   "(secret-bearing and multi-link files excluded)"),
                        "findings": []}
            findings, staged_reason = self._run_clamscan(
                staged_files, staged_records)
        finally:
            for rec in staged_records.values():
                try:
                    os.close(rec["fd"])
                except OSError:
                    pass
            shutil.rmtree(stage_dir, ignore_errors=True)
        if staged_reason is not None:
            return {"engine": "clamav", "staged": True,
                    "reason": staged_reason, "findings": []}
        reason = None
        integrity = "sealed-memfd"
        if fallback_used:
            integrity = "detection-only"
            reason = ("staged via private file copy (detection-only "
                      "integrity: sealed memfd unavailable on this "
                      "platform — see evidence report section 16)")
        return {"engine": "clamav", "staged": False, "reason": reason,
                "integrity": integrity, "findings": findings}

    def _run_clamscan(self, staged_files, staged_records):
        """Run clamscan on staged copies only; map findings back to the
        original paths. A FOUND line naming a path outside the staging
        map is dropped without hashing (lying line). Before a finding
        is reported, the staged path is checked against the identity
        recorded at staging time (same device + inode, same size and
        mtime) — a swapped staged copy is dropped — and the content
        digest taken from the staged descriptor after the scan must
        equal the pre-scan digest recorded at staging time. For a
        sealed memfd the content cannot change; for a file-copy
        fallback the digest comparison is the detection that catches
        an in-place modification even when the attacker preserved the
        size and restored the mtime. A digest mismatch drops the
        finding (fail closed) — modified content can never produce a
        misleading finding or digest.
        Returns (findings, staged_reason): staged_reason is None on a
        completed run, or the reason the run must be reported staged
        (timeout, clamscan error) instead of a clean scan."""
        findings = []
        for start in range(0, len(staged_files), _CLAMSCAN_BATCH):
            batch = staged_files[start:start + _CLAMSCAN_BATCH]
            pass_fds = tuple(
                staged_records[p]["fd"] for p in batch
                if staged_records[p]["backend"] == "memfd")
            try:
                proc = subprocess.run(
                    [self.binary, "--no-summary", *batch],
                    capture_output=True, text=True, timeout=self.timeout,
                    pass_fds=pass_fds)
            except subprocess.TimeoutExpired:
                return [], (f"staged: clamscan timed out after "
                            f"{self.timeout}s")
            except OSError as e:
                return [], f"staged: could not run clamscan: {e}"
            # clamscan exit codes: 0 = clean, 1 = virus found, 2 = error.
            if proc.returncode not in (0, 1):
                err = (proc.stderr or "").strip()[:200]
                return [], (f"staged: clamscan exited with code "
                            f"{proc.returncode}: {err}")
            for line in (proc.stdout or "").splitlines():
                m = _FOUND_RE.match(line.strip())
                if not m:
                    continue
                staged = m.group("path")
                rec = staged_records.get(staged)
                if rec is None:
                    # Not a file we staged: a lying line. Drop it.
                    continue
                orig = rec["orig"]
                if is_secret_scan_path(orig):
                    # Defense in depth: never report a secret-bearing
                    # original, even if clamscan names its staged copy.
                    continue
                # Round 2.4 (P2): the staged path must still be the
                # file we staged, unmodified — otherwise the digest
                # would describe bytes ClamAV never examined.
                try:
                    pst = os.stat(staged)
                    fst = os.fstat(rec["fd"])
                except OSError:
                    continue
                if (pst.st_dev, pst.st_ino) != (rec["dev"], rec["ino"]):
                    continue  # staged path was replaced
                if (fst.st_size != rec["size"]
                        or fst.st_mtime_ns != rec["mtime_ns"]):
                    continue  # staged copy was modified in place
                sig = m.group("sig")
                # Round 2.5 (P1): the post-scan digest must equal the
                # pre-scan digest recorded at staging time. Metadata
                # can be forged (size preserved, mtime restored); the
                # content digest cannot be forged without restoring
                # the exact original bytes — and for a sealed memfd
                # even that is impossible, since the bytes cannot be
                # written at all.
                try:
                    os.lseek(rec["fd"], 0, os.SEEK_SET)
                    digest = sha256_of_fd(rec["fd"])
                except OSError:
                    continue
                if digest != rec["pre_digest"]:
                    continue  # staged content changed during the scan
                findings.append({
                    "path": orig,
                    "sha256": digest,
                    "engine": "clamav",
                    "reasons": [{
                        "severity": "high",
                        "reason": f"ClamAV signature match: {sig}",
                    }],
                })
        return findings, None
