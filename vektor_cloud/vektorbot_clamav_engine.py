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
import os
import re
import shutil
import subprocess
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
        verified bytes are copied to a private staging directory the
        scanner owns, and clamscan is handed only the staged copy — so
        a path swap between validation and the external scan cannot
        substitute another file's contents. FOUND lines are mapped back
        to the original path through the staging map; a line naming a
        path outside the map (a lying line) is dropped without hashing,
        and the digest is taken from the staged copy.

        Returns {"engine": "clamav", "staged": bool, "reason": str|None,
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
        # Round 2.3 (P1): stage verified bytes in a private directory
        # and hand clamscan only the staged copies — never an original
        # path, which could be swapped between validation and the scan.
        # Round 2.4 (P2): each staged copy keeps its own open
        # descriptor plus its staging-time identity (device, inode,
        # size, mtime). The reported digest is hashed from that
        # descriptor, and the staged path is checked against the same
        # identity before hashing — so a staged file swapped or
        # modified between the scan and the hash cannot make the
        # digest describe bytes ClamAV never examined.
        stage_dir = Path(tempfile.mkdtemp(prefix="clamav-stage-"))
        os.chmod(stage_dir, 0o700)
        staged_records = {}
        staged_files = []
        try:
            for i, orig in enumerate(files):
                staged = stage_dir / f"{i}_{orig.name}"
                try:
                    fd, _st = open_verified(orig)
                except (ValueError, OSError):
                    continue  # fail closed: never stage unverified bytes
                try:
                    with open(staged, "wb") as out:
                        while True:
                            chunk = os.read(fd, 65536)
                            if not chunk:
                                break
                            out.write(chunk)
                except OSError:
                    continue
                finally:
                    os.close(fd)
                os.chmod(staged, 0o600)
                try:
                    rfd = os.open(staged, os.O_RDONLY | os.O_NOFOLLOW)
                    rst = os.fstat(rfd)
                except OSError:
                    continue
                staged_records[str(staged)] = {
                    "orig": str(orig), "fd": rfd,
                    "dev": rst.st_dev, "ino": rst.st_ino,
                    "size": rst.st_size, "mtime_ns": rst.st_mtime_ns,
                }
                staged_files.append(staged)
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
        return {"engine": "clamav", "staged": False, "reason": None,
                "findings": findings}

    def _run_clamscan(self, staged_files, staged_records):
        """Run clamscan on staged copies only; map findings back to the
        original paths. A FOUND line naming a path outside the staging
        map is dropped without hashing (lying line). Before a finding
        is reported, the staged path is checked against the identity
        recorded at staging time (same device + inode, same size and
        mtime) — a swapped or modified staged copy is dropped — and
        the digest is hashed from the staged copy's own descriptor,
        never by reopening the path, so the reported digest describes
        the exact bytes ClamAV examined.
        Returns (findings, staged_reason): staged_reason is None on a
        completed run, or the reason the run must be reported staged
        (timeout, clamscan error) instead of a clean scan."""
        findings = []
        for start in range(0, len(staged_files), _CLAMSCAN_BATCH):
            batch = staged_files[start:start + _CLAMSCAN_BATCH]
            try:
                proc = subprocess.run(
                    [self.binary, "--no-summary",
                     *[str(f) for f in batch]],
                    capture_output=True, text=True, timeout=self.timeout)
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
                try:
                    os.lseek(rec["fd"], 0, os.SEEK_SET)
                    digest = sha256_of_fd(rec["fd"])
                except OSError:
                    digest = None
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
