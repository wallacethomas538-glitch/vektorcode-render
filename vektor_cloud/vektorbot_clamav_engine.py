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
from pathlib import Path

from .vektorbot_antivirus import (
    has_multiple_hard_links, is_secret_scan_path, sha256_of)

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
        findings = []
        for start in range(0, len(files), _CLAMSCAN_BATCH):
            batch = files[start:start + _CLAMSCAN_BATCH]
            try:
                proc = subprocess.run(
                    [self.binary, "--no-summary",
                     *[str(f) for f in batch]],
                    capture_output=True, text=True, timeout=self.timeout)
            except subprocess.TimeoutExpired:
                return {"engine": "clamav", "staged": True,
                        "reason": f"staged: clamscan timed out after {self.timeout}s",
                        "findings": []}
            except OSError as e:
                return {"engine": "clamav", "staged": True,
                        "reason": f"staged: could not run clamscan: {e}",
                        "findings": []}
            # clamscan exit codes: 0 = clean, 1 = virus found, 2 = error.
            if proc.returncode not in (0, 1):
                err = (proc.stderr or "").strip()[:200]
                return {"engine": "clamav", "staged": True,
                        "reason": f"staged: clamscan exited with code {proc.returncode}: {err}",
                        "findings": []}
            for line in (proc.stdout or "").splitlines():
                m = _FOUND_RE.match(line.strip())
                if not m:
                    continue
                path = m.group("path")
                try:
                    multi_link = has_multiple_hard_links(path)
                except OSError:
                    # Link count unknown: fail closed, drop without hashing.
                    continue
                if is_secret_scan_path(path) or multi_link:
                    # Never report, never hash a secret-bearing or
                    # multi-link path, even if clamscan names one.
                    continue
                sig = m.group("sig")
                try:
                    digest = sha256_of(Path(path))
                except OSError:
                    digest = None
                findings.append({
                    "path": path,
                    "sha256": digest,
                    "engine": "clamav",
                    "reasons": [{
                        "severity": "high",
                        "reason": f"ClamAV signature match: {sig}",
                    }],
                })
        return {"engine": "clamav", "staged": False, "reason": None,
                "findings": findings}
