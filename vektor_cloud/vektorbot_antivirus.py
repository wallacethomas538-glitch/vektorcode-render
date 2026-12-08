"""VektorBots antivirus: hash + heuristic scanning with quarantine.

HONEST LIMITS — read this before relying on it:
- This is a file scanner and quarantine tool. It is NOT a replacement for
  real antivirus software.
- No real-time protection: it only finds what it scans, when it scans.
- No signature updates of its own: the builtin blocklist is a local text
  file you maintain. When the ClamAV engine is used, signatures come from
  ClamAV's own databases, updated by freshclam — this module never runs
  freshclam and never auto-updates anything.
- No rootkit detection, no memory scanning, no behavioral analysis.
- Heuristics flag suspicious shapes; they can false-positive. Every finding
  carries a reason so a human can judge.

What it DOES do, safely:
- Use the real ClamAV engine when clamscan is installed (Antivirus.scan
  with engine="auto" or "clamav"); fall back to the builtin hash+heuristic
  scan with an honest note when it is not. A scan is never faked.
- SHA256 every file under a directory and compare against a local blocklist.
- Secret-bearing files are never opened by any scan: recursive scans
  skip them (by name and by secret directory), single-file scans refuse
  them, and ClamAV is only ever handed non-secret files. Only Vault maps
  secret metadata, and only via stat. Files with multiple hard links are
  refused the same way (round 2.2): a hard-link alias can expose a secret
  file under a harmless name, and no filename check can tell them apart.
- Flag double extensions (report.pdf.exe), executables hiding in temp or
  download folders, MZ/PE headers in files that are not executables, and
  zero-byte files masquerading as documents.
- QUARANTINE, never delete: flagged files are moved aside with their hash,
  original path, and timestamp logged. A restore function puts them back.
- Report everything in the repo's signed JSON report shape for the
  orchestrator.

Scope: local filesystem only. No network calls, ever.
"""
import hashlib
import json
import os
import shutil
import stat as statmod
import uuid
from datetime import datetime, timezone
from pathlib import Path

REPORT_SCHEMA = "1.0"

# Suffixes treated as executable for heuristic purposes.
EXECUTABLE_SUFFIXES = frozenset({
    ".exe", ".bat", ".cmd", ".scr", ".msi", ".com", ".pif", ".ps1",
    ".vbs", ".vbe", ".js", ".jse", ".jar", ".apk", ".dmg", ".sh",
    ".bin", ".run", ".elf", ".gadget", ".wsf", ".hta",
})

# Directory names that should never legitimately contain executables.
TEMP_DIR_NAMES = frozenset({"tmp", "temp", "downloads", "download"})

# Suffixes that imply real document/media content; zero bytes = masquerade.
CONTENT_SUFFIXES = frozenset({
    ".pdf", ".docx", ".xlsx", ".pptx", ".jpg", ".jpeg", ".png", ".gif",
    ".zip", ".mp4", ".mp3", ".txt", ".csv",
})

_CHUNK = 65536


def is_secret_scan_path(path):
    """True when a path looks secret-bearing, by the same rules as
    bots.is_secret_path (the single source of truth — lazy import
    avoids the bots <-> antivirus import cycle). Scanning machinery
    must never open such a file: not for hashing, not for heuristics,
    not for ClamAV. Only Vault maps secret metadata, and only via stat.
    """
    from .bots import is_secret_path
    return is_secret_path(path)


def has_multiple_hard_links(path):
    """True when a regular file has more than one hard link (round 2.2).

    A hard-link alias defeats every filename check: `ln .env notes.txt`
    makes notes.txt the SAME file as .env, and Path.resolve() cannot tell
    them apart (hard links are not symlinks — there is no "real" name).
    Any file with st_nlink > 1 could alias a secret-bearing file, so the
    scanning and reading paths refuse it rather than try to prove which
    inode it shares. Directories are exempt (their link count counts
    subdirectories, not aliases). Stat only — the file is never opened.

    Raises OSError when the link count cannot be determined (round 2.2
    follow-up, Big Chat review): a security guard must not report
    "single-link" for a file it could not stat. Callers treat the raise
    as deny — never as single-link.
    """
    st = os.stat(path)
    return statmod.S_ISREG(st.st_mode) and st.st_nlink > 1


def open_verified(path):
    """Open a file and verify the OPENED object (round 2.3, Big Chat P1;
    hardened round 2.4, Big Chat P1).

    A stat-then-open sequence has a race: the path can be swapped for a
    hard-link alias between the check and the open, and the scanner
    would then read secret contents. This closes it by opening once
    and fstat()ing the descriptor: the check and the read operate on
    the same inode, so a path swap after the open cannot substitute
    another file's contents.

    Round 2.4 hardening, per Big Chat's round 2.3 review:

    - Parent-directory symlink substitution: the path is walked
      component by component from the filesystem root with
      openat-style traversal (os.open with dir_fd) and O_NOFOLLOW on
      EVERY component. A symlink in any parent directory fails the
      open (ELOOP, or ENOTDIR for a symlinked directory) instead of
      being followed, so the open cannot be redirected outside the
      boundary the caller checked — the boundary check and the open
      can no longer disagree about where the path leads. `..`
      components are removed by lexical normalization before the
      walk, never traversed.
    - Non-regular files: the final component is opened with
      O_NONBLOCK, so a FIFO cannot block the open waiting for a
      writer; the descriptor type is verified with fstat() before any
      content is read, and non-regular files are refused.

    Returns (fd, stat_result). The caller MUST read from the fd — never
    re-open by path — and close it. Raises ValueError for a multi-link
    file or a non-regular file. A symlink in any component fails the
    open with OSError (ELOOP from O_NOFOLLOW, or ENOTDIR for a symlinked
    directory); OSError is also raised when the open or the fstat fails
    (link count unknown: fail closed).
    """
    # Lexical normalization only — no symlink resolution, so a `..`
    # can never climb out of the walked path.
    apath = os.path.abspath(os.fspath(path))
    parts = [p for p in apath.split(os.sep) if p]
    if not parts:
        raise ValueError(f"scan target must be a file: {path}")
    cur = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for i, comp in enumerate(parts):
            last = i == len(parts) - 1
            flags = os.O_RDONLY | os.O_NOFOLLOW
            if last:
                # O_NONBLOCK: a FIFO must not block the open.
                flags |= os.O_NONBLOCK
            else:
                flags |= os.O_DIRECTORY
            nxt = os.open(comp, flags, dir_fd=cur)
            os.close(cur)
            cur = nxt
            if last:
                st = os.fstat(cur)
                if not statmod.S_ISREG(st.st_mode):
                    raise ValueError(
                        f"scan target must be a regular file: {path}")
                if st.st_nlink > 1:
                    raise ValueError(
                        f"file has multiple hard links; scanning refused "
                        f"(could alias a secret file): {path}")
                return cur, st
    except BaseException:
        os.close(cur)
        raise
    raise ValueError(f"scan target must be a file: {path}")


def sha256_of_fd(fd):
    """SHA256 of the bytes behind an open descriptor, from its current
    offset to EOF. Use with open_verified: the hashed object is the
    verified object."""
    h = hashlib.sha256()
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


class Antivirus:
    """Scanner + quarantine rooted at a base dir (default ~/.vektorbots).

    Pass an explicit base_dir in tests so the real home directory is never
    touched.
    """

    def __init__(self, base_dir=None):
        self.base = Path(base_dir) if base_dir else Path.home() / ".vektorbots"
        self.blocklist_file = self.base / "blocklist.txt"
        self.quarantine_dir = self.base / "quarantine"
        self.manifest_file = self.base / "quarantine_manifest.jsonl"

    # -- setup ---------------------------------------------------------------
    def ensure_dirs(self):
        self.base.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        if not self.blocklist_file.exists():
            self.blocklist_file.write_text("# one SHA256 per line; lines starting with # ignored\n")

    def load_blocklist(self):
        self.ensure_dirs()
        hashes = set()
        for line in self.blocklist_file.read_text().splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#") and len(line) == 64:
                hashes.add(line)
        return hashes

    # -- heuristics ----------------------------------------------------------
    @staticmethod
    def heuristic_reasons(path: Path, head=None, size=None):
        """Return a list of (severity, reason) tuples. Never just a verdict.

        head/size are the first bytes and the size of the VERIFIED object
        (read from the open descriptor, round 2.3): when supplied, no
        second open-by-path happens, so a path swap cannot substitute
        other bytes. When omitted, the file is read by path (legacy
        callers).
        """
        reasons = []
        name = path.name
        suffix = path.suffix.lower()
        stem = Path(path.stem)
        # 1. Double extension: report.pdf.exe
        if suffix in EXECUTABLE_SUFFIXES and stem.suffix:
            reasons.append(("medium",
                            f"double extension: {stem.suffix} masquerading as executable {suffix}"))
        # 2. Executable sitting in a temp/download folder
        if suffix in EXECUTABLE_SUFFIXES and any(
                part.lower() in TEMP_DIR_NAMES for part in path.parts):
            reasons.append(("medium",
                            "executable located in a temp/download directory"))
        # 3. MZ/PE header in a file that is not an executable
        if head is None:
            try:
                with open(path, "rb") as f:
                    head = f.read(2)
            except OSError:
                head = b""
        if head[:2] == b"MZ" and suffix not in EXECUTABLE_SUFFIXES:
            reasons.append(("high",
                            "MZ/PE executable header inside a non-executable file"))
        # 4. Zero-byte file masquerading as a document
        if size is None:
            try:
                size = path.stat().st_size
            except OSError:
                size = None
        if size == 0 and suffix in CONTENT_SUFFIXES:
            reasons.append(("low",
                            f"zero-byte file masquerading as {suffix} document"))
        return reasons

    # -- scanning --------------------------------------------------------------
    def scan_directory(self, target):
        """Hash-scan + heuristic-scan every NON-secret file under target.

        Secret-bearing files are never opened (round 2.1): not hashed,
        not heuristic-read. Files with multiple hard links are skipped
        too (round 2.2): a hard-link alias defeats filename checks, so
        any file with st_nlink > 1 could be a secret file under a
        harmless name. Only Vault maps secret metadata, and only via stat.
        Returns findings."""
        target = Path(target)
        if not target.is_dir():
            raise ValueError(f"scan target must be a directory: {target}")
        blocklist = self.load_blocklist()
        findings = []
        for path in sorted(target.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            if is_secret_scan_path(path):
                continue
            try:
                multi_link = has_multiple_hard_links(path)
            except OSError:
                # Link count unknown: fail closed, skip the file.
                continue
            if multi_link:
                continue
            # Round 2.3 (P1): verify the OPENED descriptor and read from
            # it — never re-open by path — so a path swap between the
            # check and the read cannot substitute another file.
            try:
                fd, st = open_verified(path)
            except (ValueError, OSError):
                continue
            try:
                head = os.pread(fd, 2, 0)
                digest = sha256_of_fd(fd)
            except OSError:
                continue
            finally:
                os.close(fd)
            reasons = []
            if digest in blocklist:
                reasons.append(("high", "SHA256 matches local blocklist"))
            reasons.extend(self.heuristic_reasons(path, head=head,
                                                 size=st.st_size))
            if reasons:
                findings.append({"path": str(path), "sha256": digest,
                                 "engine": "builtin",
                                 "reasons": [{"severity": s, "reason": r} for s, r in reasons]})
        return findings

    def _scan_one_file(self, path, engine="auto"):
        """Hash + heuristic scan of exactly one explicitly named file,
        or ClamAV on that one file. No secret-name check here: callers
        that scan user files (scan_file) enforce it, and scan_bytes
        uses this directly because the staged copy is untrusted bytes
        we wrote, not a user secret — its remote filename must not let
        it skip scanning."""
        path = Path(path)
        if engine in ("auto", "clamav"):
            from .vektorbot_clamav_engine import ClamAVEngine
            clamav = ClamAVEngine()
            if clamav.available():
                return clamav.scan(path)
            if engine == "clamav":
                return clamav.scan(path)  # staged: binary missing
        findings = []
        # Round 2.3 (P1): verify the OPENED descriptor and read from it —
        # never re-open by path — so a path swap between the check and
        # the read cannot substitute another file's contents. A
        # multi-link descriptor on a directly named file raises
        # (scan_file's contract); an unreadable file yields no findings.
        try:
            fd, st = open_verified(path)
        except ValueError:
            raise
        except OSError:
            return {"engine": "builtin", "staged": False, "reason": None,
                    "findings": []}
        try:
            head = os.pread(fd, 2, 0)
            digest = sha256_of_fd(fd)
        except OSError:
            return {"engine": "builtin", "staged": False, "reason": None,
                    "findings": []}
        finally:
            os.close(fd)
        reasons = []
        if digest in self.load_blocklist():
            reasons.append(("high", "SHA256 matches local blocklist"))
        reasons.extend(self.heuristic_reasons(path, head=head,
                                             size=st.st_size))
        if reasons:
            findings.append({"path": str(path), "sha256": digest,
                             "engine": "builtin",
                             "reasons": [{"severity": s, "reason": r}
                                         for s, r in reasons]})
        note = None
        if engine == "auto":
            note = "clamscan not installed; used builtin hash+heuristic scan"
        return {"engine": "builtin", "staged": False, "reason": note,
                "findings": findings}

    def scan_file(self, path, engine="auto"):
        """Scan exactly one file. Secret-bearing targets are refused —
        a single-file scan names its target deliberately, so the
        target must have been cleared by the caller (work_aegis and
        work_antivirus deny secret paths first); this guard keeps the
        single-file path to the same rule as the recursive scanners.
        Files with multiple hard links are refused too (round 2.2): a
        hard-link alias can expose a secret file under a harmless name.
        Raises ValueError for secret, multi-link, or non-file targets."""
        target = Path(path)
        if not target.is_file():
            raise ValueError(f"scan target must be a file: {target}")
        if is_secret_scan_path(target):
            raise ValueError(
                f"secret-bearing file; scanning refused: {target}")
        try:
            multi_link = has_multiple_hard_links(target)
        except OSError:
            raise ValueError(
                f"cannot determine link count; scanning refused: {target}")
        if multi_link:
            raise ValueError(
                f"file has multiple hard links; scanning refused "
                f"(could alias a secret file): {target}")
        return self._scan_one_file(target, engine)

    # -- engine dispatch: ClamAV when available, builtin fallback --------------
    def scan(self, target, engine="auto"):
        """Scan target — a single file or a directory — choosing the engine.

        engine="auto" (default): use ClamAV when clamscan is installed,
            otherwise fall back to the builtin hash+heuristic scan with an
            honest note. engine="clamav": require ClamAV; returns a staged
            result if clamscan is missing — never a faked scan.
            engine="builtin": skip ClamAV entirely.

        A file target is scanned via scan_file (secret-bearing files
        refused). A directory target is scanned recursively with
        secret-bearing files excluded (round 2.1).

        Returns {"engine": "clamav"|"builtin", "staged": bool,
        "reason": str|None, "findings": [...]}.
        """
        target = Path(target)
        if target.is_file():
            return self.scan_file(target, engine)
        if not target.is_dir():
            raise ValueError(
                f"scan target must be a file or directory: {target}")
        if engine not in ("auto", "clamav", "builtin"):
            raise ValueError(f"unknown engine: {engine!r}")
        if engine in ("auto", "clamav"):
            from .vektorbot_clamav_engine import ClamAVEngine
            clamav = ClamAVEngine()
            if clamav.available():
                return clamav.scan(target)
            if engine == "clamav":
                return clamav.scan(target)  # staged: binary missing
        findings = self.scan_directory(target)
        note = None
        if engine == "auto":
            note = "clamscan not installed; used builtin hash+heuristic scan"
        return {"engine": "builtin", "staged": False, "reason": note,
                "findings": findings}

    # -- quarantine (move, never delete) ---------------------------------------
    def _manifest_append(self, entry):
        self.ensure_dirs()
        with open(self.manifest_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def _manifest_read(self):
        if not self.manifest_file.exists():
            return []
        return [json.loads(line) for line in
                self.manifest_file.read_text().splitlines() if line.strip()]

    def quarantine(self, path, reasons, expected_sha256=None):
        """Move a flagged file aside. NOTHING is ever deleted.

        Round 2.9 (Big Chat round 2.8 review): closes the quarantine
        path-swap exposure. Earlier rounds verified the SCANNED object
        (open_verified + sha256_of_fd) but quarantine() then re-read
        and moved the file BY PATH, so a swap between scan and
        quarantine could move the wrong file. Quarantine now
        re-verifies the object immediately before the move: it opens
        the path with open_verified (regular file, single link, no
        symlink in any component), hashes the OPEN descriptor, and —
        when the caller supplies the digest of the object it actually
        scanned — refuses the move (ValueError, fail closed, nothing
        moved, nothing recorded) when the digests differ. The manifest
        records the digest of the verified object, never a path-based
        re-read. Callers that scanned a file pass the finding's
        sha256; direct calls without an expected digest still get the
        verified-object check, but no cross-check against a scan.

        Residual, stated honestly: the move itself is still a
        path-based rename, so a swap in the sub-millisecond window
        between the verification and the rename could still move the
        wrong file. There is no descriptor-based rename on Linux
        (rename of a /proc/self/fd path fails EXDEV), so the window
        cannot be closed further at this layer. It is orders of
        magnitude smaller than the scan-to-quarantine gap this fix
        closes, and the attacker would have to win a race they cannot
        observe.
        """
        path = Path(path)
        self.ensure_dirs()
        try:
            fd, _st = open_verified(path)
        except (ValueError, OSError) as exc:
            raise ValueError(
                f"cannot quarantine {path}: file failed verification "
                f"({exc})") from exc
        try:
            digest = sha256_of_fd(fd)
        finally:
            os.close(fd)
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError(
                f"quarantine refused for {path}: file at path no longer "
                f"matches the scanned file (digest mismatch); nothing moved")
        qname = f"{digest[:16]}_{path.name}"
        dest = self.quarantine_dir / qname
        counter = 1
        while dest.exists():
            dest = self.quarantine_dir / f"{digest[:16]}_{counter}_{path.name}"
            counter += 1
        shutil.move(str(path), str(dest))
        entry = {"quarantined_name": dest.name,
                 "original_path": str(path),
                 "sha256": digest,
                 "quarantined_at": datetime.now(timezone.utc).isoformat(),
                 "reasons": reasons,
                 "status": "quarantined"}
        self._manifest_append(entry)
        return entry

    def restore(self, quarantined_name):
        """Move a quarantined file back to its original path."""
        entries = self._manifest_read()
        match = next((e for e in entries
                      if e["quarantined_name"] == quarantined_name
                      and e["status"] == "quarantined"), None)
        if not match:
            raise ValueError(f"no quarantined entry named {quarantined_name!r}")
        src = self.quarantine_dir / quarantined_name
        dest = Path(match["original_path"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dest))
        for e in entries:
            if e["quarantined_name"] == quarantined_name:
                e["status"] = "restored"
                e["restored_at"] = datetime.now(timezone.utc).isoformat()
        self.manifest_file.write_text("\n".join(json.dumps(e) for e in entries) + "\n")
        return {"restored_to": str(dest), "sha256": match["sha256"]}

    def quarantine_manifest(self):
        return self._manifest_read()

    # -- reporting ---------------------------------------------------------------
    def build_report(self, target, findings, bot_name="vektor-antivirus", engine=None):
        return {"schema_version": REPORT_SCHEMA, "report_id": str(uuid.uuid4()),
                "bot": bot_name, "kind": "antivirus",
                "started_at": datetime.now(timezone.utc).isoformat(),
                "status": "completed",
                "results": [{"target": str(target), "findings": findings,
                             "engine_used": engine or "builtin",
                             "quarantined": sum(1 for f in findings if f.get("quarantined")),
                             "note": "Scanner + quarantine only; not a replacement for real antivirus"}],
                "errors": [],
                "content_trust": "local_filesystem_data",
                "scope": "local filesystem scan; nothing deleted, ever",
                "finished_at": datetime.now(timezone.utc).isoformat()}
