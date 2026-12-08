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
import errno
import hashlib
import json
import os
import platform
import stat as statmod
import sys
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

# O_NOATIME suppresses atime updates from reads through the opened
# descriptor. The restore path reads the destination to verify it
# and then sets its atime explicitly; without O_NOATIME the
# verification read itself generates a relatime update that the
# kernel may land after the utime, so the restored atime drifts
# forward by the scan-to-restore interval (observed: exact at
# restore time, +~2 ms within 50 ms). Linux-only; 0 elsewhere
# (atime preservation is then best-effort on that platform).
_O_NOATIME = getattr(os, "O_NOATIME", 0)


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

    Returns (fd, stat_result, parent_dir_fd). The caller MUST read
    from the fd — never re-open by path — and close it, and must
    also close parent_dir_fd (the descriptor of the directory that
    holds the final component, kept open from the component walk;
    round 2.10). Raises ValueError for a multi-link file or a
    non-regular file. A symlink in any component fails the open
    with OSError (ELOOP from O_NOFOLLOW, or ENOTDIR for a symlinked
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
    parent_fd = None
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
            if last:
                # Keep the parent directory descriptor open: the
                # caller uses it for descriptor-bound unlinks
                # (round 2.10) instead of re-resolving the path.
                parent_fd = cur
            else:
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
                return cur, st, parent_fd
    except BaseException:
        os.close(cur)
        if parent_fd is not None:
            os.close(parent_fd)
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


# --- Round 2.10 (Big Chat round 2.9 review, REV4 design) --------------------
#
# Quarantine is an INDEPENDENT COPY from the verified descriptor —
# never a hard link, never a path-based move. A hard link shares the
# inode, so a surviving link or an already-open writable descriptor
# could modify the "quarantined" bytes after verification. The copy
# is a fresh inode no other reference can reach, and its bytes are
# digest-verified before the original path is unlinked.
#
# Restore moves with renameat2(RENAME_NOREPLACE) through HELD
# directory descriptors, never full paths, and verifies the moved
# object by descriptor afterwards. The cross-filesystem fallback is
# the same verified copy, read from the held source descriptor.


class QuarantinePartialError(ValueError):
    """Raised when quarantine() retained a verified copy but could
    not unlink the original (round 2.10 REV3): the path no longer
    names the verified object, or the unlink failed. Carries the
    manifest entry (status "quarantine_partial") in .entry. A
    ValueError subclass so existing refusal handlers still catch
    it; callers that must distinguish a partial quarantine from a
    refusal catch this class first."""

    def __init__(self, message, entry):
        super().__init__(message)
        self.entry = entry


def _identity_matches(dir_fd, basename, exp_dev, exp_ino):
    """Narrow identity check (round 2.10 REV3): open basename via
    the held parent dir_fd (O_RDONLY | O_NOFOLLOW | O_NONBLOCK),
    fstat it, and compare (st_dev, st_ino) with the expected pair.
    Returns (matched, nlink): matched is True only when the fresh
    no-follow lookup names a regular file with the expected
    identity; nlink is the link count observed on that fresh
    lookup, or None when no lookup could be made.

    This check is deliberately SEPARATE from open_verified(): it
    enforces NO link-count rule. The multi-link refusal lives in
    open_verified at verification time (a file already multi-linked
    then could alias a secret); a link added AFTER verification
    does not invalidate the verified object's identity, and the
    count observed here is recorded in the manifest
    ("nlink_at_identity_check") rather than blocking the unlink.
    An open failure, a non-regular file, or a dev/ino mismatch
    all mean False — never an exception for a mismatch."""
    try:
        fd = os.open(basename,
                     os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=dir_fd)
    except OSError:
        return False, None
    try:
        st = os.fstat(fd)
        nlink = st.st_nlink
        if not statmod.S_ISREG(st.st_mode):
            return False, nlink
        return (st.st_dev, st.st_ino) == (exp_dev, exp_ino), nlink
    except OSError:
        return False, None
    finally:
        os.close(fd)


def _write_all(fd, data):
    """Write every byte (os.write may write partially)."""
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


_STAGED_NAME = "content"


def _make_private_stage(dest_dir_fd):
    """Create a private staging directory inside the destination
    parent (round 2.12, Big Chat 2.11 review P1).

    The directory is mode 0700 and owned by this process, so no
    other user can create, rename, or substitute entries inside
    it — an attacker with write access to the DESTINATION parent
    cannot reach into staging. The name carries a random suffix
    and mkdir retries on collision, so a planted directory or
    symlink at the name cannot be hijacked (mkdir raises
    FileExistsError on any existing entry, symlink included).
    The directory is a subdirectory of the destination parent,
    so it is always on the same filesystem as the destination —
    placement from staging can never fail EXDEV.

    Returns (stage_fd, stage_name): a held descriptor for the
    staging directory (O_RDONLY | O_DIRECTORY | O_NOFOLLOW) and
    its basename in the destination parent. The caller MUST
    close stage_fd and remove the directory (see
    _remove_staging) on every path. Raises OSError when the
    directory cannot be created or opened.
    """
    for _attempt in range(10):
        stage_name = f".vektor-stage-{uuid.uuid4().hex[:12]}"
        try:
            os.mkdir(stage_name, 0o700, dir_fd=dest_dir_fd)
        except FileExistsError:
            continue
        try:
            stage_fd = os.open(
                stage_name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=dest_dir_fd)
        except OSError:
            try:
                os.rmdir(stage_name, dir_fd=dest_dir_fd)
            except OSError:
                pass
            raise
        return stage_fd, stage_name
    raise OSError("could not create a private staging directory")


def _remove_staging(stage_fd, stage_name, dest_dir_fd, unlink_content):
    """Remove the staged file (only when unlink_content is true —
    after a renameat2 placement there is no staged file left) and
    the staging directory. The staged file is unlinked through
    the HELD staging descriptor, never by a path through the
    destination parent, so no substitute can be touched: the
    staging directory is private (0700, this process only) and
    its descriptor pins the directory inode even if an attacker
    renames the directory itself.

    Returns None when everything was removed, else a warning
    string describing what remains. This function never raises:
    a removal failure is REPORTED (round 2.12, Big Chat 2.11
    review P2), never silently treated as a successful cleanup.
    The caller closes stage_fd after this returns.
    """
    problems = []
    if unlink_content:
        try:
            os.unlink(_STAGED_NAME, dir_fd=stage_fd)
        except OSError as exc:
            problems.append(f"staged file not removed ({exc})")
    try:
        os.rmdir(stage_name, dir_fd=dest_dir_fd)
    except OSError as exc:
        problems.append(f"staging dir not removed ({exc})")
    return "; ".join(problems) if problems else None


def _place_staged(stage_fd, dest_dir_fd, dest_name):
    """Atomically place the verified staged file at its
    destination name (round 2.12, Big Chat 2.11 review P1).

    Primary mechanism: renameat2(RENAME_NOREPLACE) from the
    staging directory to the destination — atomic, refuses an
    existing destination, and the inode keeps exactly one link
    throughout. When renameat2 is genuinely unavailable on the
    platform (non-Linux, unknown architecture, ENOSYS), the
    fallback is os.link() from staging to the destination, which
    is likewise atomic and refuses an existing destination
    (EEXIST); the staging name is then unlinked by the caller.
    The link fallback leaves the inode with two links only
    between the link and the staging unlink, both inside
    _copy_fd_verified before it returns — no surviving alias
    (unlike the round 2.10 v1 linkat quarantine, where the
    ORIGINAL file stayed linked to the quarantined copy and a
    surviving reference could mutate the quarantined bytes).
    Any concurrent observer that happened to see nlink == 2 in
    that window refuses the file under the round 2.2 rule, which
    fails closed.

    Returns "renameat2" or "link". Raises FileExistsError when
    the destination already exists (atomic refusal — nothing
    placed, nothing deleted). Raises OSError for any other
    placement failure.
    """
    try:
        _renameat2_noreplace(stage_fd, _STAGED_NAME,
                             dest_dir_fd, dest_name)
        return "renameat2"
    except Renameat2UnavailableError:
        os.link(_STAGED_NAME, dest_name, src_dir_fd=stage_fd,
                dst_dir_fd=dest_dir_fd, follow_symlinks=False)
        return "link"


def _apply_restored_metadata(dest_fd, match):
    """Reapply recorded mode and timestamps to a held destination
    descriptor (round 2.11, Big Chat 2.10 review P2). Returns a
    warning string, or None when everything applied.

    Ownership, ACLs and extended attributes are NOT restored:
    ownership needs privileges this process does not have (the
    restored file is owned by the restoring process's user), and
    ACLs/xattrs were never recorded. A filesystem that rejects a
    supported item is reported in the returned warning, not
    hidden. Entries recorded before round 2.11 carry no mode or
    timestamps; those are skipped and the warning says so."""
    warnings = []
    mode = match.get("mode")
    if mode is not None:
        try:
            # Only fchmod when the mode actually differs: on
            # tmpfs, fchmod refreshes atime to now (observed),
            # which would clobber the utime below. When the mode
            # already matches (e.g. a 0600 quarantine copy restored
            # as 0600), skip it.
            if statmod.S_IMODE(os.fstat(dest_fd).st_mode) != mode:
                os.fchmod(dest_fd, mode)
        except OSError as exc:
            warnings.append(f"mode {oct(mode)} not applied ({exc})")
    else:
        warnings.append("no recorded mode; destination keeps its "
                        "current mode")
    atime_ns = match.get("atime_ns")
    mtime_ns = match.get("mtime_ns")
    if atime_ns is not None and mtime_ns is not None:
        try:
            os.utime(dest_fd, ns=(atime_ns, mtime_ns))
        except OSError as exc:
            warnings.append(f"timestamps not applied ({exc})")
    else:
        warnings.append("no recorded timestamps; destination keeps "
                        "its current times")
    return "; ".join(warnings) if warnings else None


def _copy_fd_verified(src_fd, dest_dir_fd, dest_name, expected_sha256,
                      _mid_copy_hook=None, _pre_verify_hook=None,
                      _pre_place_hook=None, _post_place_hook=None,
                      dest_mode=0o600, dest_times_ns=None):
    """Copy bytes from an open source descriptor into a new,
    exclusively created file (round 2.10, rewritten round 2.11,
    rewritten round 2.12).

    Round 2.12 (Big Chat 2.11 review, P1): the copy is STAGED
    in a private directory and PLACED atomically — it is never
    created directly in the destination directory. POSIX has no
    unlink-by-inode, so ANY check-then-unlink-by-name in a
    directory another writer can modify is racy, and the round
    2.11 _safe_remove_created() could not keep its "never unlink
    a substitute" guarantee: _identity_matches() opened, checked
    and closed the descriptor, and the unlink ran afterwards by
    basename. That function is deleted; this one never unlinks
    from the destination directory at all.

    The flow: _make_private_stage() creates a 0700 staging
    directory inside the destination parent (same filesystem,
    so placement never fails EXDEV) and the copy is created
    inside it (O_RDWR | O_CREAT | O_EXCL | O_NOATIME). The
    destination descriptor is held open through the whole
    operation — it is never closed and reopened by basename.
    After fsync the descriptor is rewound and hashed FROM THE
    DESCRIPTOR ITSELF, so a path swap during the operation
    cannot substitute other bytes into the verification, and a
    substituted FIFO can never block the verification (there is
    no reopen at all). On success the staged file is placed
    with _place_staged() — renameat2(RENAME_NOREPLACE), or
    os.link() where renameat2 is unavailable — which atomically
    refuses an existing destination. A substitute planted at the
    destination name at ANY point before placement causes an
    atomic EEXIST refusal; the staged file is then removed
    inside the private staging directory, where no substitute
    can exist. After placement the destination basename names
    the created inode BY CONSTRUCTION (the placement itself is
    the atomic step); no basename unlink ever happens.

    Metadata (round 2.11 P2): the file is created with dest_mode
    (fchmod, so the mode is exact regardless of umask) and, when
    dest_times_ns is given, its timestamps are set from the held
    descriptor after verification. Defaults are mode 0600 and no
    timestamp change (quarantine copies are content-only).

    Returns (stream_digest, disk_digest, created_dev, created_ino,
    placement_warning): the SHA-256 of the bytes written, the
    SHA-256 of the destination re-read from disk through the held
    descriptor, the (device, inode) of the file actually created,
    and a placement warning string (None when staging was fully
    removed). Both digests must equal expected_sha256; the caller
    checks that (or this function raises).

    Raises FileExistsError when dest_name already exists (atomic
    refusal — nothing created at the destination, nothing
    deleted). Raises ValueError on a digest mismatch (the staged
    file is removed first, inside private staging, and the
    cleanup outcome is in the message). Raises OSError on any
    other I/O failure (the staged file is removed first, same
    contract, and the cleanup outcome is ATTACHED to the raised
    error — round 2.12, Big Chat 2.11 review P2: a failed
    cleanup is never silently discarded).

    The _*_hook parameters are TEST-ONLY seams for deterministic
    race injection (round 2.10/2.11/2.12 test plans). They
    default to None and are never passed on production paths.
    _pre_verify_hook runs after fsync, before the disk hash.
    _pre_place_hook runs after verification and timestamps,
    before placement. _post_place_hook runs after placement,
    before staging removal, and receives the staging directory
    descriptor.
    """
    stage_fd, stage_name = _make_private_stage(dest_dir_fd)
    staged = False
    placed_by = None
    try:
        os.lseek(src_fd, 0, os.SEEK_SET)
        h = hashlib.sha256()
        dfd = os.open(_STAGED_NAME,
                      os.O_RDWR | os.O_CREAT | os.O_EXCL | _O_NOATIME,
                      dest_mode, dir_fd=stage_fd)
        staged = True
        try:
            created_st = os.fstat(dfd)
            created_dev, created_ino = created_st.st_dev, created_st.st_ino
            cleaned = False
            try:
                # Set the exact mode only when the open did not
                # already produce it (umask masking). Skipping a
                # redundant fchmod matters: on tmpfs, fchmod refreshes
                # atime to now, which would clobber a later explicit
                # utime (round 2.11 P2 — observed, not assumed).
                if statmod.S_IMODE(created_st.st_mode) != dest_mode:
                    os.fchmod(dfd, dest_mode)
                first = True
                while True:
                    chunk = os.read(src_fd, _CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
                    _write_all(dfd, chunk)
                    if first and _mid_copy_hook is not None:
                        first = False
                        _mid_copy_hook()
                os.fsync(dfd)
                if _pre_verify_hook is not None:
                    _pre_verify_hook()
                os.lseek(dfd, 0, os.SEEK_SET)
                disk_digest = sha256_of_fd(dfd)
                stream_digest = h.hexdigest()
                if (stream_digest != expected_sha256
                        or disk_digest != expected_sha256):
                    outcome = _remove_staging(
                        stage_fd, stage_name, dest_dir_fd, True)
                    cleaned = True
                    staged = False
                    raise ValueError(
                        "copied bytes failed digest verification "
                        f"(expected {expected_sha256}, stream "
                        f"{stream_digest}, disk {disk_digest}); "
                        f"destination cleanup: "
                        f"{outcome or 'removed'}")
                if dest_times_ns is not None:
                    os.utime(dfd, ns=dest_times_ns)
            except BaseException:
                if not cleaned:
                    outcome = _remove_staging(
                        stage_fd, stage_name, dest_dir_fd, True)
                    staged = False
                    cleaned = True
                    if outcome is not None:
                        # Round 2.12 P2: a failed cleanup is
                        # OBSERVABLE. Attach it to the in-flight
                        # exception (note + attribute) and, when
                        # the original failure is an OSError, raise
                        # a combined error so the outcome also
                        # appears in any message that formats the
                        # exception. Never report an attempted
                        # cleanup as a successful one.
                        _attach_cleanup_outcome(outcome)
                        orig = sys.exc_info()[1]
                        if isinstance(orig, OSError):
                            combined = OSError(
                                f"copy failed ({orig}); destination "
                                f"cleanup: {outcome}")
                            combined.errno = orig.errno
                            raise combined from orig
                raise
            if _pre_place_hook is not None:
                _pre_place_hook()
            placed_by = _place_staged(stage_fd, dest_dir_fd, dest_name)
            if _post_place_hook is not None:
                _post_place_hook(stage_fd)
            placement_warning = _remove_staging(
                stage_fd, stage_name, dest_dir_fd,
                placed_by == "link")
            staged = False
            return (stream_digest, disk_digest, created_dev,
                    created_ino, placement_warning)
        finally:
            os.close(dfd)
    finally:
        if staged:
            # A path that raised before the inner cleanup ran
            # (e.g. placement refused the destination, or a hook
            # raised): remove what remains, report nothing
            # further — the original exception already propagates.
            _remove_staging(stage_fd, stage_name, dest_dir_fd, True)
        else:
            # The staged file was placed or already cleaned up,
            # but the staging directory itself can still exist on
            # the early-failure path (the staged open failed
            # before the inner cleanup ran). Remove it; ignore
            # the outcome — the original exception propagates.
            try:
                os.rmdir(stage_name, dir_fd=dest_dir_fd)
            except OSError:
                pass
        os.close(stage_fd)


def _attach_cleanup_outcome(outcome):
    """Attach a staging-cleanup outcome to the exception currently
    being handled (round 2.12, Big Chat 2.11 review P2). The
    generic failure path in _copy_fd_verified used to call the
    cleanup and discard its result, so a caller could not tell a
    successful cleanup from a failed one. When cleanup fully
    succeeded (outcome None) nothing is attached. When it did
    not, the outcome is attached to the in-flight exception as a
    note AND as a .cleanup_outcome attribute, so both a human
    reading the traceback and a caller inspecting the exception
    can see it. Called only from an except block; does nothing
    when there is no active exception."""
    if outcome is None:
        return
    exc = sys.exc_info()[1]
    if exc is None:
        return
    try:
        exc.add_note(f"destination cleanup: {outcome}")
    except AttributeError:
        pass
    try:
        exc.cleanup_outcome = outcome
    except (AttributeError, TypeError):
        pass


# --- renameat2(RENAME_NOREPLACE) (round 2.10) -------------------------------
#
# renameat2 with RENAME_NOREPLACE is the atomic no-overwrite move:
# it fails with EEXIST when the destination exists instead of
# replacing it. It needs the raw syscall (no stdlib binding); the
# syscall number is architecture-dependent. When renameat2 is
# unavailable the caller falls back to the verified copy above —
# never to a path-based move.
_RENAMEAT2_NR = {
    "x86_64": 316,
    "aarch64": 276,
}
_RENAME_NOREPLACE = 0x1


class Renameat2UnavailableError(OSError):
    """Raised only when renameat2 cannot exist on this platform:
    not Linux, unknown architecture, or the syscall failed with
    ENOSYS. It is a documented CAPABILITY-unavailable condition —
    the only renameat2 failure that permits the verified-copy
    fallback (round 2.10, same pattern as MemfdUnavailableError).
    Any other syscall failure (EEXIST, EXDEV, EACCES, ...) is an
    operational result the caller must handle explicitly, not a
    capability question. It subclasses OSError so existing except
    OSError handlers still catch it; callers that must distinguish
    the two catch this class first."""


def _renameat2_noreplace(src_dir_fd, src_name, dst_dir_fd, dst_name):
    """Atomic rename that refuses an existing destination (round
    2.10). All four path components are descriptors / basenames —
    no full-path resolution happens here. Returns None on success.
    Raises Renameat2UnavailableError only when the platform
    genuinely cannot provide renameat2: non-Linux OS, unknown
    architecture, or ENOSYS. Raises FileExistsError when the
    destination exists (atomic refusal — nothing moved). Raises
    OSError for any other failure (EXDEV: cross-filesystem — the
    caller falls back to a verified copy; anything else: fail
    closed). The syscall number is architecture-dependent; an
    unknown architecture raises instead of guessing a number."""
    import ctypes
    if sys.platform != "linux":
        raise Renameat2UnavailableError(
            "renameat2 unavailable: not Linux "
            f"(sys.platform={sys.platform!r})")
    nr = _RENAMEAT2_NR.get(platform.machine())
    if nr is None:
        raise Renameat2UnavailableError(
            "renameat2 unavailable: unknown architecture "
            f"{platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    ret = libc.syscall(nr, src_dir_fd, src_name.encode("utf-8"),
                       dst_dir_fd, dst_name.encode("utf-8"),
                       _RENAME_NOREPLACE)
    if ret < 0:
        err = ctypes.get_errno()
        if err == errno.ENOSYS:
            raise Renameat2UnavailableError(err, os.strerror(err))
        if err == errno.EEXIST:
            raise FileExistsError(err, os.strerror(err))
        raise OSError(err, os.strerror(err))
    return None


def _walk_parent_dir(path):
    """Walk the parent components of an absolute path with
    O_NOFOLLOW (round 2.10 REV2), creating missing components with
    mkdirat and refusing a symlink component. Returns (dir_fd,
    basename); the caller MUST close dir_fd. The walk never
    returns to full-path resolution afterwards: the caller uses
    the held descriptor plus the basename for every later
    operation on that directory. Raises ValueError on a symlink
    or non-directory component; OSError on I/O errors."""
    apath = os.path.abspath(os.fspath(path))
    parts = [p for p in apath.split(os.sep) if p]
    if not parts:
        raise ValueError(f"destination path has no parent: {path}")
    parent_parts, base = parts[:-1], parts[-1]
    cur = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for comp in parent_parts:
            try:
                nxt = os.open(comp,
                              os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                              dir_fd=cur)
            except FileNotFoundError:
                os.mkdir(comp, 0o777, dir_fd=cur)
                nxt = os.open(comp,
                              os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                              dir_fd=cur)
            except OSError as exc:
                raise ValueError(
                    "destination parent component "
                    f"{comp!r} is not a usable directory ({exc})") from exc
            os.close(cur)
            cur = nxt
        return cur, base
    except BaseException:
        os.close(cur)
        raise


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
                fd, st, parent_fd = open_verified(path)
            except (ValueError, OSError):
                continue
            try:
                head = os.pread(fd, 2, 0)
                digest = sha256_of_fd(fd)
            except OSError:
                continue
            finally:
                os.close(fd)
                os.close(parent_fd)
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
            fd, st, parent_fd = open_verified(path)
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
            os.close(parent_fd)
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

    def quarantine(self, path, reasons, expected_sha256=None,
                   _pre_copy_hook=None, _pre_identity_hook=None,
                   _pre_unlink_hook=None, _mid_copy_hook=None,
                   _post_copy_place_hook=None):
        """Quarantine a flagged file by INDEPENDENT COPY. NOTHING is
        ever deleted, and no hard link is ever created.

        Round 2.10 (Big Chat round 2.9 review, REV4 design): closes
        both the scan-to-quarantine path swap (round 2.9) and the
        verify-to-rename race (round 2.9 residual). The verified
        descriptor is held open for the whole operation and the
        quarantine entry is copied FROM that descriptor — never
        moved by path. The copy is a fresh inode no other
        reference can reach: it is staged in a private directory
        and placed atomically (round 2.12, see
        _copy_fd_verified), never created directly in the
        destination directory. A surviving hard link would share
        the inode, so a surviving link or an already-open writable
        descriptor could modify the "quarantined" bytes after
        verification — that is why placement is renameat2 on
        Linux (no link at all) and why the link fallback, used
        only where renameat2 is unavailable, removes the staging
        name before _copy_fd_verified returns, leaving exactly
        one link and no surviving alias. The copy is digest-verified (stream
        digest of the bytes written, plus a re-read from disk, both
        against the verified digest) BEFORE the original path is
        unlinked, and a failed verification deletes the copy and
        fails closed. When the caller supplies the digest of the
        object it actually scanned, a mismatch refuses the copy
        (ValueError, fail closed, nothing copied, nothing
        recorded).

        Unlink contract (REV3): the basename is NOT the inode. Just
        before unlinking, _identity_matches() re-checks that the
        path still names the verified object (device + inode, via
        the held parent directory descriptor). If it does not, the
        outcome is "quarantine_partial": the verified copy is
        retained, the manifest records status "quarantine_partial",
        the original path is left untouched, and
        QuarantinePartialError is raised. If it does, the original
        is unlinked via unlinkat() on the held parent descriptor,
        immediately, with no other work between the check and the
        unlink.

        Link-count policy (REV3, stated explicitly — the initial
        rule is NOT weakened): open_verified() still refuses a file
        that is already multi-linked at verification time (it could
        alias a secret file). A link added AFTER verification does
        not block the unlink; the count observed during the
        identity check is recorded as "nlink_at_identity_check".

        Metadata (round 2.11, Big Chat 2.10 review P2): the manifest
        entry records the verified original's mode and timestamps
        (mode, atime_ns, mtime_ns) so restore() can reapply them.
        Ownership, ACLs and extended attributes are not recorded
        and are not restored (see restore()).

        Residual, stated honestly: the identity-check-to-unlink
        pair is NOT atomic. A swap inside that pair can still
        delete the substituted entry, and the implementation cannot
        detect it — the operation reports success. The window is a
        single check-then-unlink syscall pair with no other work
        between them. The bounded harm is the deletion of a
        substitute entry, which an attacker with directory write
        access could delete directly. inotify/fanotify watching
        was considered and rejected as out of scope for this round.

        The _*_hook parameters are TEST-ONLY seams for
        deterministic race injection (round 2.10 test plan). They
        default to None and are never passed on production paths.
        """
        path = Path(path)
        self.ensure_dirs()
        try:
            fd, st, parent_fd = open_verified(path)
        except (ValueError, OSError) as exc:
            raise ValueError(
                f"cannot quarantine {path}: file failed verification "
                f"({exc})") from exc
        qdir_fd = None
        dest_name = None
        try:
            digest = sha256_of_fd(fd)
            if expected_sha256 is not None and digest != expected_sha256:
                raise ValueError(
                    f"quarantine refused for {path}: file at path no longer "
                    f"matches the scanned file (digest mismatch); nothing moved")
            if _pre_copy_hook is not None:
                _pre_copy_hook()
            qdir_fd = os.open(self.quarantine_dir,
                              os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            qname = f"{digest[:16]}_{path.name}"
            counter = 0
            placement_warning = None
            try:
                while True:
                    name = (qname if counter == 0
                            else f"{digest[:16]}_{counter}_{path.name}")
                    try:
                        (_s, _d, _dev, _ino, placement_warning) = (
                            _copy_fd_verified(fd, qdir_fd, name, digest,
                                              _mid_copy_hook,
                                              _post_place_hook=(
                                                  _post_copy_place_hook)))
                        dest_name = name
                        break
                    except FileExistsError:
                        counter += 1
            except ValueError as exc:
                raise ValueError(
                    f"quarantine refused for {path}: copy failed "
                    f"verification ({exc}); nothing moved") from exc
            if _pre_identity_hook is not None:
                _pre_identity_hook()
            matched, nlink = _identity_matches(
                parent_fd, path.name, st.st_dev, st.st_ino)
            if not matched:
                entry = {"quarantined_name": dest_name,
                         "original_path": str(path),
                         "sha256": digest,
                         "entry_id": uuid.uuid4().hex,
                         "mode": statmod.S_IMODE(st.st_mode),
                         "atime_ns": st.st_atime_ns,
                         "mtime_ns": st.st_mtime_ns,
                         "quarantined_at": datetime.now(
                             timezone.utc).isoformat(),
                         "reasons": reasons,
                         "status": "quarantine_partial",
                         "method": "fd-copy",
                         "nlink_at_identity_check": nlink,
                         "reason": ("original path no longer names the "
                                    "verified object; verified copy "
                                    "retained, original left untouched")}
                if placement_warning is not None:
                    entry["placement_warning"] = placement_warning
                self._manifest_append(entry)
                raise QuarantinePartialError(
                    f"quarantine partial for {path}: original path no "
                    f"longer names the verified object; verified copy "
                    f"retained, original left untouched", entry)
            if _pre_unlink_hook is not None:
                _pre_unlink_hook()
            try:
                os.unlink(path.name, dir_fd=parent_fd)
            except OSError as exc:
                entry = {"quarantined_name": dest_name,
                         "original_path": str(path),
                         "sha256": digest,
                         "entry_id": uuid.uuid4().hex,
                         "mode": statmod.S_IMODE(st.st_mode),
                         "atime_ns": st.st_atime_ns,
                         "mtime_ns": st.st_mtime_ns,
                         "quarantined_at": datetime.now(
                             timezone.utc).isoformat(),
                         "reasons": reasons,
                         "status": "quarantine_partial",
                         "method": "fd-copy",
                         "nlink_at_identity_check": nlink,
                         "reason": ("unlink failed "
                                    f"({exc}); verified copy retained, "
                                    "original left untouched")}
                if placement_warning is not None:
                    entry["placement_warning"] = placement_warning
                self._manifest_append(entry)
                raise QuarantinePartialError(
                    f"quarantine partial for {path}: unlink failed "
                    f"({exc}); verified copy retained, original left "
                    f"untouched", entry)
            entry = {"quarantined_name": dest_name,
                     "original_path": str(path),
                     "sha256": digest,
                     "entry_id": uuid.uuid4().hex,
                     "mode": statmod.S_IMODE(st.st_mode),
                     "atime_ns": st.st_atime_ns,
                     "mtime_ns": st.st_mtime_ns,
                     "quarantined_at": datetime.now(
                         timezone.utc).isoformat(),
                     "reasons": reasons,
                     "status": "quarantined",
                     "method": "fd-copy",
                     "nlink_at_identity_check": nlink}
            if placement_warning is not None:
                entry["placement_warning"] = placement_warning
            self._manifest_append(entry)
            return entry
        finally:
            os.close(fd)
            os.close(parent_fd)
            if qdir_fd is not None:
                os.close(qdir_fd)

    def restore(self, quarantined_name,
                _pre_move_hook=None, _pre_cleanup_hook=None,
                _pre_cleanup_unlink_hook=None,
                _pre_availability_hook=None,
                _pre_copy_verify_hook=None,
                _post_copy_hook=None,
                _post_copy_place_hook=None):
        """Move a quarantined file back to its original path — by
        descriptor, never by path alone (round 2.10, REV4 design).

        The quarantined source is verified from its descriptor
        (openat via the held quarantine directory descriptor,
        hashed, compared to the manifest digest) before anything
        moves; a mismatch refuses the restore with the source
        preserved. The destination parent is walked with O_NOFOLLOW
        and held as a descriptor; missing components are created
        with mkdirat and a symlink component refuses the restore.
        The move itself is renameat2(RENAME_NOREPLACE) through the
        HELD source and destination parent descriptors, which
        refuses an existing destination atomically — a planted file
        at the destination is never overwritten, and both the
        planted destination and the quarantined source are
        preserved. When renameat2 is unavailable (ENOSYS) or the
        move is cross-filesystem (EXDEV), the fallback copies from
        the HELD source descriptor into an O_EXCL destination,
        verifies the copy's digest, and only then removes the
        source. There is no os.link middle layer (two code paths
        only). The moved object is verified by descriptor after
        the move; a mismatch routes to the integrity-failure
        recovery below instead of completing silently.

        Round 2.11 (Big Chat 2.10 review, P1): the fallback copy
        is verified through the HELD destination descriptor
        (_copy_fd_verified never reopens by basename), and after
        the copy returns, the destination must still name the
        inode the helper created — a swap in the
        verify-to-complete window fails closed (source stays
        quarantined, manifest untouched). The post-move
        verification open uses O_NONBLOCK so a substituted FIFO
        can never block it.

        Round 2.12 (Big Chat 2.11 review, P1): the fallback copy
        is staged in a private directory and placed atomically
        (see _copy_fd_verified) — it is never created directly
        in the destination directory, so there is no basename
        cleanup to race. A swap after placement fails closed
        WITHOUT unlinking anything: the created inode is
        reported as unaccounted, never chased by a directory
        scan and never deleted by name, and the substitute is
        left untouched. The round 2.11 _safe_remove_created()
        is deleted — POSIX has no unlink-by-inode, so its
        "never unlink a substitute" guarantee was stronger than
        the syscalls allow.

        Metadata contract (round 2.11, Big Chat 2.10 review P2):
        restore re-applies the mode and timestamps recorded in
        the manifest entry at quarantine time (at minimum the
        permission bits and mtime/atime). Ownership is NOT
        restored — it needs privileges this process does not have,
        so the restored file is owned by the restoring process's
        user. ACLs and extended attributes are NOT preserved
        (never recorded). A filesystem that rejects a supported
        item is reported in the entry's "metadata_warning", not
        hidden. Entries recorded before round 2.11 carry no mode
        or timestamps; those restores warn the same way.

        Refusals raise ValueError (fail closed, nothing moved,
        manifest untouched), consistent with quarantine(). The
        manifest is updated only after the move succeeds — and
        only the SELECTED record is updated (round 2.11 P2: the
        manifest update addresses the exact entry by identity,
        never every entry sharing a reusable quarantined_name).

        The _*_hook parameters are TEST-ONLY seams for
        deterministic race injection (round 2.10/2.11/2.12 test
        plans). They default to None and are never passed on
        production paths. _pre_copy_verify_hook is forwarded to
        _copy_fd_verified on the fallback path; _post_copy_hook
        runs after the fallback copy returns, before the
        post-placement identity check.
        """
        entries = self._manifest_read()
        match = next((e for e in entries
                      if e["quarantined_name"] == quarantined_name
                      and e["status"] == "quarantined"), None)
        if not match:
            raise ValueError(f"no quarantined entry named {quarantined_name!r}")
        expected = match["sha256"]
        dest = Path(match["original_path"])
        self.ensure_dirs()
        qdir_fd = os.open(self.quarantine_dir,
                          os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        src_fd = None
        dest_parent_fd = None
        try:
            try:
                src_fd = os.open(quarantined_name,
                                 os.O_RDONLY | os.O_NOFOLLOW,
                                 dir_fd=qdir_fd)
            except OSError as exc:
                raise ValueError(
                    f"restore refused for {quarantined_name!r}: "
                    f"quarantined file is missing or unreadable "
                    f"({exc}); nothing moved") from exc
            src_digest = sha256_of_fd(src_fd)
            if src_digest != expected:
                raise ValueError(
                    f"restore refused for {quarantined_name!r}: "
                    "quarantined file no longer matches its manifest "
                    "digest; source preserved, destination untouched")
            try:
                dest_parent_fd, dest_base = _walk_parent_dir(dest)
            except ValueError as exc:
                raise ValueError(
                    f"restore refused for {quarantined_name!r}: "
                    f"({exc}); source and destination preserved") from exc
            if _pre_move_hook is not None:
                _pre_move_hook()
            moved = False
            try:
                _renameat2_noreplace(qdir_fd, quarantined_name,
                                     dest_parent_fd, dest_base)
                moved = True
            except Renameat2UnavailableError:
                moved = False
            except FileExistsError as exc:
                raise ValueError(
                    f"restore refused for {quarantined_name!r}: "
                    f"destination already exists ({dest}); source and "
                    f"destination preserved") from exc
            except OSError as exc:
                if exc.errno == errno.EXDEV:
                    moved = False
                else:
                    raise
            metadata_warning = None
            placement_warning = None
            if moved:
                dest_fd = None
                try:
                    try:
                        dest_fd = os.open(dest_base,
                                          os.O_RDONLY | os.O_NOFOLLOW
                                          | os.O_NONBLOCK | _O_NOATIME,
                                          dir_fd=dest_parent_fd)
                        observed = sha256_of_fd(dest_fd)
                    except OSError as exc:
                        self._restore_integrity_failure(
                            entries, match, quarantined_name,
                            dest_parent_fd, dest_base, None, None,
                            qdir_fd, _pre_cleanup_hook,
                            _pre_cleanup_unlink_hook,
                            _pre_availability_hook,
                            f"destination could not be opened for "
                            f"verification ({exc})")
                    if observed != expected:
                        self._restore_integrity_failure(
                            entries, match, quarantined_name,
                            dest_parent_fd, dest_base, dest_fd, observed,
                            qdir_fd, _pre_cleanup_hook,
                            _pre_cleanup_unlink_hook,
                            _pre_availability_hook)
                    # Round 2.11 P2: reapply the recorded mode and
                    # timestamps to the held destination descriptor.
                    metadata_warning = _apply_restored_metadata(
                        dest_fd, match)
                    method = "renameat2"
                finally:
                    if dest_fd is not None:
                        os.close(dest_fd)
            else:
                # Round 2.11 P2: the fallback copy is created with
                # the recorded mode and timestamps (applied from
                # the held descriptor inside the helper).
                mode = match.get("mode")
                atime_ns = match.get("atime_ns")
                mtime_ns = match.get("mtime_ns")
                dest_times = ((atime_ns, mtime_ns)
                              if atime_ns is not None
                              and mtime_ns is not None else None)
                if mode is None or dest_times is None:
                    metadata_warning = (
                        "no recorded mode/timestamps; destination "
                        "keeps the copy defaults")
                try:
                    (_stream, _disk, created_dev, created_ino,
                     placement_warning) = (
                        _copy_fd_verified(
                            src_fd, dest_parent_fd, dest_base, expected,
                            _pre_verify_hook=_pre_copy_verify_hook,
                            _post_place_hook=_post_copy_place_hook,
                            dest_mode=(mode if mode is not None
                                       else 0o600),
                            dest_times_ns=dest_times))
                except FileExistsError as exc:
                    raise ValueError(
                        f"restore refused for {quarantined_name!r}: "
                        f"destination already exists ({dest}); source "
                        f"and destination preserved") from exc
                except ValueError as exc:
                    raise ValueError(
                        f"restore refused for {quarantined_name!r}: "
                        f"copied destination failed verification "
                        f"({exc}); source preserved") from exc
                except OSError as exc:
                    raise ValueError(
                        f"restore refused for {quarantined_name!r}: "
                        f"copy to destination failed ({exc}); source "
                        f"preserved") from exc
                if _post_copy_hook is not None:
                    _post_copy_hook()
                # Round 2.12 (Big Chat 2.11 review, P1): the
                # destination must still name the inode the helper
                # placed — placement itself was atomic, so a
                # mismatch means a swap in the
                # verify-to-complete window. It fails closed:
                # the source stays quarantined and the manifest
                # is untouched. NOTHING is unlinked here: the
                # round 2.11 cleanup scanned for the created
                # inode and unlinked it by name, which is the
                # same check-to-unlink race Big Chat rejected.
                # The created inode may have been renamed away
                # by the attacker; it is reported as
                # unaccounted, never chased and never deleted
                # by name. The substitute is left untouched.
                matched, _nlink = _identity_matches(
                    dest_parent_fd, dest_base, created_dev, created_ino)
                if not matched:
                    raise ValueError(
                        f"restore refused for {quarantined_name!r}: "
                        f"destination was replaced after the verified "
                        f"copy; source preserved, destination left "
                        f"untouched, created inode not removed "
                        f"(no substitute is ever unlinked)")
                os.unlink(quarantined_name, dir_fd=qdir_fd)
                method = "fd-copy"
            # Round 2.11 P2: update ONLY the selected record. The
            # old loop rewrote every entry sharing this reusable
            # quarantined_name, corrupting the history of an
            # earlier restore of the same name.
            match["status"] = "restored"
            match["restored_at"] = datetime.now(
                timezone.utc).isoformat()
            match["method"] = method
            if metadata_warning is not None:
                match["metadata_warning"] = metadata_warning
            if placement_warning is not None:
                match["placement_warning"] = placement_warning
            self.manifest_file.write_text(
                "\n".join(json.dumps(e) for e in entries) + "\n")
            result = {"restored_to": str(dest), "sha256": expected,
                      "method": method}
            if placement_warning is not None:
                result["placement_warning"] = placement_warning
            return result
        finally:
            if src_fd is not None:
                os.close(src_fd)
            if dest_parent_fd is not None:
                os.close(dest_parent_fd)
            os.close(qdir_fd)

    def _check_original_available(self, qdir_fd, quarantined_name,
                                  expected_sha256):
        """Whether the original quarantined object is ACTUALLY
        present at its recorded quarantine name (round 2.10 REV4,
        acceptance criterion 2). Returns (available, digest):
        available is True ONLY when the name still resolves to a
        regular file whose SHA-256 — read from the opened
        descriptor — equals expected_sha256. Pathname existence
        alone is never enough: present but digest-different means
        available is False (the digest is still returned, so the
        caller can record what is actually there)."""
        try:
            fd = os.open(quarantined_name,
                         os.O_RDONLY | os.O_NOFOLLOW, dir_fd=qdir_fd)
        except OSError:
            return False, None
        try:
            st = os.fstat(fd)
            if not statmod.S_ISREG(st.st_mode):
                return False, None
            digest = sha256_of_fd(fd)
            if digest == expected_sha256:
                return True, digest
            return False, digest
        except OSError:
            return False, None
        finally:
            os.close(fd)

    def _restore_integrity_failure(self, entries, match,
                                   quarantined_name, dest_parent_fd,
                                   dest_base, dest_fd, observed_sha256,
                                   qdir_fd, _pre_cleanup_hook=None,
                                   _pre_cleanup_unlink_hook=None,
                                   _pre_availability_hook=None,
                                   verification_reason=None):
        """Recovery for a failed post-move verification (round 2.10
        REV4). The moved object did not match the manifest digest
        (or, when dest_fd is None, could not be opened for
        verification at all). The manifest entry is NEVER left as
        "quarantined" after this failure: it becomes
        "restore_integrity_failed", a status restore() never
        auto-restores — operator inspection is required.

        Preservation is DESCRIPTOR-BOUND: the observed bytes are
        copied from the HELD dest_fd (retained from verification)
        into a new O_EXCL holding file in the quarantine dir, and
        the holding file is verified against the observed digest
        before preserved_as is set (acceptance criterion 1). The
        holding name is never overwritten (O_EXCL + counter
        retry). If preservation fails, preserved_as stays null with
        the reason, and observed_sha256 is still recorded — evidence
        is never silently discarded.

        Cleanup of the destination entry is decided by an identity
        re-check against the held dest_fd: a match unlinks it, a
        mismatch leaves it in place for the operator. The
        check-to-unlink pair is NOT atomic (same acknowledged
        residual as the quarantine unlink): a swap inside it can
        still remove the substitute, and that is documented, not
        disguised. The preserved evidence is unaffected by any
        cleanup outcome, because it was copied from the held fd
        before cleanup.

        Always raises ValueError (the restore is refused)."""
        expected = match["sha256"]
        preserved_as = None
        preservation_reason = None
        placement_warning = None
        if dest_fd is not None and observed_sha256 is not None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            counter = 0
            while True:
                holding = (
                    f"integrity-failed_{quarantined_name}_{stamp}"
                    if counter == 0 else
                    f"integrity-failed_{quarantined_name}_{stamp}_"
                    f"{counter}")
                try:
                    (_s, _d, _dev, _ino, placement_warning) = (
                        _copy_fd_verified(dest_fd, qdir_fd, holding,
                                          observed_sha256))
                    preserved_as = holding
                    break
                except FileExistsError:
                    counter += 1
                except (ValueError, OSError) as exc:
                    preservation_reason = (
                        f"preservation failed ({exc}); observed digest "
                        f"retained")
                    break
        elif verification_reason is not None:
            preservation_reason = verification_reason
        if _pre_availability_hook is not None:
            _pre_availability_hook()
        original_available, original_sha256 = (
            self._check_original_available(qdir_fd, quarantined_name,
                                           expected))
        if _pre_cleanup_hook is not None:
            _pre_cleanup_hook()
        if dest_fd is not None:
            st = os.fstat(dest_fd)
            matched, _nlink = _identity_matches(
                dest_parent_fd, dest_base, st.st_dev, st.st_ino)
            if matched:
                if _pre_cleanup_unlink_hook is not None:
                    _pre_cleanup_unlink_hook()
                try:
                    os.unlink(dest_base, dir_fd=dest_parent_fd)
                    dest_cleanup = "removed"
                except OSError as exc:
                    dest_cleanup = f"failed: {exc}"
            else:
                dest_cleanup = ("skipped: basename changed after "
                                "verification; entry left in place")
        else:
            dest_cleanup = ("skipped: destination could not be opened "
                            "for verification; entry left in place")
        # Round 2.11 P2: update ONLY the selected record (same
        # reusable-name corruption as the restore success loop).
        match["status"] = "restore_integrity_failed"
        match["restore_integrity_failed_at"] = datetime.now(
            timezone.utc).isoformat()
        match["expected_sha256"] = expected
        match["observed_sha256"] = observed_sha256
        match["preserved_as"] = preserved_as
        if preservation_reason is not None:
            match["preservation_failure"] = preservation_reason
        match["original_available"] = original_available
        match["original_sha256"] = original_sha256
        match["dest_cleanup"] = dest_cleanup
        if placement_warning is not None:
            match["placement_warning"] = placement_warning
        self.manifest_file.write_text(
            "\n".join(json.dumps(e) for e in entries) + "\n")
        raise ValueError(
            f"restore refused for {quarantined_name!r}: restored "
            f"object failed post-move verification "
            f"(expected {expected}, observed {observed_sha256}); "
            f"recorded as restore_integrity_failed, source and "
            f"destination preserved for operator inspection")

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
