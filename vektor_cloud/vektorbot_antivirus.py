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

THREAT MODEL — UID IS THE ISOLATION BOUNDARY (round 2.13,
Big Chat 2.12 review P1):
- The adversary is a process running under a DIFFERENT Unix
  UID with write access to the destination directory (or any
  process that can plant entries there). Staging mode 0700
  keeps such writers out of the staging directory.
- A hostile process running under the SAME UID is OUT OF
  SCOPE. A same-UID attacker can already ptrace this
  process, read /proc/<pid>/fd, and inspect or modify its
  memory and descriptors — no directory mode or descriptor
  trick can isolate against it. Mode 0700 is therefore NOT
  claimed to make staging inaccessible to every other
  writer: it protects against different-UID writers and
  against substitution via the destination directory by
  writers without same-UID access.
- Placement is nevertheless fd-bound (linkat AT_EMPTY_PATH,
  round 2.13): the destination entry is created from the
  held staged-file descriptor itself, never by looking up
  the staging name — so even a same-UID substitute planted
  at the staging name cannot cause a wrong inode to be
  placed. The fd-bound placement is defense in depth, not a
  same-UID isolation claim.
- The renameat2 fallback (used only where linkat cannot
  exist) IS name-based: on such systems a same-UID
  substitute at the staging name could be placed instead of
  the verified copy. That limitation is stated at
  _place_staged, not hidden.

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


def _remove_stage_dir_checked(dest_dir_fd, stage_name, expected_dev,
                              expected_ino, expect_uid=None,
                              expect_mode=None):
    """Remove a staging directory by name ONLY when one fresh
    lstat names the expected directory (round 2.14, F2).

    The caller supplies the expected (device, inode) and,
    optionally, the expected owner and mode. This helper takes
    its OWN fresh lstat immediately before the rmdir and
    validates every supplied property against that SINGLE
    snapshot: there is exactly one validation snapshot per
    removal attempt. If the optional owner and mode are given,
    they are checked against the same lstat result — no caller
    performs a separate ownership/mode lstat first.

    When every required check passes, os.rmdir() is called
    immediately after the lstat (two adjacent syscalls, no
    intervening I/O). A mismatch, a missing expected identity, a
    lstat ENOENT, or a rmdir failure returns an explicit warning
    string describing what was left behind and why. Returns None
    only when the directory was removed. Never raises.

    RESIDUALS (documented, not hidden):
    - Linux has no identity-conditioned directory removal.
      rmdir(2) takes a path, not a descriptor; rmdir through
      /proc/self/fd fails ENOTDIR in all tested cases, root and
      nobody, and no rmdir(fd) syscall exists. The check-then-
      rmdir window is therefore unavoidable and this cleanup is
      NOT atomic or race-free.
    - A substitution inside that window can remove an
      attacker-planted EMPTY directory and affect its metadata.
      rmdir cannot remove files or non-empty contents
      (ENOTEMPTY) and fails EBUSY on mount points. A
      substitution can also produce a false-clean report: the
      original directory may have been abandoned under another
      name at an unknown location. Placed-byte integrity does
      NOT depend on this cleanup: placement is fd-bound (round
      2.13 E3 placed the verified bytes), so the cleanup race
      cannot change which inode placement read from. Do not
      claim that no metadata impact is possible.
    """
    if expected_dev is None or expected_ino is None:
        return ("staging dir not removed (expected identity unknown "
                "— left in place; location unknown)")
    try:
        st = os.lstat(stage_name, dir_fd=dest_dir_fd)
    except FileNotFoundError:
        return ("staging dir not removed (not found at its name "
                "(removed or renamed; original may remain under "
                "another name, location unknown))")
    except OSError as exc:
        return f"staging dir not removed (lstat failed: {exc})"
    if not statmod.S_ISDIR(st.st_mode):
        return ("staging dir not removed (entry at its name is not "
                "the created directory — left in place; original "
                "may remain under another name, location unknown)")
    if (st.st_dev, st.st_ino) != (expected_dev, expected_ino):
        return ("staging dir not removed (entry at its name is not "
                "the created directory — left in place; original "
                "may remain under another name, location unknown)")
    if expect_uid is not None and st.st_uid != expect_uid:
        return ("staging dir not removed (owner does not match the "
                "created directory — left in place; location "
                "unknown)")
    if (expect_mode is not None
            and statmod.S_IMODE(st.st_mode) != expect_mode):
        return ("staging dir not removed (mode does not match the "
                "created directory — left in place; location "
                "unknown)")
    try:
        os.rmdir(stage_name, dir_fd=dest_dir_fd)
    except OSError as exc:
        return f"staging dir not removed ({exc})"
    return None


def _make_private_stage(dest_dir_fd):
    """Create a private staging directory inside the destination
    parent (round 2.12, Big Chat 2.11 review P1; identity
    capture added round 2.14 for F2).

    The directory is mode 0700 and owned by this process, so a
    writer under a DIFFERENT UID cannot create, rename, or
    substitute entries inside it — an attacker with write
    access to the DESTINATION parent cannot reach into staging.
    A hostile process under the SAME UID CAN reach into staging
    (same-UID processes are out of scope — see the module
    threat model); placement is fd-bound (linkat AT_EMPTY_PATH,
    round 2.13) so a substituted staging name still cannot
    cause a wrong inode to be placed. The name carries a random
    suffix and mkdir retries on collision, so a planted directory
    or symlink at the name cannot be hijacked (mkdir raises
    FileExistsError on any existing entry, symlink included).
    The directory is a subdirectory of the destination parent,
    so it is always on the same filesystem as the destination —
    placement from staging can never fail EXDEV.

    Round 2.14 (F2): the directory's identity is captured with
    an lstat IMMEDIATELY after mkdir, before any other work, and
    the descriptor returned by open is required to name that
    same (device, inode) with this process's UID and mode 0700.
    If the creation lstat fails, this attempt is abandoned
    WITHOUT opening, using, or removing the directory: without
    captured identity no safe verification or cleanup exists,
    so its location is UNKNOWN (it may still exist at the
    created name, or it may have been renamed). A new random
    name is tried; the attempt fails closed when the retry
    limit is exhausted. Ownership and mode are never accepted
    as a substitute for the captured identity.
    _identity_matches() is deliberately NOT used here: it opens
    the entry and refuses non-regular files, so it cannot verify
    a directory.

    Returns (stage_fd, stage_name, abandoned_notes): a held
    descriptor for the staging directory (O_RDONLY | O_DIRECTORY
    | O_NOFOLLOW), its basename in the destination parent, and a
    list of warning strings describing directories abandoned by
    earlier attempts (empty when none). The caller MUST close
    stage_fd and remove the directory (see _remove_staging) on
    every path, and MUST surface abandoned_notes. Raises OSError
    when the directory cannot be created or verified; the
    accumulated outcomes are attached to that error.

    RESIDUALS (documented, not hidden):
    - The mkdir -> lstat window is a LIKELIHOOD argument, not a
      guarantee: an attacker would need sub-microsecond reaction
      to a random name (inotify delivery plus two syscalls versus
      our two adjacent syscalls). The ownership/mode check is
      mitigation, not proof. A swap of our own directory in that
      gap is a residual; same-UID processes remain out of scope
      per the module threat model.
    - Render deployment kernel compatibility is UNKNOWN. The
      deployment check remains outstanding; do not claim
      deployment compatibility from CI alone.
    """
    abandoned_notes = []
    for _attempt in range(10):
        stage_name = f".vektor-stage-{uuid.uuid4().hex[:12]}"
        try:
            os.mkdir(stage_name, 0o700, dir_fd=dest_dir_fd)
        except FileExistsError:
            continue
        # Creation-time identity, captured IMMEDIATELY after
        # mkdir with no other work in between.
        try:
            created_st = os.lstat(stage_name, dir_fd=dest_dir_fd)
        except OSError as exc:
            abandoned_notes.append(
                f"staging dir (created as {stage_name}) creation-time "
                f"identity not captured (lstat failed: {exc}); cleanup "
                "was not attempted because safe identity verification "
                "was unavailable; directory location UNKNOWN (it may "
                "still exist at the created name, or it may have been "
                "renamed)")
            continue
        created_dev = created_st.st_dev
        created_ino = created_st.st_ino
        if not statmod.S_ISDIR(created_st.st_mode):
            abandoned_notes.append(
                f"staging dir (created as {stage_name}) was replaced "
                "before its identity could be captured as a directory; "
                "created directory location UNKNOWN (it may have been "
                "renamed); entry at the name left in place")
            continue
        try:
            stage_fd = os.open(
                stage_name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=dest_dir_fd)
        except OSError:
            warning = _remove_stage_dir_checked(
                dest_dir_fd, stage_name, created_dev, created_ino,
                expect_uid=os.geteuid(), expect_mode=0o700)
            if warning is not None:
                abandoned_notes.append(warning)
            _attach_cleanup_outcome(
                _merge_cleanup_notes(warning, abandoned_notes))
            raise
        try:
            opened_st = os.fstat(stage_fd)
        except OSError as exc:
            os.close(stage_fd)
            abandoned_notes.append(
                f"staging dir (created as {stage_name}) was opened but "
                f"its identity could not be verified (fstat failed: "
                f"{exc}); created directory location UNKNOWN (it may "
                "have been renamed); entry at the name left in place")
            continue
        if ((opened_st.st_dev, opened_st.st_ino)
                != (created_dev, created_ino)):
            os.close(stage_fd)
            abandoned_notes.append(
                f"staging dir (created as {stage_name}) was substituted "
                "after creation (the opened descriptor names a different "
                "inode); abandoned original location UNKNOWN (the created "
                "name may no longer refer to it; it may have been "
                "renamed); replacement left in place")
            continue
        if opened_st.st_uid != os.geteuid():
            os.close(stage_fd)
            abandoned_notes.append(
                f"staging dir (created as {stage_name}) is owned by a "
                "different UID than this process; abandoned original "
                "location UNKNOWN; entry at the name left in place")
            continue
        if statmod.S_IMODE(opened_st.st_mode) != 0o700:
            os.close(stage_fd)
            abandoned_notes.append(
                f"staging dir (created as {stage_name}) has an "
                "unexpected mode; abandoned original location UNKNOWN; "
                "entry at the name left in place")
            continue
        return stage_fd, stage_name, abandoned_notes
    outcome = "; ".join(abandoned_notes) if abandoned_notes else None
    exc = OSError("could not create a private staging directory"
                  + (f"; staging outcomes: {outcome}" if outcome else ""))
    if outcome is not None:
        try:
            exc.add_note(f"staging cleanup: {outcome}")
        except AttributeError:
            pass
        try:
            exc.cleanup_outcome = outcome
        except (AttributeError, TypeError):
            pass
    raise exc


def _remove_staging(stage_fd, stage_name, dest_dir_fd, unlink_content,
                    expected_dev=None, expected_ino=None):
    """Remove the staged file (only when unlink_content is true —
    after a renameat2 placement there is no staged file left) and
    the staging directory. The staged file is unlinked through
    the HELD staging descriptor, never by a path through the
    destination parent, so no substitute in the DESTINATION
    directory can be touched: the staging directory is private
    (0700, this process only) and its descriptor pins the
    directory inode even if an attacker renames the directory
    itself.

    Round 2.13 (Big Chat 2.12 review P1): when the expected
    staged-file identity is given, the "content" entry is
    unlinked ONLY when it still names that inode (lstat, no
    symlink following). A substitute planted at the staging name
    — a different file, a symlink, a FIFO — is LEFT IN PLACE
    and reported, never deleted as if it were our file. When
    the entry is already gone there is nothing to unlink and no
    problem is reported for it. This identity check is a
    best-effort preservation of substitutes and evidence inside
    staging; it is NOT a security boundary — it is itself a
    check-then-unlink, and a same-UID attacker racing it is
    out of scope (see the module threat model). The security
    property (the right bytes are placed) comes from the
    fd-bound linkat placement, never from this check. When no
    identity is given (the staged file was never successfully
    fstat'ed), the entry is unlinked unconditionally, as
    before.

    Round 2.14 (F2): the staging DIRECTORY is removed only
    through _remove_stage_dir_checked(). The expected identity is
    taken from os.fstat(stage_fd) AT REMOVAL TIME — the descriptor
    pins the directory inode and was verified at creation, so
    this is the strongest identity source. A fresh lstat by name
    must then name that same directory; a renamed or substituted
    name is LEFT IN PLACE and reported instead of being removed
    as if it were ours. ENOENT is reported too (the original may
    remain under another name at an unknown location). This is
    not an atomic removal; see _remove_stage_dir_checked for the
    documented check-to-rmdir residual.

    Returns None when everything was removed, else a warning
    string describing what remains. This function never raises:
    a removal failure is REPORTED (round 2.12, Big Chat 2.11
    review P2), never silently treated as a successful cleanup.
    The caller closes stage_fd after this returns.
    """
    problems = []
    if unlink_content:
        if expected_dev is not None and expected_ino is not None:
            try:
                st = os.stat(_STAGED_NAME, dir_fd=stage_fd,
                             follow_symlinks=False)
            except FileNotFoundError:
                st = None
            except OSError as exc:
                problems.append(f"staged file not removed ({exc})")
                st = None
            if st is not None:
                if (st.st_dev, st.st_ino) != (expected_dev, expected_ino):
                    problems.append(
                        "staged file not removed (entry substituted "
                        "— left in place)")
                else:
                    try:
                        os.unlink(_STAGED_NAME, dir_fd=stage_fd)
                    except OSError as exc:
                        problems.append(
                            f"staged file not removed ({exc})")
        else:
            try:
                os.unlink(_STAGED_NAME, dir_fd=stage_fd)
            except OSError as exc:
                problems.append(f"staged file not removed ({exc})")
    try:
        dir_st = os.fstat(stage_fd)
    except OSError as exc:
        problems.append(f"staging dir not removed (fstat failed: {exc})")
    else:
        warning = _remove_stage_dir_checked(
            dest_dir_fd, stage_name, dir_st.st_dev, dir_st.st_ino)
        if warning is not None:
            problems.append(warning)
    return "; ".join(problems) if problems else None


def _verify_rollback(stage_fd, dest_dir_fd, dest_name, held,
                     rollback_error):
    """Check the filesystem state AFTER an attempted rollback (F3).

    The safety question is about the DESTINATION, because that is the
    file the rest of the system will trust: after the rollback the
    destination must either not resolve at all, or resolve to the
    verified held inode (fully restored). Anything else — a substitute
    still sitting at the destination, or an unreadable path — means the
    state is UNSAFE and must be reported as such, never as "rolled
    back".

    Success ALSO requires the staging name to point at the verified
    held inode (Big Chat P2): a substitute moved back into staging
    means restoration was NOT verified, even if destination is clear.
    """
    evidence = {"rollback_error":
                None if rollback_error is None else repr(rollback_error)}
    try:
        dest = os.stat(dest_name, dir_fd=dest_dir_fd,
                       follow_symlinks=False)
    except FileNotFoundError:
        evidence["destination"] = None
        verified = True
    except OSError as exc:
        evidence["destination"] = f"unreadable: {exc}"
        verified = False
    else:
        same = ((dest.st_dev, dest.st_ino) == (held.st_dev, held.st_ino))
        evidence["destination"] = {"dev": dest.st_dev,
                                   "ino": dest.st_ino,
                                   "matches_verified_inode": same}
        verified = same
    try:
        named = os.stat(_STAGED_NAME, dir_fd=stage_fd,
                        follow_symlinks=False)
    except OSError as exc:
        evidence["staged"] = f"unreadable: {exc}"
        staged_ok = False
    else:
        staged_ok = ((named.st_dev, named.st_ino)
                     == (held.st_dev, held.st_ino))
        evidence["staged"] = {
            "dev": named.st_dev, "ino": named.st_ino,
            "matches_verified_inode": staged_ok}
    evidence["destination_verified"] = verified
    evidence["staged_verified"] = staged_ok
    return verified and staged_ok, evidence


def _place_via_renameat2_checked(dfd, stage_fd, dest_dir_fd, dest_name):
    """Name-based fallback placement, fail-closed (Big Chat Phase 4 P1).

    renameat2 looks the staged file up by name, so it is only allowed
    when the staging directory is verified private AT PLACEMENT TIME:
    a directory, owned by this process's euid, mode exactly 0700.
    Under the module threat model (UID is the isolation boundary) a
    different-UID writer cannot create/rename/substitute entries
    inside such a directory, so the name cannot be swapped by an
    untrusted concurrent process between the identity check and the
    rename. If privacy cannot be verified, placement refuses and
    nothing is placed. The staged name must also still name the
    exact held inode before the rename, and the destination must
    name that same inode after it; a post-rename mismatch (which
    would mean the staging privacy assumption was violated) rolls
    the entry back into staging and raises instead of leaving a
    substitute at the destination.
    """
    stage_st = os.fstat(stage_fd)
    if (not statmod.S_ISDIR(stage_st.st_mode)
            or stage_st.st_uid != os.geteuid()
            or statmod.S_IMODE(stage_st.st_mode) != 0o700):
        raise PermissionError(
            "staging directory is not verified private "
            "(0700, owned by this process); refusing name-based "
            "placement, nothing placed")
    held = os.fstat(dfd)
    named = os.stat(_STAGED_NAME, dir_fd=stage_fd,
                    follow_symlinks=False)
    if (held.st_nlink < 1
            or not statmod.S_ISREG(named.st_mode)
            or (named.st_dev, named.st_ino)
               != (held.st_dev, held.st_ino)):
        raise FileNotFoundError(
            "staged name no longer names the verified inode; "
            "refusing placement, nothing placed")
    _renameat2_noreplace(stage_fd, _STAGED_NAME,
                         dest_dir_fd, dest_name)
    try:
        placed = os.stat(dest_name, dir_fd=dest_dir_fd,
                         follow_symlinks=False)
    except FileNotFoundError:
        # The rename reported success but the name does not resolve:
        # the destination state cannot be verified. Unsafe, not clean.
        raise PlacementStateUnverified(
            "rename reported success but the destination does not "
            "resolve; placement state is unsafe",
            {"destination": None, "destination_verified": False})
    except OSError as exc:
        raise PlacementStateUnverified(
            f"destination state cannot be read after placement ({exc}); "
            "placement state is unsafe",
            {"destination": f"unreadable: {exc}",
             "destination_verified": False})
    if (placed.st_dev, placed.st_ino) != (held.st_dev, held.st_ino):
        # Substitute reached the destination: roll it back into
        # staging (name is free after the rename) and fail closed.
        # Phase 4 F3: the rollback is VERIFIED. An OSError here used
        # to be swallowed, so a failed rollback was still reported as
        # "refused and rolled back" — a claim the filesystem did not
        # support. Now the final destination state is checked: only a
        # destination that no longer resolves AND a staging name that
        # names the verified inode again may be reported as rolled
        # back. Anything else raises PlacementStateUnverified with the
        # observed state attached as evidence.
        rollback_error = None
        try:
            _renameat2_noreplace(dest_dir_fd, dest_name,
                                 stage_fd, _STAGED_NAME)
        except OSError as exc:
            rollback_error = exc
        verified, evidence = _verify_rollback(
            stage_fd, dest_dir_fd, dest_name, held, rollback_error)
        if not verified:
            raise PlacementStateUnverified(
                "placed entry is not the verified inode and the "
                "rollback could NOT be verified — the destination may "
                "still hold a substitute; state is unsafe", evidence)
        raise PermissionError(
            "placed entry is not the verified inode; placement "
            "refused and rollback verified (destination clear, "
            "staging holds the verified inode)")


def _place_staged(dfd, stage_fd, dest_dir_fd, dest_name):
    """Atomically place the verified staged file at its
    destination name (round 2.12, rewritten round 2.13,
    Big Chat 2.12 review P1).

    Primary mechanism (round 2.13): linkat(AT_EMPTY_PATH) from
    the HELD staged-file descriptor — the destination entry is
    created from the descriptor itself, never by looking up the
    staging name. A substitute planted at the staging "content"
    name after verification therefore cannot cause a wrong inode
    to be placed: the link always names the verified inode, and
    the substitute is left alone (see _remove_staging's
    identity check). If the substitute REPLACED the staging
    name outright (so the staged inode has no surviving link),
    the kernel refuses the link with ENOENT and placement fails
    closed — nothing is placed. The link leaves the inode with
    two links only between the link and the staging unlink, both
    inside _copy_fd_verified before it returns — no surviving
    alias (unlike the round 2.10 v1 linkat quarantine, where the
    ORIGINAL file stayed linked to the quarantined copy and a
    surviving reference could mutate the quarantined bytes).
    Any concurrent observer that happened to see nlink == 2 in
    that window refuses the file under the round 2.2 rule, which
    fails closed.

    Fallback: when linkat is genuinely unavailable on the
    platform (non-Linux, unknown architecture, ENOSYS,
    EOPNOTSUPP), renameat2(RENAME_NOREPLACE) from the staging
    directory — atomic, refuses an existing destination —
    ONLY through _place_via_renameat2_checked(): the staging
    directory must verify private at placement time (0700,
    this euid), the staged name must still name the held
    inode, and the placed destination must name that same
    inode or it is rolled back and placement fails. A
    different-UID writer cannot substitute inside a verified
    0700 staging directory (UID isolation boundary); if
    privacy cannot be verified, nothing is placed. If
    renameat2 is also unavailable, placement fails closed
    (Renameat2UnavailableError propagates).

    Returns "linkat" or "renameat2". Raises FileExistsError
    when the destination already exists (atomic refusal —
    nothing placed, nothing deleted). Raises OSError for any
    other placement failure.
    """
    try:
        _linkat_empty_path(dfd, dest_dir_fd, dest_name)
        return "linkat"
    except LinkatUnavailableError:
        _place_via_renameat2_checked(dfd, stage_fd, dest_dir_fd,
                                     dest_name)
        return "renameat2"
    except FileNotFoundError:
        # ENOENT from linkat(AT_EMPTY_PATH) has two meanings:
        #  (a) the staged inode lost its only directory entry
        #      (nlink == 0) — a substitute replaced the staging
        #      name after verification; FAIL CLOSED, place nothing.
        #  (b) this kernel/sandbox cannot link by descriptor at
        #      all (observed under proot: ENOENT even with
        #      nlink == 1) while name-based renameat2 works.
        # Distinguish them by re-validating the held descriptor
        # against the staging name: fall back ONLY when the name
        # still names the exact verified inode (dev+ino match,
        # regular file, nlink >= 1). Any doubt re-raises ENOENT —
        # the renameat2 fallback is never allowed to place a
        # substitute (round 2.13 T24a/T24b fail-closed contract).
        try:
            held = os.fstat(dfd)
            named = os.stat(_STAGED_NAME, dir_fd=stage_fd,
                            follow_symlinks=False)
        except OSError:
            raise
        if (held.st_nlink < 1
                or not statmod.S_ISREG(named.st_mode)
                or (named.st_dev, named.st_ino)
                   != (held.st_dev, held.st_ino)):
            raise
        _place_via_renameat2_checked(dfd, stage_fd, dest_dir_fd,
                                     dest_name)
        return "renameat2"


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


def _merge_cleanup_notes(outcome, notes):
    """Combine a staging-cleanup outcome with abandoned-directory
    notes from _make_private_stage (round 2.14, F2). Returns None
    when there is nothing to report, so a fully clean path stays
    warning-free."""
    parts = []
    if outcome:
        parts.append(outcome)
    if notes:
        parts.extend(note for note in notes if note)
    return "; ".join(parts) if parts else None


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

    Round 2.13 (Big Chat 2.12 review, P1): placement is now
    FD-BOUND. The round 2.12 placement still looked the staged
    file up by its staging-directory name (renameat2, or
    os.link), so a hostile process under the SAME UID could
    substitute that name after verification and have the wrong
    inode placed. Mode 0700 never isolated against same-UID
    writers — same-UID processes are OUT OF SCOPE (see the
    module threat model: UID is the isolation boundary, because
    a same-UID attacker can already ptrace the process and read
    /proc/<pid>/fd). _place_staged() now links the destination
    entry from the HELD staged-file descriptor with
    linkat(AT_EMPTY_PATH), so the staging name is never looked
    up at all: a substitute planted at that name cannot cause
    a wrong inode to be placed — when the substitute replaces
    the staging name outright, the kernel refuses the link
    (ENOENT, an inode with no surviving entry cannot be
    linked) and placement fails closed; either way no wrong
    inode is placed. renameat2 remains only as the fallback
    where linkat cannot exist, and is documented as
    name-based there. Cleanup likewise never deletes a
    substitute: _remove_staging() unlinks the staging entry
    only when it still names the staged inode.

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
    with _place_staged() — linkat(AT_EMPTY_PATH) from the held
    descriptor, or renameat2(RENAME_NOREPLACE) where linkat is
    unavailable — which atomically refuses an existing
    destination. A substitute planted at the destination name
    at ANY point before placement causes an atomic EEXIST
    refusal; the staged file is then removed inside the private
    staging directory, where no substitute can exist. After
    placement the destination basename names the created inode
    BY CONSTRUCTION (the placement itself is the atomic step);
    no basename unlink ever happens.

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
    removed). Round 2.14 (F2): directories abandoned by staging
    creation are merged into that warning, so a successful copy
    never hides an earlier unverified directory. Both digests must
    equal expected_sha256; the caller checks that (or this
    function raises).

    Raises FileExistsError when dest_name already exists (atomic
    refusal — nothing created at the destination, nothing
    deleted). Raises ValueError on a digest mismatch (the staged
    file is removed first, inside private staging, and the
    cleanup outcome is in the message). Raises OSError on any
    other I/O failure (the staged file is removed first, same
    contract, and the cleanup outcome is ATTACHED to the raised
    error — round 2.12, Big Chat 2.11 review P2: a failed
    cleanup is never silently discarded). Round 2.13 (Big Chat
    2.12 review, P2): that reporting also covers failures
    DURING placement (a hook, _place_staged(), or the
    post-place hook) — the outer finally captures the staging
    cleanup outcome and surfaces it the same way, so a
    placement failure can no longer leave staging artifacts
    behind without the caller knowing.

    The _*_hook parameters are TEST-ONLY seams for deterministic
    race injection (round 2.10/2.11/2.12 test plans). They
    default to None and are never passed on production paths.
    _pre_verify_hook runs after fsync, before the disk hash.
    _pre_place_hook runs after verification and timestamps,
    before placement. _post_place_hook runs after placement,
    before staging removal, and receives the staging directory
    descriptor.
    """
    stage_fd, stage_name, abandoned_notes = _make_private_stage(
        dest_dir_fd)
    staged = False
    cleanup_done = False
    placed_by = None
    created_dev = created_ino = None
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
                        stage_fd, stage_name, dest_dir_fd, True,
                        created_dev, created_ino)
                    cleaned = True
                    staged = False
                    cleanup_done = True
                    cleanup = _merge_cleanup_notes(
                        outcome, abandoned_notes)
                    exc = ValueError(
                        "copied bytes failed digest verification "
                        f"(expected {expected_sha256}, stream "
                        f"{stream_digest}, disk {disk_digest}); "
                        f"destination cleanup: "
                        f"{cleanup or 'removed'}")
                    if cleanup is not None:
                        try:
                            exc.add_note(
                                f"destination cleanup: {cleanup}")
                        except AttributeError:
                            pass
                        try:
                            exc.cleanup_outcome = cleanup
                        except (AttributeError, TypeError):
                            pass
                    raise exc
                if dest_times_ns is not None:
                    os.utime(dfd, ns=dest_times_ns)
            except BaseException:
                if not cleaned:
                    outcome = _remove_staging(
                        stage_fd, stage_name, dest_dir_fd, True,
                        created_dev, created_ino)
                    staged = False
                    cleaned = True
                    cleanup_done = True
                    cleanup = _merge_cleanup_notes(
                        outcome, abandoned_notes)
                    if cleanup is not None:
                        # Round 2.12 P2: a failed cleanup is
                        # OBSERVABLE. Attach it to the in-flight
                        # exception (note + attribute) and, when
                        # the original failure is an OSError, raise
                        # a combined error so the outcome also
                        # appears in any message that formats the
                        # exception. Round 2.14: abandoned-directory
                        # notes from staging creation are merged in
                        # the same way. Never report an attempted
                        # cleanup as a successful one.
                        _attach_cleanup_outcome(cleanup)
                        orig = sys.exc_info()[1]
                        if isinstance(orig, OSError):
                            combined = OSError(
                                f"copy failed ({orig}); destination "
                                f"cleanup: {cleanup}")
                            combined.errno = orig.errno
                            raise combined from orig
                raise
            if _pre_place_hook is not None:
                _pre_place_hook()
            placed_by = _place_staged(dfd, stage_fd, dest_dir_fd,
                                      dest_name)
            if _post_place_hook is not None:
                _post_place_hook(stage_fd)
            placement_warning = _remove_staging(
                stage_fd, stage_name, dest_dir_fd,
                placed_by == "linkat", created_dev, created_ino)
            staged = False
            cleanup_done = True
            placement_warning = _merge_cleanup_notes(
                placement_warning, abandoned_notes)
            return (stream_digest, disk_digest, created_dev,
                    created_ino, placement_warning)
        finally:
            os.close(dfd)
    finally:
        if staged:
            # A path that raised before the inner cleanup ran
            # (a hook, _place_staged(), or the post-place hook
            # raised). Round 2.13 (Big Chat 2.12 review P2):
            # the old code called _remove_staging() here and
            # DISCARDED its return value, so a placement failure
            # could leave staging artifacts behind with no
            # warning to the caller. Capture the outcome and
            # surface it the same way the generic failure path
            # does: attach it to the in-flight exception (note
            # + attribute) and, when that exception is an
            # OSError, raise a combined error so the outcome
            # also appears in any message that formats the
            # exception. The original error stays identifiable
            # (chained, errno preserved). When cleanup
            # succeeded (outcome None) nothing is attached and
            # the original exception propagates unchanged.
            outcome = _remove_staging(stage_fd, stage_name, dest_dir_fd,
                                      True, created_dev, created_ino)
            cleanup_done = True
            cleanup = _merge_cleanup_notes(outcome, abandoned_notes)
            if cleanup is not None:
                _attach_cleanup_outcome(cleanup)
                orig = sys.exc_info()[1]
                if isinstance(orig, OSError):
                    combined = OSError(
                        f"copy failed ({orig}); destination "
                        f"cleanup: {cleanup}")
                    combined.errno = orig.errno
                    raise combined from orig
        elif not cleanup_done:
            # The staging file was never opened (its os.open raised
            # before `staged` became true), so only the staging
            # directory itself can remain. Round 2.14 (F2): remove
            # it through the identity-checked helper — the held
            # stage_fd pins the created directory, so a renamed or
            # substituted name is left alone and reported. Surface
            # the outcome on the in-flight exception instead of
            # discarding it.
            try:
                dir_st = os.fstat(stage_fd)
            except OSError as exc:
                cleanup = _merge_cleanup_notes(
                    f"staging dir not removed (fstat failed: {exc})",
                    abandoned_notes)
            else:
                warning = _remove_stage_dir_checked(
                    dest_dir_fd, stage_name,
                    dir_st.st_dev, dir_st.st_ino)
                cleanup = _merge_cleanup_notes(
                    warning, abandoned_notes)
            if cleanup is not None:
                _attach_cleanup_outcome(cleanup)
                orig = sys.exc_info()[1]
                if isinstance(orig, OSError):
                    combined = OSError(
                        f"copy failed ({orig}); destination "
                        f"cleanup: {cleanup}")
                    combined.errno = orig.errno
                    raise combined from orig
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


class PlacementStateUnverified(PermissionError):
    """Placement was refused but the filesystem could not be verified
    clean (Phase 4 F3, Big Chat 2026-12-13).

    Raised when a substitute reached the destination and the rollback
    back into staging could not be confirmed — a failed rename, an
    unreadable path, or a staging name that no longer names the
    verified inode. ``evidence`` carries the observed state (rollback
    error, destination dev/ino, staging dev/ino) so the failure can be
    investigated instead of guessed at. Callers must treat this as an
    UNSAFE state: nothing may be reported as restored or rolled back.
    Subclasses PermissionError so existing fail-closed handlers still
    catch it.
    """

    def __init__(self, message, evidence=None):
        super().__init__(message)
        self.evidence = evidence or {}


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


# --- linkat(AT_EMPTY_PATH) (round 2.13) ------------------------------------
#
# linkat with an empty oldpath and AT_EMPTY_PATH creates a hard
# link for the file referred to by the descriptor itself — the
# staging-directory name is never looked up. It needs the raw
# syscall (no stdlib binding); the syscall number is
# architecture-dependent, same pattern as renameat2 above.
_LINKAT_NR = {
    "x86_64": 265,
    "aarch64": 37,
}
_AT_EMPTY_PATH = 0x1000


class LinkatUnavailableError(OSError):
    """Raised only when linkat(AT_EMPTY_PATH) cannot exist on
    this platform: not Linux, unknown architecture, or the
    syscall failed with ENOSYS or EOPNOTSUPP. It is a documented
    CAPABILITY-unavailable condition — the only linkat failure
    that permits the renameat2 fallback (round 2.13, same
    pattern as Renameat2UnavailableError). Any other syscall
    failure (EEXIST, EPERM, EACCES, ...) is an operational
    result the caller must handle explicitly, not a capability
    question. It subclasses OSError so existing except OSError
    handlers still catch it; callers that must distinguish the
    two catch this class first.

    RESIDUAL (round 2.13): on filesystems with no hard-link
    operation (e.g. FAT), vfs_link returns EPERM, not
    EOPNOTSUPP — linkat is genuinely unavailable there, but
    this wrapper does NOT map EPERM to unavailable, so
    placement fails closed on such filesystems instead of
    falling back to renameat2 (which would have worked).
    EPERM is deliberately not mapped: it is also the errno
    for policy denials, and silently downgrading to name-based
    placement on a policy denial would weaken the fd-bound
    guarantee without the caller knowing."""


def _linkat_empty_path(fd, dst_dir_fd, dst_name):
    """Create a hard link at dst_name for the file referred to
    by the held descriptor fd (round 2.13, Big Chat 2.12
    review P1). linkat(2) with an empty oldpath and
    AT_EMPTY_PATH links the descriptor itself — the staging
    name is never looked up, so a substitute planted at that
    name after verification cannot cause a wrong inode to be
    placed. Returns None on success. Raises
    LinkatUnavailableError only when the platform genuinely
    cannot provide linkat: non-Linux OS, unknown architecture,
    ENOSYS, EOPNOTSUPP. Raises FileExistsError when the
    destination exists (atomic refusal — nothing placed).
    Raises OSError for any other failure. The syscall number
    is architecture-dependent; an unknown architecture raises
    instead of guessing a number.

    Observed kernel behavior (verified by probe, round 2.13):
    linkat refuses with ENOENT when the descriptor's inode has
    no surviving directory entry (nlink == 0) — so if the
    staging name was replaced after verification, placement
    fails closed with ENOENT instead of placing anything. The
    substitute is never placed; the cleanup outcome is
    reported by the caller."""
    import ctypes
    if sys.platform != "linux":
        raise LinkatUnavailableError(
            "linkat unavailable: not Linux "
            f"(sys.platform={sys.platform!r})")
    nr = _LINKAT_NR.get(platform.machine())
    if nr is None:
        raise LinkatUnavailableError(
            "linkat unavailable: unknown architecture "
            f"{platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    ret = libc.syscall(nr, fd, b"", dst_dir_fd,
                       dst_name.encode("utf-8"), _AT_EMPTY_PATH)
    if ret < 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EOPNOTSUPP):
            raise LinkatUnavailableError(err, os.strerror(err))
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
        verification — that is why placement is linkat(AT_EMPTY_PATH)
        from the held staged-file descriptor on Linux (round 2.13:
        fd-bound — the destination entry is created from the
        descriptor itself, never by looking up the staging name),
        and why the renameat2 fallback, used only where linkat is
        unavailable, is documented as name-based. Either way the
        staged entry leaves exactly one link and no surviving
        alias: after a linkat placement the staging name is
        unlinked before _copy_fd_verified returns; after a
        renameat2 placement the staging name was moved away. The
        copy is digest-verified (stream digest of the bytes
        written, plus a re-read from disk, both against the
        verified digest) BEFORE the original path is unlinked,
        and a failed verification deletes the copy and fails
        closed. When the caller supplies the digest of the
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
        the syscalls allow. Round 2.13 (Big Chat 2.12 review,
        P1): placement is fd-bound (linkat AT_EMPTY_PATH from
        the held staged-file descriptor), so even a same-UID
        substitute planted at the staging name cannot cause a
        wrong inode to be placed; the renameat2 fallback where
        linkat cannot exist is documented as name-based.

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
