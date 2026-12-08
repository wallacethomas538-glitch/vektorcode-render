"""Round 2.10 remediation tests (2026-12-07).

Covers the REV4 implementation: quarantine as an independent
fd-copy (no hard link anywhere), the fd-pinned identity check
before unlink, the renameat2 RENAME_NOREPLACE restore with an
fd-copy fallback, and the restore integrity-failure recovery
(preserved holding file, original availability, cleanup contract).

Labeling (kept in every test docstring, per the REV4 test plan):
  ACTUAL    — exercises the real primitive (real syscalls, real
              filesystems, real race hooks).
  SIMULATED — forces an error path by patching a helper; the
              error path is real, the trigger is injected.
T16 is the full-suite regression: the whole suite runs after
this file, and this file's tests must pass inside it.

The race seams (_pre_copy_hook, _pre_identity_hook,
_pre_unlink_hook, _pre_move_hook, _pre_availability_hook,
_pre_cleanup_hook, _pre_cleanup_unlink_hook) default to None and
are never passed on production paths — see
test_production_paths_pass_no_test_hooks.
"""
import errno
import hashlib
import json
import os
import platform
import shutil

import pytest

from vektor_cloud import bots
from vektor_cloud.bots import scan_bytes, work_antivirus
from vektor_cloud.vektorbot_antivirus import (
    Antivirus, QuarantinePartialError, Renameat2UnavailableError,
    _RENAMEAT2_NR, _renameat2_noreplace)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


@pytest.fixture()
def avbase(tmp_path):
    return tmp_path / "base"


def _flagged_tree(tmp_path):
    """A directory containing one double-extension file."""
    root = tmp_path / "tree"
    root.mkdir()
    bad = root / "report.pdf.exe"
    bad.write_bytes(b"not a real exe")
    return root, bad


def _flagged_nested_tree(tmp_path):
    """A double-extension file inside a nested directory."""
    root = tmp_path / "tree"
    sub = root / "sub"
    sub.mkdir(parents=True)
    bad = sub / "report.pdf.exe"
    bad.write_bytes(b"not a real exe")
    return root, sub, bad


def _quarantine_flagged(tmp_path, avbase):
    """Scan and quarantine one flagged file; returns (av, bad, finding, entry)."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    entry = av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    return av, bad, finding, entry


def _quarantine_and_swap(tmp_path, avbase):
    """Quarantine one flagged file and prepare a substitute.

    Returns (av, bad, finding, entry, substitute_path, substitute_digest).
    The substitute is NOT placed yet — each test swaps it in through
    its own hook.
    """
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)
    substitute = tmp_path / "substitute.bin"
    substitute.write_bytes(b"SUBSTITUTE-BYTES-0123456789" * 4)
    sub_digest = hashlib.sha256(substitute.read_bytes()).hexdigest()
    return av, bad, finding, entry, substitute, sub_digest

def _exdev_for_move_only(entry_name):
    """A _renameat2_noreplace stand-in that fails ONLY the restore
    move with EXDEV (cross-filesystem quarantine -> destination).
    The round 2.13 helper places from the held staged-file
    descriptor via linkat(AT_EMPTY_PATH) and never calls
    _renameat2_noreplace for placement, so the selective patch
    only affects the restore move; any other renameat2 caller
    still uses the real syscall."""
    from vektor_cloud import vektorbot_antivirus as _avmod
    real = _avmod._renameat2_noreplace

    def selective(src_dir_fd, src_name, dst_dir_fd, dst_name):
        if src_name == entry_name:
            raise OSError(errno.EXDEV, os.strerror(errno.EXDEV))
        return real(src_dir_fd, src_name, dst_dir_fd, dst_name)

    return selective



def _ctx(bot_id, tmp_path, av, approved=False):
    """A BotContext whose only backend is the antivirus one."""
    sink_calls = []

    def sink(action, detail, sensitive=False, approved=False):
        sink_calls.append(action)
        return f"r{len(sink_calls)}"

    return bots.BotContext(
        bots.BOTS[bot_id], sandbox_root=tmp_path,
        antivirus=av, receipt_sink=sink, approved=approved)


# ---------------------------------------------------------------------------
# T1 / T1b — surviving hard links
# ---------------------------------------------------------------------------

def test_quarantine_copy_survives_hard_link_mutation(tmp_path, avbase):
    """T1 (ACTUAL). A hard link created AFTER verification must not
    corrupt the quarantine: the copy is independent, so a write
    through the surviving link after quarantine cannot change the
    quarantined bytes.

    Control: this test FAILS on a linkat-based implementation, where
    the quarantined name shares the original inode and the write
    through the link mutates the "quarantined" bytes.
    """
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    link = tmp_path / "hard-link.bin"
    held = None

    def create_link():
        nonlocal held
        os.link(bad, link)
        # A second writable fd, kept open so the mutation is possible
        # even after the original path is unlinked.
        held = os.open(link, os.O_RDWR)

    entry = av.quarantine(str(bad), finding["reasons"],
                          finding["sha256"], _pre_copy_hook=create_link)
    assert entry["status"] == "quarantined"
    assert entry["method"] == "fd-copy"
    assert entry["nlink_at_identity_check"] == 2
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    # Mutate the ORIGINAL inode through the surviving link.
    os.pwrite(held, b"MUTATED", 0)
    os.close(held)
    # The quarantine copy is a different inode: untouched.
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    assert not bad.exists()


def test_quarantine_refuses_link_created_before_verification(tmp_path, avbase):
    """T1b (ACTUAL). A hard link created BEFORE verification is still
    refused by open_verified (nlink>1): the link-count policy at
    verification time is unchanged by REV4."""
    root, bad = _flagged_tree(tmp_path)
    os.link(bad, tmp_path / "hard-link.bin")
    av = Antivirus(base_dir=avbase)
    # The scan skips multi-link files, so no finding exists to
    # quarantine from — call quarantine directly with the digest.
    digest = hashlib.sha256(bad.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="cannot quarantine"):
        av.quarantine(str(bad), ["double extension"], digest)
    assert bad.exists()
    assert av.quarantine_manifest() == []
    assert not list(av.quarantine_dir.iterdir())


# ---------------------------------------------------------------------------
# T2 — mutation through an open writable fd
# ---------------------------------------------------------------------------

def test_quarantine_copy_survives_open_writable_fd(tmp_path, avbase):
    """T2 (ACTUAL). A writable fd opened before quarantine, written
    AFTER quarantine, must not change the quarantined bytes: the
    copy is independent of the original inode."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    wfd = os.open(bad, os.O_RDWR)
    entry = av.quarantine(str(bad), finding["reasons"],
                          finding["sha256"])
    assert entry["status"] == "quarantined"
    qpath = av.quarantine_dir / entry["quarantined_name"]
    os.pwrite(wfd, b"MUTATED", 0)
    os.close(wfd)
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    assert not bad.exists()


def test_quarantine_mid_copy_mutation_fails_closed(tmp_path, avbase):
    """T2 variant (ACTUAL). A deterministic mid-copy mutation: the
    file is larger than one 64KB chunk, and a hook writes into
    bytes the copy has not read yet. The stream digest must diverge
    from the verified digest, the dest must be deleted, the
    original untouched, and the manifest empty."""
    root = tmp_path / "tree"
    root.mkdir()
    bad = root / "report.pdf.exe"
    payload = b"A" * 70000 + b"B" * 70000 + b"C" * 70000
    bad.write_bytes(payload)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]

    def mutate_unread():
        # Offset 100000 is in chunk 2 — not yet read when the hook
        # fires after chunk 1 is written.
        fd = os.open(bad, os.O_RDWR)
        try:
            os.pwrite(fd, b"MUTATED-UNREAD-BYTES", 100000)
        finally:
            os.close(fd)

    with pytest.raises(ValueError, match="quarantine refused"):
        av.quarantine(str(bad), finding["reasons"], finding["sha256"],
                      _pre_copy_hook=mutate_unread)
    # The hook's mutation IS present in the original — the race was
    # real. The quarantine still failed closed: no dest, no manifest.
    marker = b"MUTATED-UNREAD-BYTES"
    assert bad.read_bytes()[100000:100000 + len(marker)] == marker
    assert not list(av.quarantine_dir.iterdir())
    assert av.quarantine_manifest() == []


# ---------------------------------------------------------------------------
# T3 — swap around the unlink
# ---------------------------------------------------------------------------

def test_quarantine_partial_on_swap_before_identity_check(tmp_path, avbase):
    """T3a (ACTUAL). If the original path is swapped for a substitute
    BEFORE the identity check, quarantine is partial: the verified
    copy is retained, the manifest records quarantine_partial, the
    substitute is untouched, and QuarantinePartialError is raised."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    innocent = tmp_path / "innocent.txt"
    innocent.write_bytes(b"innocent\n")

    def swap():
        os.replace(innocent, bad)

    with pytest.raises(QuarantinePartialError, match="quarantine partial") as excinfo:
        av.quarantine(str(bad), finding["reasons"], finding["sha256"],
                      _pre_identity_hook=swap)
    assert excinfo.value.entry["status"] == "quarantine_partial"
    manifest = av.quarantine_manifest()
    assert len(manifest) == 1
    entry = manifest[0]
    assert entry["status"] == "quarantine_partial"
    assert entry["method"] == "fd-copy"
    assert entry["nlink_at_identity_check"] == 1
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    # The substitute was not unlinked — the original path still names it.
    assert bad.read_bytes() == b"innocent\n"


def test_quarantine_check_to_unlink_race_is_undetected(tmp_path, avbase):
    """T3b (ACTUAL). If the original path is swapped BETWEEN the
    identity check and the unlink, the swap is NOT detected: the
    check-to-unlink pair is not atomic, and the substitute is
    removed. The operation reports SUCCESS — no false detection
    claim is made about a race the design cannot see."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    innocent = tmp_path / "innocent.txt"
    innocent.write_bytes(b"innocent\n")

    def swap():
        os.replace(innocent, bad)

    entry = av.quarantine(str(bad), finding["reasons"],
                          finding["sha256"], _pre_unlink_hook=swap)
    assert entry["status"] == "quarantined"
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    # The TEST proves the substitute was the thing removed.
    assert not bad.exists()

# ---------------------------------------------------------------------------
# T4 / T5 — parent-directory replacement
# ---------------------------------------------------------------------------


def test_quarantine_parent_dir_replacement(tmp_path, avbase):
    """T4 (ACTUAL). If the parent directory is replaced mid-quarantine
    (renamed away, a new one created with an innocent file at the
    same name), the held parent fd still pins the ORIGINAL directory:
    the original file is unlinked from it and the innocent file is
    untouched."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    innocent = tmp_path / "innocent.txt"
    innocent.write_bytes(b"innocent\n")

    def replace_parent():
        os.rename(root, tmp_path / "tree_old")
        new_root = tmp_path / "tree"
        new_root.mkdir()
        os.replace(innocent, new_root / "report.pdf.exe")

    entry = av.quarantine(str(bad), finding["reasons"],
                          finding["sha256"], _pre_copy_hook=replace_parent)
    assert entry["status"] == "quarantined"
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    # The original file was removed from the ORIGINAL directory.
    assert not (tmp_path / "tree_old" / "report.pdf.exe").exists()
    # The innocent file in the NEW directory is untouched.
    assert (tmp_path / "tree" / "report.pdf.exe").read_bytes() == b"innocent\n"


def test_restore_parent_dir_replacement(tmp_path, avbase):
    """T5 (ACTUAL). If the destination's parent directory is replaced
    mid-restore (renamed away, a new one created with an innocent
    file at the same name), the held parent fd still pins the
    ORIGINAL directory: the restored file lands in the original
    directory and the innocent file is untouched."""
    root, sub, bad = _flagged_nested_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    entry = av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    innocent = tmp_path / "innocent.txt"
    innocent.write_bytes(b"innocent\n")

    def replace_parent():
        os.rename(sub, tmp_path / "tree" / "sub_old")
        new_sub = tmp_path / "tree" / "sub"
        new_sub.mkdir()
        os.replace(innocent, new_sub / "report.pdf.exe")

    restored = av.restore(entry["quarantined_name"],
                          _pre_move_hook=replace_parent)
    assert restored["method"] == "renameat2"
    # The restored file landed in the ORIGINAL directory (now sub_old).
    assert (tmp_path / "tree" / "sub_old" / "report.pdf.exe").read_bytes() == b"not a real exe"
    # The innocent file in the NEW directory is untouched.
    assert (tmp_path / "tree" / "sub" / "report.pdf.exe").read_bytes() == b"innocent\n"
    assert av.quarantine_manifest()[0]["status"] == "restored"


# ---------------------------------------------------------------------------
# T6 — src substitution during restore, and the recovery
# ---------------------------------------------------------------------------

def test_restore_src_substitution_renameat2(tmp_path, avbase):
    """T6 (ACTUAL). If the quarantined src is swapped for a substitute
    before the renameat2 move, the post-move verification must catch
    it: restore is refused, the entry becomes restore_integrity_failed
    (never left as "quarantined"), the holding file preserves the
    substitute's bytes, and the original is not available."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)

    def swap():
        os.replace(substitute, av.quarantine_dir / entry["quarantined_name"])

    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"], _pre_move_hook=swap)
    manifest = av.quarantine_manifest()
    assert len(manifest) == 1
    rec = manifest[0]
    assert rec["status"] == "restore_integrity_failed"
    assert rec["expected_sha256"] == finding["sha256"]
    assert rec["observed_sha256"] == sub_digest
    assert rec["preserved_as"] is not None
    assert rec["preserved_as"].startswith("integrity-failed_")
    holding = av.quarantine_dir / rec["preserved_as"]
    assert hashlib.sha256(holding.read_bytes()).hexdigest() == sub_digest
    assert rec["original_available"] is False
    assert rec["dest_cleanup"] == "removed"
    assert not bad.exists()


def test_restore_src_substitution_copy_fallback(tmp_path, avbase, monkeypatch):
    """T6 (SIMULATED). With renameat2 forced to fail EXDEV, the
    fd-copy fallback reads from the HELD src fd — so a src swapped
    before the move cannot corrupt the restore: the restored bytes
    ARE the verified bytes, and the substitute (now at the src
    name) is unlinked as the src."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)

    def swap():
        os.replace(substitute, av.quarantine_dir / entry["quarantined_name"])

    monkeypatch.setattr("vektor_cloud.vektorbot_antivirus._renameat2_noreplace",
                        _exdev_for_move_only(entry["quarantined_name"]))
    restored = av.restore(entry["quarantined_name"], _pre_move_hook=swap)
    assert restored["method"] == "fd-copy"
    assert restored["sha256"] == finding["sha256"]
    assert bad.read_bytes() == b"not a real exe"
    # The substitute was unlinked as the src name; nothing of it remains.
    assert not (av.quarantine_dir / entry["quarantined_name"]).exists()
    assert av.quarantine_manifest()[0]["status"] == "restored"


def test_restore_integrity_failure_recovery(tmp_path, avbase):
    """T6c (ACTUAL). Post-move mismatch on the renameat2 path: the
    holding file is verified against the observed dest digest
    (preserved_as set only after that check), the dest is cleaned
    up, and the entry records the full recovery record."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)

    def swap():
        os.replace(substitute, av.quarantine_dir / entry["quarantined_name"])

    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"], _pre_move_hook=swap)
    rec = av.quarantine_manifest()[0]
    assert rec["status"] == "restore_integrity_failed"
    assert rec["observed_sha256"] == sub_digest
    assert rec["preserved_as"] is not None
    holding = av.quarantine_dir / rec["preserved_as"]
    # preserved_as was set only after the holding file was reopened
    # and hashed from disk against the observed digest.
    assert hashlib.sha256(holding.read_bytes()).hexdigest() == sub_digest
    assert rec["original_available"] is False
    assert rec["original_sha256"] is None
    assert rec["dest_cleanup"] == "removed"
    assert not bad.exists()


def test_restore_integrity_failure_original_available(tmp_path, avbase):
    """T6c variant (ACTUAL). If the original bytes are back at the
    recorded quarantine name before the availability check, the
    recovery records original_available true with the matching
    digest — pathname existence alone is never enough."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)

    def swap():
        os.replace(substitute, av.quarantine_dir / entry["quarantined_name"])

    def put_back():
        (av.quarantine_dir / entry["quarantined_name"]).write_bytes(
            b"not a real exe")

    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"], _pre_move_hook=swap,
                   _pre_availability_hook=put_back)
    rec = av.quarantine_manifest()[0]
    assert rec["status"] == "restore_integrity_failed"
    assert rec["original_available"] is True
    assert rec["original_sha256"] == finding["sha256"]
    assert rec["preserved_as"] is not None
    assert rec["dest_cleanup"] == "removed"


def test_restore_cleanup_skipped_on_basename_change(tmp_path, avbase):
    """T6d (ACTUAL). If the dest basename is swapped for a substitute
    BEFORE the cleanup identity check, cleanup is skipped: the
    substitute is left in place and dest_cleanup says so."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)
    innocent = tmp_path / "innocent.txt"
    innocent.write_bytes(b"innocent\n")

    def swap_src():
        os.replace(substitute, av.quarantine_dir / entry["quarantined_name"])

    def swap_dest():
        os.replace(innocent, bad)

    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"], _pre_move_hook=swap_src,
                   _pre_cleanup_hook=swap_dest)
    rec = av.quarantine_manifest()[0]
    assert rec["status"] == "restore_integrity_failed"
    assert rec["dest_cleanup"] == ("skipped: basename changed after "
                                   "verification; entry left in place")
    # The substitute was NOT removed.
    assert bad.read_bytes() == b"innocent\n"
    holding = av.quarantine_dir / rec["preserved_as"]
    assert hashlib.sha256(holding.read_bytes()).hexdigest() == sub_digest


def test_restore_cleanup_race_is_undetected(tmp_path, avbase):
    """T6e (ACTUAL). If the dest basename is swapped BETWEEN the
    cleanup identity check and the unlink, the swap is NOT detected:
    the substitute is removed and dest_cleanup records "removed".
    The operation reports the refusal — no false detection claim is
    made about a race the design cannot see."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)
    innocent = tmp_path / "innocent.txt"
    innocent.write_bytes(b"innocent\n")

    def swap_src():
        os.replace(substitute, av.quarantine_dir / entry["quarantined_name"])

    def swap_dest():
        os.replace(innocent, bad)

    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"], _pre_move_hook=swap_src,
                   _pre_cleanup_unlink_hook=swap_dest)
    rec = av.quarantine_manifest()[0]
    assert rec["status"] == "restore_integrity_failed"
    assert rec["dest_cleanup"] == "removed"
    # The TEST proves the substitute was the thing removed.
    assert not bad.exists()
    holding = av.quarantine_dir / rec["preserved_as"]
    assert hashlib.sha256(holding.read_bytes()).hexdigest() == sub_digest


def test_restore_preservation_failure_simulated(tmp_path, avbase, monkeypatch):
    """T6f (SIMULATED). If the holding copy fails, preserved_as
    stays null, the failure reason is recorded, and the observed
    digest is retained — the entry never claims a preservation
    that did not happen."""
    av, bad, finding, entry, substitute, sub_digest = _quarantine_and_swap(
        tmp_path, avbase)

    def swap():
        os.replace(substitute, av.quarantine_dir / entry["quarantined_name"])

    def raise_nospc(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))

    monkeypatch.setattr("vektor_cloud.vektorbot_antivirus._copy_fd_verified",
                        raise_nospc)
    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"], _pre_move_hook=swap)
    rec = av.quarantine_manifest()[0]
    assert rec["status"] == "restore_integrity_failed"
    assert rec["preserved_as"] is None
    assert "preservation failed" in (rec.get("preservation_failure") or "")
    assert rec["observed_sha256"] == sub_digest
    assert rec["dest_cleanup"] == "removed"

# ---------------------------------------------------------------------------
# T7 / T8 / T9 / T10 / T11 — destination and source guards
# ---------------------------------------------------------------------------


def test_restore_refuses_existing_destination(tmp_path, avbase):
    """T7 (ACTUAL). A planted file at the destination must not be
    overwritten: renameat2 RENAME_NOREPLACE refuses, both files
    are preserved, and the manifest is untouched."""
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)
    bad.write_bytes(b"planted-victim-bytes")
    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"])
    assert bad.read_bytes() == b"planted-victim-bytes"
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    assert av.quarantine_manifest()[0]["status"] == "quarantined"


def test_restore_refuses_symlink_destination(tmp_path, avbase):
    """T8 (ACTUAL). A symlink planted at the destination must not be
    followed or overwritten: the rename refuses, the symlink and its
    target are untouched, and the src is preserved."""
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"victim-bytes")
    os.symlink(victim, bad)
    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"])
    assert os.path.islink(bad)
    assert victim.read_bytes() == b"victim-bytes"
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    assert av.quarantine_manifest()[0]["status"] == "quarantined"


def test_restore_refuses_directory_destination(tmp_path, avbase):
    """T9 (ACTUAL). A directory at the destination must not be
    replaced: the rename refuses, the directory is untouched, and
    the src is preserved."""
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)
    bad.mkdir()
    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"])
    assert bad.is_dir()
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    assert av.quarantine_manifest()[0]["status"] == "quarantined"


def test_restore_legitimate(tmp_path, avbase):
    """T10 (ACTUAL). A legitimate restore puts the original bytes
    back at the original path, via the real renameat2 syscall,
    and marks the manifest entry restored."""
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)
    restored = av.restore(entry["quarantined_name"])
    assert restored["method"] == "renameat2"
    assert restored["sha256"] == finding["sha256"]
    assert bad.read_bytes() == b"not a real exe"
    assert not (av.quarantine_dir / entry["quarantined_name"]).exists()
    assert av.quarantine_manifest()[0]["status"] == "restored"


def test_restore_refuses_tampered_source(tmp_path, avbase):
    """T11 (ACTUAL). If the quarantined bytes no longer match the
    manifest digest, restore is refused and the src is preserved
    for inspection — nothing is restored from tampered bytes."""
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)
    qpath = av.quarantine_dir / entry["quarantined_name"]
    qpath.write_bytes(b"tampered-bytes")
    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"])
    assert qpath.read_bytes() == b"tampered-bytes"
    assert not bad.exists()
    assert av.quarantine_manifest()[0]["status"] == "quarantined"


# ---------------------------------------------------------------------------
# T12 — cross-filesystem fallback
# ---------------------------------------------------------------------------

def test_restore_cross_fs_fallback_real(tmp_path, avbase):
    """T12 (ACTUAL). With the quarantine on /dev/shm (tmpfs) and the
    original on the tmp_path filesystem, renameat2 fails EXDEV for
    real and the fd-copy fallback restores the bytes. Skipped when
    /dev/shm is unavailable or on the same filesystem."""
    if not os.path.isdir("/dev/shm"):
        pytest.skip("/dev/shm is not available")
    shm = os.stat("/dev/shm")
    if shm.st_dev == os.stat(tmp_path).st_dev:
        pytest.skip("/dev/shm is on the same filesystem as tmp_path")
    base = os.path.join("/dev/shm", f"vektor-av-test-{os.getpid()}")
    os.mkdir(base)
    try:
        av = Antivirus(base_dir=base)
        root, bad = _flagged_tree(tmp_path)
        report = av.scan(root, engine="builtin")
        finding = report["findings"][0]
        entry = av.quarantine(str(bad), finding["reasons"],
                              finding["sha256"])
        restored = av.restore(entry["quarantined_name"])
        assert restored["method"] == "fd-copy"
        assert bad.read_bytes() == b"not a real exe"
        assert av.quarantine_manifest()[0]["status"] == "restored"
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_restore_cross_fs_fallback_simulated(tmp_path, avbase, monkeypatch):
    """T12 (SIMULATED). With renameat2 patched to raise EXDEV, the
    fd-copy fallback copies from the held src fd, verifies the
    dest, and only then unlinks the src."""
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)

    monkeypatch.setattr("vektor_cloud.vektorbot_antivirus._renameat2_noreplace",
                        _exdev_for_move_only(entry["quarantined_name"]))
    restored = av.restore(entry["quarantined_name"])
    assert restored["method"] == "fd-copy"
    assert restored["sha256"] == finding["sha256"]
    assert bad.read_bytes() == b"not a real exe"
    assert not (av.quarantine_dir / entry["quarantined_name"]).exists()
    assert av.quarantine_manifest()[0]["status"] == "restored"


def test_restore_cross_fs_fallback_refuses_planted_dest(tmp_path, avbase,
                                                        monkeypatch):
    """T12 (SIMULATED). The copy fallback must also refuse a planted
    destination: O_EXCL creation fails, both files are preserved,
    and the manifest is untouched."""
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)
    bad.write_bytes(b"planted-victim-bytes")

    monkeypatch.setattr("vektor_cloud.vektorbot_antivirus._renameat2_noreplace",
                        _exdev_for_move_only(entry["quarantined_name"]))
    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"])
    assert bad.read_bytes() == b"planted-victim-bytes"
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    assert av.quarantine_manifest()[0]["status"] == "quarantined"


# ---------------------------------------------------------------------------
# T13 / T14 / T15 — parent symlink, dest collision, arch table
# ---------------------------------------------------------------------------

def test_restore_refuses_symlink_in_parent(tmp_path, avbase):
    """T13 (ACTUAL). A symlink planted in the destination's parent
    chain must not be followed: the fd-pinned walk refuses it,
    nothing is restored, and the src is preserved."""
    root, sub, bad = _flagged_nested_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    entry = av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    os.rename(sub, tmp_path / "tree" / "sub_real")
    real_sub = tmp_path / "tree" / "sub_real"
    os.symlink(real_sub, sub)
    with pytest.raises(ValueError, match="restore refused"):
        av.restore(entry["quarantined_name"])
    assert not list(real_sub.iterdir())
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    assert av.quarantine_manifest()[0]["status"] == "quarantined"


def test_quarantine_dest_name_collision(tmp_path, avbase):
    """T14 (ACTUAL). A planted file at the would-be quarantine name
    must not be overwritten: the copy retries with a counter
    suffix and the planted file is untouched."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    qname = f"{finding['sha256'][:16]}_{bad.name}"
    planted = av.quarantine_dir / qname
    planted.write_bytes(b"planted-quarantine-bytes")
    entry = av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    assert entry["status"] == "quarantined"
    assert entry["quarantined_name"] != qname
    assert planted.read_bytes() == b"planted-quarantine-bytes"
    qpath = av.quarantine_dir / entry["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding["sha256"]
    assert not bad.exists()


def test_quarantine_same_file_twice(tmp_path, avbase):
    """T14 (ACTUAL). Quarantining the same file twice (scan again
    after the first restore) records two entries: the first
    restored, the second quarantined. The quarantined name is
    reused — it is free, because the restore unlinked the first
    copy — and the second copy still holds the verified bytes."""
    av, bad, finding, entry = _quarantine_flagged(tmp_path, avbase)
    av.restore(entry["quarantined_name"])
    root = tmp_path / "tree"
    report = av.scan(root, engine="builtin")
    assert len(report["findings"]) == 1
    finding2 = report["findings"][0]
    entry2 = av.quarantine(str(bad), finding2["reasons"],
                           finding2["sha256"])
    assert entry2["status"] == "quarantined"
    # Same name, reused: the first copy was unlinked by the restore.
    assert entry2["quarantined_name"] == entry["quarantined_name"]
    qpath = av.quarantine_dir / entry2["quarantined_name"]
    assert hashlib.sha256(qpath.read_bytes()).hexdigest() == finding2["sha256"]
    manifest = av.quarantine_manifest()
    assert len(manifest) == 2
    assert manifest[0]["status"] == "restored"
    assert manifest[1]["status"] == "quarantined"


def test_renameat2_wrapper_rejects_unknown_arch(monkeypatch):
    """T15 (SIMULATED). An architecture not in the syscall table
    must fail closed — never guess a syscall number."""
    monkeypatch.setattr(platform, "machine", lambda: "riscv64")
    with pytest.raises(Renameat2UnavailableError, match="unknown architecture"):
        _renameat2_noreplace(0, "a", 0, "b")


def test_renameat2_table_maps_current_arch():
    """T15 (ACTUAL). The syscall number selected for the current
    architecture must be the expected one (316 on x86_64, 276 on
    aarch64). Skipped on architectures outside the table."""
    expected = {"x86_64": 316, "aarch64": 276}.get(platform.machine())
    if expected is None:
        pytest.skip(
            f"current arch {platform.machine()} is not in the renameat2 table")
    assert _RENAMEAT2_NR[platform.machine()] == expected

# ---------------------------------------------------------------------------
# Caller wiring (bots.py) and the seam contract
# ---------------------------------------------------------------------------


def test_work_antivirus_records_quarantine_partial(tmp_path, avbase,
                                                   monkeypatch):
    """Caller wiring (SIMULATED). When a quarantine raises
    QuarantinePartialError, work_antivirus records it in an additive
    quarantine_partial list, names it in the summary, and does NOT
    count it as a refusal."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    ctx = _ctx("antivirus", tmp_path, av, approved=True)
    entry = {"quarantined_name": "partial_1", "status": "quarantine_partial"}

    def raise_partial(path, reasons, expected_sha256=None, **_kwargs):
        raise QuarantinePartialError(
            "quarantine partial for %s: identity check failed" % path, entry)

    monkeypatch.setattr(av, "quarantine", raise_partial)
    result = work_antivirus(ctx, "scan it",
                            {"path": str(root), "quarantine": True})
    assert len(result["quarantine_partial"]) == 1
    assert result["quarantine_partial"][0]["path"] == str(bad)
    assert result["quarantine_partial"][0]["entry"] == entry
    assert result["quarantine_refused"] == []
    assert "1 quarantine partial" in result["summary"]


def test_scan_bytes_partial_quarantine(tmp_path, avbase, monkeypatch):
    """Caller wiring (SIMULATED). When a staged quarantine raises
    QuarantinePartialError, scan_bytes reports the download as
    infected with the partial entry as the quarantine record, and
    does NOT delete the staged copy."""
    av = Antivirus(base_dir=avbase)
    entry = {"quarantined_name": "partial_1", "status": "quarantine_partial"}

    def raise_partial(path, reasons, expected_sha256=None, **_kwargs):
        raise QuarantinePartialError(
            "quarantine partial for %s: identity check failed" % path, entry)

    monkeypatch.setattr(av, "quarantine", raise_partial)
    result = scan_bytes(b"MZ" + b"\x00" * 10, "notes.txt", av)
    assert result["status"] == "infected"
    assert result["quarantined"] == entry


def test_production_paths_pass_no_test_hooks(tmp_path, avbase, monkeypatch):
    """Seam contract (ACTUAL). The production call paths
    (work_antivirus and scan_bytes) must never pass a test hook:
    a spy on av.quarantine that records its kwargs must see no
    _pre_* hook argument on either path. The seams exist only so
    tests can inject races deterministically."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    seen_kwargs = []
    real_quarantine = av.quarantine

    def spy_quarantine(path, reasons, expected_sha256=None, **kwargs):
        seen_kwargs.append(kwargs)
        return real_quarantine(path, reasons, expected_sha256, **kwargs)

    monkeypatch.setattr(av, "quarantine", spy_quarantine)
    ctx = _ctx("antivirus", tmp_path, av, approved=True)
    result = work_antivirus(ctx, "scan it",
                            {"path": str(root), "quarantine": True})
    assert result["quarantined"], "work_antivirus must quarantine the file"
    assert seen_kwargs, "the spy must have observed a quarantine call"
    assert not any(k.startswith("_pre_") for kw in seen_kwargs for k in kw), (
        "production path passed a test hook: %r" % (seen_kwargs,))
    # The scan_bytes path, with a fresh flagged file to quarantine.
    av.restore(result["quarantined"][0]["quarantined_name"])
    scan_bytes(b"MZ" + b"\x00" * 10, "notes.txt", av)
    assert not any(k.startswith("_pre_") for kw in seen_kwargs for k in kw), (
        "production path passed a test hook: %r" % (seen_kwargs,))

# ---------------------------------------------------------------------------
# Dashboard render (Round 2.10 additional scope)
# ---------------------------------------------------------------------------


def test_dashboard_renders_quarantine_partial_distinctly(tmp_path, avbase,
                                                         monkeypatch):
    """Dashboard render (SIMULATED trigger, REAL render path).

    The in-repo dashboard (app.py + static/) consumes work_antivirus
    results two ways: the summary string (embedded in the chat reply
    via chat_dispatch's result_summary) and the raw result dict
    (returned by POST /api/bots/approve as JSON). A partial
    quarantine must render distinctly in BOTH: the summary names
    "1 quarantine partial" and does NOT claim "1 quarantined", the
    result dict carries the quarantine_partial list, and the whole
    approval payload is JSON-serializable — it must not break the
    dashboard response.

    The antivirus bot requires approval, so the dashboard path is
    dispatch (stages) then approve_staged (executes) — the same
    path POST /api/bots/dispatch + POST /api/bots/approve take.
    """
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    entry = {"quarantined_name": "partial_1", "status": "quarantine_partial"}

    def raise_partial(path, reasons, expected_sha256=None, **_kwargs):
        raise QuarantinePartialError(
            "quarantine partial for %s: identity check failed" % path, entry)

    monkeypatch.setattr(av, "quarantine", raise_partial)
    sink_calls = []

    def sink(action, detail, sensitive=False, approved=False):
        sink_calls.append(action)
        return f"r{len(sink_calls)}"

    staged = bots.dispatch("scan it", bot_id="antivirus",
                           params={"path": str(root), "quarantine": True},
                           sandbox_root=tmp_path, antivirus=av,
                           receipt_sink=sink)
    assert staged["status"] == "staged_for_approval", staged
    approved = bots.approve_staged(staged["staged_id"],
                                   "vc-auth:testapprover",
                                   sandbox_root=tmp_path, antivirus=av,
                                   receipt_sink=sink)
    assert approved["executed"] is True, approved
    result = approved["result"]
    # The dashboard-visible summary names the partial and does not
    # claim a successful quarantine.
    assert "1 quarantine partial" in result["summary"]
    assert "1 quarantined" not in result["summary"]
    assert result["quarantined"] == []
    assert result["quarantine_refused"] == []
    assert len(result["quarantine_partial"]) == 1
    assert result["quarantine_partial"][0]["path"] == str(bad)
    assert result["quarantine_partial"][0]["entry"] == entry
    # The exact payload POST /api/bots/approve returns must serialize
    # — a non-serializable value would break the dashboard response.
    json.dumps(approved)


def test_dashboard_chat_path_stages_antivirus(tmp_path, avbase):
    """Dashboard chat path (ACTUAL). A chat message asking for a
    virus scan routes to the antivirus bot and STAGES it (the bot
    requires approval) — the chat reply never claims a scan ran
    before approval, and the staged record is JSON-serializable
    for the dashboard."""
    out = bots.chat_dispatch("scan these files for viruses",
                             sandbox_root=tmp_path,
                             antivirus=Antivirus(base_dir=avbase))
    assert out["bot"] == "antivirus"
    assert out["status"] == "staged_for_approval"
    assert out["executed"] is False
    assert out.get("staged_id")
    json.dumps(out)
