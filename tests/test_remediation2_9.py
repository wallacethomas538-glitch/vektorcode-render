"""Round 2.9 remediation tests — Big Chat's round 2.8 review,
remaining requirement 1: the quarantine path-swap exposure.

Earlier rounds verified the SCANNED object (open_verified +
sha256_of_fd) but quarantine() then re-read and moved the file BY
PATH, so a swap between scan and quarantine could move the wrong
file. Quarantine now re-verifies the object immediately before the
move (open_verified + digest of the open descriptor) and — when the
caller passes the digest of the object it actually scanned —
refuses the move, fail closed, on any mismatch. These tests prove
a swapped path is NOT moved, the innocent file stays put, and the
legitimate quarantine/restore flow still works.
"""

import hashlib
import os
from pathlib import Path

import pytest

from vektor_cloud import bots
from vektor_cloud.bots import scan_bytes, work_antivirus
from vektor_cloud.vektorbot_antivirus import Antivirus


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


@pytest.fixture
def avbase(tmp_path):
    base = tmp_path / "avbase"
    base.mkdir()
    return base


def _ctx(bot_id, tmp_path, av, approved=False):
    sink_calls = []

    def sink(action, detail, sensitive=False, approved=False):
        sink_calls.append(action)
        return f"r{len(sink_calls)}"

    return bots.BotContext(
        bots.BOTS[bot_id], sandbox_root=tmp_path,
        antivirus=av, receipt_sink=sink, approved=approved)


def _flagged_tree(tmp_path):
    """A tree with one flagged file; returns (root, bad, finding)."""
    root = tmp_path / "tree"
    root.mkdir()
    bad = root / "report.pdf.exe"
    bad.write_bytes(b"not a real exe")
    return root, bad


def test_quarantine_refuses_swapped_path(tmp_path, avbase):
    """The core swap: a different file is renamed onto the flagged
    path between scan and quarantine. The innocent file must NOT be
    moved, and nothing may be recorded as quarantined."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    innocent = tmp_path / "innocent.txt"
    innocent.write_bytes(b"innocent\n")
    os.replace(innocent, bad)  # path swap: same name, different file
    with pytest.raises(ValueError, match="quarantine refused"):
        av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    assert bad.read_bytes() == b"innocent\n"
    assert list(av.quarantine_dir.iterdir()) == []
    assert av.quarantine_manifest() == []


def test_quarantine_moves_verified_file_when_digest_matches(tmp_path, avbase):
    """Legitimate case preserved: unchanged file, matching digest —
    moved aside, manifest carries the scanned digest, restore works."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    entry = av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    assert not bad.exists()
    assert (av.quarantine_dir / entry["quarantined_name"]).exists()
    assert entry["sha256"] == finding["sha256"]
    assert entry["sha256"] == hashlib.sha256(b"not a real exe").hexdigest()
    restored = av.restore(entry["quarantined_name"])
    assert restored["restored_to"] == str(bad)
    assert bad.read_bytes() == b"not a real exe"


def test_quarantine_without_expected_digest_moves_current_object(
        tmp_path, avbase):
    """Direct calls without a scanned digest still get the
    verified-object check: the manifest digest is the digest of the
    object actually opened, never a path-based re-read."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    entry = av.quarantine(str(bad), [{"severity": "medium", "reason": "t"}])
    assert not bad.exists()
    assert entry["sha256"] == hashlib.sha256(b"not a real exe").hexdigest()


def test_quarantine_refuses_symlink_swap(tmp_path, avbase):
    """Swap via symlink: the flagged path is replaced by a symlink
    to an innocent file. open_verified refuses the symlink, so
    quarantine refuses and the innocent target is untouched."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    finding = report["findings"][0]
    innocent = tmp_path / "innocent.txt"
    innocent.write_bytes(b"innocent\n")
    os.remove(bad)
    os.symlink(innocent, bad)
    with pytest.raises(ValueError, match="cannot quarantine"):
        av.quarantine(str(bad), finding["reasons"], finding["sha256"])
    assert innocent.read_bytes() == b"innocent\n"
    assert list(av.quarantine_dir.iterdir()) == []
    assert av.quarantine_manifest() == []


def test_quarantine_refuses_multi_link_file(tmp_path, avbase):
    """A hard-linked target could alias another file, so the
    verified open refuses it and quarantine refuses with it."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    alias = tmp_path / "alias.exe"
    os.link(bad, alias)
    with pytest.raises(ValueError, match="cannot quarantine"):
        av.quarantine(str(bad), [{"severity": "medium", "reason": "t"}])
    assert bad.exists()
    assert list(av.quarantine_dir.iterdir()) == []


def test_scan_bytes_quarantine_refuses_swapped_staged_file(
        tmp_path, avbase, monkeypatch):
    """scan_bytes: the staged copy is swapped after the scan. The
    result must be inconclusive (never infected, never clean),
    nothing quarantined, and the staged copy discarded."""
    av = Antivirus(base_dir=avbase)
    real_scan = av._scan_one_file

    def swapping_scan(path, engine="auto"):
        report = real_scan(path, engine=engine)
        Path(path).write_bytes(b"clean and innocent\n")
        return report

    monkeypatch.setattr(av, "_scan_one_file", swapping_scan)
    result = scan_bytes(b"MZ" + b"\x00" * 10, "notes.txt", av)
    assert result["status"] == "inconclusive"
    assert result["clean"] is False
    assert result["usable"] is False
    assert result["quarantined"] is None
    assert av.quarantine_manifest() == []
    assert list(av.quarantine_dir.iterdir()) == []
    assert not (av.base / "incoming" / "notes.txt").exists()


def test_work_antivirus_records_quarantine_refusal(
        tmp_path, avbase, monkeypatch):
    """work_antivirus: a swap between scan and quarantine is
    recorded in quarantine_refused, named in the summary, and the
    innocent file stays put."""
    root, bad = _flagged_tree(tmp_path)
    av = Antivirus(base_dir=avbase)
    ctx = _ctx("antivirus", tmp_path, av, approved=True)
    real_scan = av.scan

    def swapping_scan(target, engine="auto"):
        report = real_scan(target, engine=engine)
        innocent = tmp_path / "innocent.txt"
        innocent.write_bytes(b"innocent\n")
        os.replace(innocent, bad)
        return report

    monkeypatch.setattr(av, "scan", swapping_scan)
    result = work_antivirus(ctx, "scan it",
                            {"path": str(root), "quarantine": True})
    assert result["quarantined"] == []
    assert len(result["quarantine_refused"]) == 1
    assert result["quarantine_refused"][0]["path"] == str(bad)
    assert "1 quarantine refused" in result["summary"]
    assert bad.read_bytes() == b"innocent\n"
    assert list(av.quarantine_dir.iterdir()) == []
