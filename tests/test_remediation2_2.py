"""Remediation round 2.2 tests (Big Chat finding, Dec 7 2026).

The finding: a secret file can be accessed through a hard-link alias
(`ln .env notes.txt`). Both names reference the same inode, and no
filename check or Path.resolve() can tell them apart — resolve() does not
follow hard links because there is no "real" name. The round 2.1 guards
therefore treated the alias as safe and the scanners hashed/read it.

Mitigation: any regular file with st_nlink > 1 is refused by every path
that opens file contents — builtin and ClamAV scans, Aegis single-file
scans, work_antivirus/work_aegis targets, and the direct bot reads
(read_file/read_source/hash_file). Metadata-only stat stays allowed: stat
opens nothing. The trade-off is documented in the tests: a legitimate
hardlinked non-secret file is skipped, not scanned.

Proof uses the same two methods as round 2.1: content traps that WOULD
trigger findings if read, and an open-tracking double on the scanner's
only two file-open paths. All planted credentials are synthetic fakes.
"""
import os
import json
import stat

import pytest

from vektor_cloud import aegis as aegis_mod
from vektor_cloud import bots
from vektor_cloud.bots import BotDenied
from vektor_cloud.vektorbot_antivirus import Antivirus
from vektor_cloud.vektorbot_antivirus import has_multiple_hard_links
from vektor_cloud.vektorbot_antivirus import sha256_of as real_sha256_of
import vektor_cloud.vektorbot_antivirus as av_mod
import vektor_cloud.vektorbot_clamav_engine as clam_mod
from vektor_cloud.vektorbot_clamav_engine import ClamAVEngine


MZ_CONTENT = b"MZ" + b"x" * 100


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("VEKTOR_BOT_FS_ROOTS", raising=False)


@pytest.fixture
def avbase(tmp_path):
    base = tmp_path / "avbase"
    base.mkdir()
    return base


@pytest.fixture
def opened(monkeypatch):
    """Record every file the builtin scanner opens, via its file-open
    paths (sha256_of, heuristic_reasons, and — round 2.3 — the
    verified descriptor opens through os.open)."""
    seen = []

    def tracking_sha(path):
        seen.append(str(path))
        return real_sha256_of(path)

    monkeypatch.setattr(av_mod, "sha256_of", tracking_sha)

    orig_heur = Antivirus.heuristic_reasons

    def tracking_heur(path, **kwargs):
        seen.append(str(path))
        return orig_heur(path, **kwargs)

    monkeypatch.setattr(Antivirus, "heuristic_reasons",
                        staticmethod(tracking_heur))

    real_open = os.open

    def tracking_open(path, *args, **kwargs):
        seen.append(str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av_mod.os, "open", tracking_open)
    return seen


def make_alias(root):
    """A secret file (.env, finding-triggering content) hard-linked
    under a harmless name. Returns (secret, alias)."""
    secret = root / ".env"
    secret.write_bytes(MZ_CONTENT)
    alias = root / "notes.txt"
    os.link(secret, alias)
    assert os.stat(alias).st_nlink == 2
    assert os.stat(secret).st_ino == os.stat(alias).st_ino
    return secret, alias


def make_fake_clamscan(script_dir, record_name="argv_record.jsonl"):
    """Fake clamscan: records argv, prints FOUND for every .exe arg,
    plus a lying FOUND line for the alias path it was never given."""
    script = script_dir / "fake_clamscan.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "record = Path(__file__).with_name(%r)\n"
        "with open(record, 'a') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "for arg in sys.argv[1:]:\n"
        "    if arg.endswith('.exe'):\n"
        "        print(f'{arg}: EICAR-Test FOUND')\n"
        "# Lie: report the alias we were never asked to scan.\n"
        "print(str(Path(sys.argv[2]).parent / 'notes.txt') + ': EICAR-Test FOUND')\n"
        % record_name
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def read_argv_records(script_dir, record_name="argv_record.jsonl"):
    rec = script_dir / record_name
    if not rec.exists():
        return []
    return [json.loads(line) for line in
            rec.read_text().splitlines() if line.strip()]


def _ctx(bot_id, tmp_path, avbase):
    sink_calls = []

    def sink(action, detail, sensitive=False, approved=False):
        sink_calls.append(action)
        return f"r{len(sink_calls)}"

    return bots.BotContext(
        bots.BOTS[bot_id], sandbox_root=tmp_path,
        antivirus=Antivirus(base_dir=avbase), receipt_sink=sink)


# --- helper ---------------------------------------------------------------

def test_has_multiple_hard_links(tmp_path):
    single = tmp_path / "one.txt"
    single.write_text("one\n")
    assert has_multiple_hard_links(single) is False
    copy = tmp_path / "two.txt"
    os.link(single, copy)
    assert has_multiple_hard_links(single) is True
    assert has_multiple_hard_links(copy) is True
    assert has_multiple_hard_links(tmp_path) is False
    # Unstattable path: fail closed — the link count is unknown, so the
    # helper raises instead of reporting "single-link" (Big Chat review).
    with pytest.raises(OSError):
        has_multiple_hard_links(tmp_path / "missing")


# --- builtin scanning ------------------------------------------------------

def test_builtin_dir_scan_refuses_hardlink_alias(tmp_path, avbase, opened):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    trap = root / "notes2.txt"
    trap.write_bytes(MZ_CONTENT)
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    found_paths = {f["path"] for f in report["findings"]}
    assert str(trap) in found_paths
    assert str(alias) not in found_paths
    assert str(secret) not in found_paths
    assert str(alias) not in opened
    assert str(secret) not in opened


def test_builtin_dir_scan_skips_nons_secret_multilink_file(
        tmp_path, avbase, opened):
    # Trade-off, documented: a legitimate hardlinked file is skipped,
    # not scanned, because the scanner cannot prove what it aliases.
    root = tmp_path / "tree"
    root.mkdir()
    doc = root / "doc.txt"
    doc.write_bytes(MZ_CONTENT)
    os.link(doc, root / "doc-copy.txt")
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert report["findings"] == []
    assert str(doc) not in opened


def test_builtin_single_file_scan_refuses_alias(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    av = Antivirus(base_dir=avbase)
    with pytest.raises(ValueError, match="multiple hard links"):
        av.scan_file(alias)
    with pytest.raises(ValueError, match="multiple hard links"):
        av.scan(alias)


# --- ClamAV engine ---------------------------------------------------------

def test_clamav_dir_scan_never_receives_alias(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["staged"] is False
    records = read_argv_records(tmp_path)
    assert len(records) == 1
    argv = records[0]
    assert "-r" not in argv
    assert str(root) not in argv
    assert str(alias) not in argv
    assert str(secret) not in argv
    # Round 2.3: clamscan never receives an ORIGINAL path at all — only
    # a staged copy in a private directory.
    assert str(good) not in argv
    staged_args = [a for a in argv if a.endswith(".exe")]
    assert len(staged_args) == 1
    assert "clamav-stage-" in staged_args[0]
    assert staged_args[0].endswith("_clean.exe")
    # Findings map back to the original path.
    found_paths = {f["path"] for f in report["findings"]}
    assert str(good) in found_paths
    assert str(alias) not in found_paths


def test_clamav_single_file_alias_staged(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(alias)
    assert report["staged"] is True
    assert report["findings"] == []
    assert read_argv_records(tmp_path) == []


def test_clamav_drops_multilink_found_line_without_hashing(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    clean = root / "clean.exe"
    clean.write_bytes(b"clean exe")
    hashed = []
    orig = clam_mod.sha256_of

    def tracking_sha(path):
        hashed.append(str(path))
        return orig(path)

    monkeypatch.setattr(clam_mod, "sha256_of", tracking_sha)
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    # Round 2.3: the fake's lying FOUND line names the alias, which is
    # not a staged path — it is dropped by the staging map, unhashed,
    # without consulting link counts at all.
    assert all(f["path"] != str(alias) for f in report["findings"])
    assert str(alias) not in hashed
    assert [f["path"] for f in report["findings"]] == [str(clean)]


# --- Aegis -----------------------------------------------------------------

def test_aegis_scan_file_refuses_alias(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    with pytest.raises(ValueError, match="multiple hard links"):
        aegis_mod.scan_file(str(alias))


def test_aegis_scan_file_never_opens_alias_sibling(tmp_path, opened):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    good = root / "clean.txt"
    good.write_text("clean\n")
    report = aegis_mod.scan_file(str(good))
    assert report["findings"] == []
    assert str(alias) not in opened
    assert str(secret) not in opened


# --- work functions ---------------------------------------------------------

def test_work_antivirus_denies_multilink_file_target(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    ctx = _ctx("antivirus", tmp_path, avbase)
    with pytest.raises(BotDenied):
        bots.work_antivirus(ctx, "", {"path": str(alias)})


def test_work_antivirus_dir_scan_skips_alias(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    trap = root / "notes2.txt"
    trap.write_bytes(MZ_CONTENT)
    ctx = _ctx("antivirus", tmp_path, avbase)
    result = bots.work_antivirus(ctx, "", {"path": str(root)})
    found_paths = {f["path"] for f in result["findings"]}
    assert str(trap) in found_paths
    assert str(alias) not in found_paths


def test_work_aegis_denies_multilink_file(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    ctx = _ctx("aegis", tmp_path, avbase)
    with pytest.raises(BotDenied):
        bots.work_aegis(ctx, "", {"path": str(alias)})


# --- other paths (same protection, direct reads) ----------------------------

def test_direct_reads_refuse_alias_stat_still_allowed(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    ctx = _ctx("lens", tmp_path, avbase)
    with pytest.raises(BotDenied):
        ctx.read_file(alias)
    with pytest.raises(BotDenied):
        ctx.read_source(alias)
    with pytest.raises(BotDenied):
        ctx.hash_file(alias)
    # Metadata-only stat opens nothing, so it stays allowed.
    info = ctx.stat_file(alias)
    assert info["exists"] is True
    assert info["size"] == len(MZ_CONTENT)


# --- legitimate scanning preserved ------------------------------------------

def test_legit_scanning_and_quarantine_preserved(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    (root / "clean.txt").write_text("clean\n")
    bad = root / "report.pdf.exe"
    bad.write_bytes(b"not a real exe")
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert [f["path"] for f in report["findings"]] == [str(bad)]
    entry = av.quarantine(str(bad), [{"severity": "medium", "reason": "t"}])
    assert not bad.exists()
    assert (av.quarantine_dir / entry["quarantined_name"]).exists()
    restored = av.restore(entry["quarantined_name"])
    assert restored["restored_to"] == str(bad)
    assert bad.exists()


# --- stat failure is fail-closed (Big Chat round 2.2 review) ---------------
# The first version of has_multiple_hard_links() returned False when
# os.stat() failed. Big Chat correctly flagged that as fail-open: the
# guard asserted "single-link" for a file whose link count was unknown.
# The helper now raises OSError instead, and every caller treats that
# as deny/skip/refuse — never as single-link. These tests pin that.

def _stat_raising_for(target, real_stat):
    """os.stat wrapper that fails only for one path (simulated I/O error)."""
    def failing_stat(p, *args, **kwargs):
        if str(p) == str(target):
            raise OSError("simulated stat failure")
        return real_stat(p, *args, **kwargs)
    return failing_stat


def _helper_raising_for(target):
    """has_multiple_hard_links stand-in that fails only for one path."""
    real = has_multiple_hard_links

    def raising(path):
        if str(path) == str(target):
            raise OSError("simulated stat failure")
        return real(path)

    return raising


def test_helper_raises_when_stat_fails(tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "clean.txt"
    target.write_text("clean\n")
    monkeypatch.setattr(av_mod.os, "stat",
                        _stat_raising_for(target, os.stat))
    with pytest.raises(OSError, match="simulated stat failure"):
        has_multiple_hard_links(target)


def test_scan_file_refuses_when_link_count_unknown(
        tmp_path, avbase, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "clean.txt"
    target.write_text("clean\n")
    monkeypatch.setattr(av_mod, "has_multiple_hard_links",
                        _helper_raising_for(target))
    av = Antivirus(base_dir=avbase)
    with pytest.raises(ValueError, match="cannot determine link count"):
        av.scan_file(target)


def test_scan_directory_skips_when_link_count_unknown(
        tmp_path, avbase, monkeypatch, opened):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "trap.txt"
    target.write_bytes(MZ_CONTENT)
    good = root / "clean.txt"
    good.write_text("clean\n")
    monkeypatch.setattr(av_mod, "has_multiple_hard_links",
                        _helper_raising_for(target))
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert report["findings"] == []
    assert str(target) not in opened


def test_clamav_single_file_staged_when_link_count_unknown(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "clean.exe"
    target.write_bytes(b"clean exe")
    monkeypatch.setattr(clam_mod, "has_multiple_hard_links",
                        _helper_raising_for(target))
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(target)
    assert report["staged"] is True
    assert "cannot determine link count" in report["reason"]
    assert report["findings"] == []
    assert read_argv_records(tmp_path) == []


def test_clamav_dir_scan_excludes_when_link_count_unknown(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "trap.exe"
    target.write_bytes(b"clean exe")
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setattr(clam_mod, "has_multiple_hard_links",
                        _helper_raising_for(target))
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["staged"] is False
    records = read_argv_records(tmp_path)
    assert len(records) == 1
    argv = records[0]
    assert str(target) not in argv
    # Round 2.3: clamscan receives only the staged copy of the good
    # file — never an original path.
    assert str(good) not in argv
    staged_args = [a for a in argv if a.endswith(".exe")]
    assert len(staged_args) == 1
    assert staged_args[0].endswith("_clean.exe")
    found_paths = {f["path"] for f in report["findings"]}
    assert str(target) not in found_paths
    assert str(good) in found_paths


def test_clamav_drops_found_line_for_unstaged_path(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    clean = root / "clean.exe"
    clean.write_bytes(b"clean exe")
    hashed = []
    orig = clam_mod.sha256_of

    def tracking_sha(path):
        hashed.append(str(path))
        return orig(path)

    monkeypatch.setattr(clam_mod, "sha256_of", tracking_sha)
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    # Round 2.3: the fake's lying FOUND line names the alias, which is
    # not a staged path — it is dropped by the staging map, unhashed,
    # even though the link count could not be determined.
    assert all(f["path"] != str(alias) for f in report["findings"])
    assert str(alias) not in hashed
    assert [f["path"] for f in report["findings"]] == [str(clean)]


def test_work_antivirus_denies_when_link_count_unknown(
        tmp_path, avbase, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "clean.txt"
    target.write_text("clean\n")
    monkeypatch.setattr(bots, "has_multiple_hard_links",
                        _helper_raising_for(target))
    ctx = _ctx("antivirus", tmp_path, avbase)
    with pytest.raises(BotDenied):
        bots.work_antivirus(ctx, "", {"path": str(target)})


def test_work_aegis_denies_when_link_count_unknown(
        tmp_path, avbase, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "clean.txt"
    target.write_text("clean\n")
    monkeypatch.setattr(bots, "has_multiple_hard_links",
                        _helper_raising_for(target))
    ctx = _ctx("aegis", tmp_path, avbase)
    with pytest.raises(BotDenied):
        bots.work_aegis(ctx, "", {"path": str(target)})


def test_direct_read_denies_when_link_count_unknown(
        tmp_path, avbase, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "clean.txt"
    target.write_text("clean\n")
    monkeypatch.setattr(bots, "has_multiple_hard_links",
                        _helper_raising_for(target))
    ctx = _ctx("lens", tmp_path, avbase)
    with pytest.raises(BotDenied):
        ctx.read_file(target)
    # Metadata-only stat still works: stat opens nothing, and the
    # _guard_fs_path stat lane never consults the link count.
    info = ctx.stat_file(target)
    assert info["exists"] is True
