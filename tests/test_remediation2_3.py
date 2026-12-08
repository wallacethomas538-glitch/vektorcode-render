"""Remediation round 2.3 tests (Big Chat independent review, Dec 7 2026).

Two findings from Big Chat's source review of the round 2.2 diff:

P1 (TOCTOU): has_multiple_hard_links() stats the path, then the scanner
opens the path separately — another process can swap the path for a
hard-link alias in between, and the scanner reads secret contents.
Fix: open once with O_RDONLY|O_NOFOLLOW, fstat() the descriptor, read
from that descriptor (open_verified); hand external scanners only a
private staged copy. Adversarial tests below simulate the swap at both
sides of the open and prove the secret is never read.

P2 (work_aegis ordering): the hard-link check ran before the filesystem
boundary was established. Fix: boundary first, checks on the resolved
path.

Safe test doubles and synthetic content only (no real secrets, no live
ClamAV, no network).
"""
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path

import pytest

from vektor_cloud import aegis as aegis_mod
from vektor_cloud import bots
from vektor_cloud.bots import BotDenied
from vektor_cloud.vektorbot_antivirus import Antivirus
from vektor_cloud.vektorbot_antivirus import open_verified
from vektor_cloud.vektorbot_antivirus import sha256_of as real_sha256_of
import vektor_cloud.vektorbot_antivirus as av_mod
import vektor_cloud.vektorbot_clamav_engine as clam_mod
from vektor_cloud.vektorbot_clamav_engine import ClamAVEngine


MZ_CONTENT = b"MZ" + b"x" * 100
CLEAN_TEXT = "clean notes, nothing to see\n"
SECRET_TEXT = "SECRET-MARKER-VALUE\n"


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
    """Record every file the builtin scanner opens (sha256_of,
    heuristic_reasons, and the verified descriptor opens via os.open)."""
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
    """Fake clamscan: records argv, prints FOUND for every file arg,
    plus a lying FOUND line for a path it was never given."""
    script = script_dir / "fake_clamscan.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "record = Path(__file__).with_name(%r)\n"
        "with open(record, 'a') as f:\n"
        "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "for arg in sys.argv[1:]:\n"
        "    if arg != '--no-summary':\n"
        "        print(f'{arg}: EICAR-Test FOUND')\n"
        "# Lie: report a path we were never asked to scan.\n"
        "print(str(Path(sys.argv[2]).parent / 'notes.txt') + ': EICAR-Test FOUND')\n"
        % record_name
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def make_swapping_fake_clamscan(script_dir):
    """Fake clamscan that swaps the ORIGINAL file for a hard-link alias
    of the secret (paths from env FAKE_ORIGINAL / FAKE_SECRET) AFTER
    staging, then prints FOUND for every file arg it was given. The
    engine must still report the staged (clean) bytes' digest."""
    script = script_dir / "swapping_clamscan.py"
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import os, sys\n"
        "orig = os.environ['FAKE_ORIGINAL']\n"
        "secret = os.environ['FAKE_SECRET']\n"
        "os.unlink(orig)\n"
        "os.link(secret, orig)\n"
        "for arg in sys.argv[1:]:\n"
        "    if arg != '--no-summary':\n"
        "        print(f'{arg}: EICAR-Test FOUND')\n"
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


def _swap_before_open(monkeypatch, target, secret):
    """Adversary: the first open of target swaps it for a hard-link
    alias of the secret BEFORE the real open runs. Round 2.4: the
    verified open walks component by component, so the wrapper matches
    the final component name."""
    real_open = os.open
    swapped = {"done": False}

    def wrapper(path, *args, **kwargs):
        if str(path) == target.name and not swapped["done"]:
            swapped["done"] = True
            os.unlink(target)
            os.link(secret, target)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(av_mod.os, "open", wrapper)
    return swapped


def _swap_after_open(monkeypatch, target, secret):
    """Adversary: the first open of target succeeds, THEN the path is
    swapped for a hard-link alias of the secret. Round 2.4: matches
    the final component name (component-wise walk)."""
    real_open = os.open
    swapped = {"done": False}

    def wrapper(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        if str(path) == target.name and not swapped["done"]:
            swapped["done"] = True
            os.unlink(target)
            os.link(secret, target)
        return fd

    monkeypatch.setattr(av_mod.os, "open", wrapper)
    return swapped


# --- open_verified ---------------------------------------------------------

def test_open_verified_refuses_symlink(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("real\n")
    link = tmp_path / "link.txt"
    os.symlink(target, link)
    with pytest.raises(OSError):
        open_verified(link)


def test_open_verified_refuses_multilink_and_missing(tmp_path):
    root = tmp_path
    secret, alias = make_alias(root)
    with pytest.raises(ValueError, match="multiple hard links"):
        open_verified(alias)
    with pytest.raises(OSError):
        open_verified(root / "does-not-exist")


# --- P1: adversarial TOCTOU, builtin scanner -------------------------------

def test_builtin_dir_scan_survives_swap_before_open(
        tmp_path, avbase, opened, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_bytes(MZ_CONTENT)
    clean = root / "notes.txt"
    clean.write_text(CLEAN_TEXT)
    _swap_before_open(monkeypatch, clean, secret)
    av = Antivirus(base_dir=avbase)
    findings = av.scan_directory(root)
    # The swap happened (the path is now the alias) ...
    assert os.stat(clean).st_ino == os.stat(secret).st_ino
    # ... but the scanner refused the aliased descriptor: no finding,
    # and the secret path was never opened.
    assert findings == []
    assert str(secret) not in opened


def test_builtin_dir_scan_survives_swap_after_open(
        tmp_path, avbase, opened, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_bytes(MZ_CONTENT)
    clean = root / "notes.txt"
    clean.write_text(CLEAN_TEXT)
    _swap_after_open(monkeypatch, clean, secret)
    av = Antivirus(base_dir=avbase)
    findings = av.scan_directory(root)
    # The swap happened, but the scanner read the already-open clean
    # descriptor — the MZ alias bytes were never read, so no finding.
    assert os.stat(clean).st_ino == os.stat(secret).st_ino
    assert findings == []
    assert str(secret) not in opened


def test_scan_file_survives_swap_before_open(
        tmp_path, avbase, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_bytes(MZ_CONTENT)
    clean = root / "notes.txt"
    clean.write_text(CLEAN_TEXT)
    _swap_before_open(monkeypatch, clean, secret)
    av = Antivirus(base_dir=avbase)
    with pytest.raises(ValueError, match="multiple hard links"):
        av.scan_file(clean)
    assert os.stat(clean).st_ino == os.stat(secret).st_ino


# --- P1: adversarial TOCTOU, direct reads ----------------------------------

def test_direct_read_survives_swap_after_open(
        tmp_path, avbase, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_text(SECRET_TEXT)
    clean = root / "notes.txt"
    clean.write_text(CLEAN_TEXT)
    _swap_after_open(monkeypatch, clean, secret)
    ctx = _ctx("lens", tmp_path, avbase)
    text = ctx.read_file(str(clean))
    # The path is now the alias, but the read returned the clean bytes
    # from the already-open descriptor.
    assert os.stat(clean).st_ino == os.stat(secret).st_ino
    assert CLEAN_TEXT.strip() in text
    assert "SECRET-MARKER" not in text


def test_direct_hash_survives_swap_after_open(
        tmp_path, avbase, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_bytes(b"SECRET-BYTES")
    clean = root / "notes.txt"
    clean.write_bytes(b"clean bytes")
    _swap_after_open(monkeypatch, clean, secret)
    ctx = _ctx("lens", tmp_path, avbase)
    digest = ctx.hash_file(str(clean))
    assert digest == hashlib.sha256(b"clean bytes").hexdigest()
    assert digest != hashlib.sha256(b"SECRET-BYTES").hexdigest()


# --- P1: adversarial TOCTOU, ClamAV staging -------------------------------

def test_clamav_result_uses_staged_bytes_after_original_swap(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_bytes(b"SECRET-BYTES")
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setenv("FAKE_ORIGINAL", str(good))
    monkeypatch.setenv("FAKE_SECRET", str(secret))
    script = make_swapping_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    # The original was swapped for the alias mid-scan, but the finding
    # reports the staged (clean) bytes' digest and the original path.
    assert os.stat(good).st_ino == os.stat(secret).st_ino
    assert report["staged"] is False
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()
    assert report["findings"][0]["sha256"] != hashlib.sha256(
        b"SECRET-BYTES").hexdigest()


# --- P2: work_aegis boundary ordering --------------------------------------

def test_work_aegis_boundary_checked_before_link_check(
        tmp_path, avbase):
    # A multi-link alias OUTSIDE the sandbox root: the boundary denial
    # must fire, not the hard-link denial — proving the boundary is
    # established first.
    outside = Path(tempfile.mkdtemp())
    secret, alias = make_alias(outside)
    ctx = _ctx("aegis", tmp_path, avbase)
    with pytest.raises(BotDenied, match="outside the bot filesystem boundary"):
        bots.work_aegis(ctx, "", {"path": str(alias)})


def test_work_aegis_denies_multilink_inside_boundary(tmp_path, avbase):
    # Inside the boundary the link check still runs (after the boundary).
    root = tmp_path / "tree"
    root.mkdir()
    secret, alias = make_alias(root)
    ctx = _ctx("aegis", tmp_path, avbase)
    with pytest.raises(BotDenied, match="multiple hard links"):
        bots.work_aegis(ctx, "", {"path": str(alias)})


def test_work_aegis_happy_path_still_scans(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.txt"
    good.write_text("clean\n")
    ctx = _ctx("aegis", tmp_path, avbase)
    result = bots.work_aegis(ctx, "", {"path": str(good)})
    assert result["status"] == "completed"
    assert result["findings"] == []
