"""Remediation round 2.4 tests (Big Chat independent review of round 2.3,
Dec 7 2026).

Big Chat's round 2.3 findings:

P1 — Parent-directory symlink substitution: open_verified() protected
only the final component with O_NOFOLLOW; a symlink in a parent
directory could redirect the open outside the checked boundary.
Fix: component-by-component openat-style traversal from the filesystem
root with O_NOFOLLOW on every component, `..` removed lexically.

P1 — Non-regular files: open_verified() opened before checking the
file type, so a FIFO could block the open waiting for a writer.
Fix: O_NONBLOCK on the final open; type verified by fstat() before
any content read.

P2 — ClamAV staging integrity: staged files were hashed by reopening
their paths, so a same-account process could swap or modify a staged
file between the scan and the hash. Fix: the digest is hashed from the
staged copy's own descriptor, and the staged path is checked against
its staging-time identity (device, inode, size, mtime) first.

Safe test doubles and synthetic content only (no real secrets, no live
ClamAV, no network).
"""
import hashlib
import json
import os
import stat
import threading

import pytest

from vektor_cloud.vektorbot_antivirus import Antivirus
from vektor_cloud.vektorbot_antivirus import open_verified
from vektor_cloud.vektorbot_antivirus import sha256_of as real_sha256_of
import vektor_cloud.vektorbot_antivirus as av_mod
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
    """Record every file the scanner opens (sha256_of,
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


def _run_guarded(fn, timeout=5):
    """Run fn in a thread; fail if it is still alive after timeout
    seconds (proves an open did not block). Returns fn's result or
    raises its exception."""
    result = {}

    def attempt():
        try:
            result["value"] = fn()
        except BaseException as e:  # noqa: BLE001 - re-raised below
            result["error"] = e

    t = threading.Thread(target=attempt, daemon=True)
    t.start()
    t.join(timeout=timeout)
    assert not t.is_alive(), "operation blocked (did not return in 5s)"
    if "error" in result:
        raise result["error"]
    return result.get("value")


# --- P1: final-component symlink -------------------------------------------

def test_open_verified_refuses_final_symlink(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("real\n")
    link = tmp_path / "link.txt"
    os.symlink(target, link)
    with pytest.raises(OSError):
        open_verified(link)


def test_scan_file_never_reads_final_symlink(tmp_path, avbase, opened):
    target = tmp_path / "real.txt"
    target.write_bytes(MZ_CONTENT)
    link = tmp_path / "link.txt"
    os.symlink(target, link)
    av = Antivirus(base_dir=avbase)
    report = av.scan_file(link)
    # Fail closed: no findings, target bytes never read.
    assert report["findings"] == []
    assert str(target) not in opened


# --- P1: parent-directory symlink ------------------------------------------

def test_open_verified_refuses_parent_symlink(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    hidden = outside / "hidden.txt"
    hidden.write_bytes(MZ_CONTENT)
    tree = tmp_path / "tree"
    tree.mkdir()
    linkdir = tree / "linkdir"
    os.symlink(outside, linkdir)
    with pytest.raises(OSError):
        open_verified(linkdir / "hidden.txt")


def test_dir_scan_skips_parent_symlink_subtree(
        tmp_path, avbase, opened):
    outside = tmp_path / "outside"
    outside.mkdir()
    hidden = outside / "hidden.txt"
    hidden.write_bytes(MZ_CONTENT)
    tree = tmp_path / "tree"
    tree.mkdir()
    clean = tree / "clean.txt"
    clean.write_text("clean\n")
    linkdir = tree / "linkdir"
    os.symlink(outside, linkdir)
    av = Antivirus(base_dir=avbase)
    findings = av.scan_directory(tree)
    # The symlinked subtree is never entered: no finding from the MZ
    # file outside, and the outside file was never opened.
    assert findings == []
    assert str(hidden) not in opened


def test_walk_immune_to_parent_swap_after_component_open(
        tmp_path, avbase, monkeypatch):
    """Descriptor-relative traversal pins each component: swapping the
    parent path to a symlink AFTER its descriptor is open cannot
    redirect the walk — the already-open fd is used."""
    tree = tmp_path / "tree"
    tree.mkdir()
    clean = tree / "notes.txt"
    clean.write_text("ORIGINAL-CONTENT\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "notes.txt").write_text("ATTACKER-CONTENT\n")
    real_open = os.open
    swapped = {"done": False}

    def wrapper(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        if str(path) == "tree" and not swapped["done"]:
            swapped["done"] = True
            os.rename(tree, tmp_path / "tree-bak")
            os.symlink(outside, tree)
        return fd

    monkeypatch.setattr(av_mod.os, "open", wrapper)
    av = Antivirus(base_dir=avbase)
    findings = av.scan_directory(tree)
    assert swapped["done"], "the parent swap never fired"
    assert os.path.islink(tree)
    # The scan read the ORIGINAL tree through the open descriptor.
    assert findings == []
    # A fresh verified open through the now-symlinked parent refuses.
    with pytest.raises(OSError):
        open_verified(tree / "notes.txt")


# --- P1: FIFO and non-regular files ----------------------------------------

def test_open_verified_fifo_does_not_block(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        _run_guarded(lambda: open_verified(fifo))


def test_dir_scan_skips_fifo_without_blocking(tmp_path, avbase):
    tree = tmp_path / "tree"
    tree.mkdir()
    fifo = tree / "pipe"
    os.mkfifo(fifo)
    clean = tree / "clean.txt"
    clean.write_text("clean\n")
    av = Antivirus(base_dir=avbase)
    findings = _run_guarded(lambda: av.scan_directory(tree))
    assert findings == []


def test_open_verified_refuses_device_file():
    with pytest.raises(ValueError, match="regular file"):
        open_verified("/dev/null")


def test_open_verified_fails_closed_on_bad_parent(tmp_path):
    not_a_dir = tmp_path / "file.txt"
    not_a_dir.write_text("x\n")
    with pytest.raises(OSError):
        open_verified(not_a_dir / "child.txt")


# --- P1: hard-link aliases (regression) -------------------------------------

def test_open_verified_refuses_hardlink_alias(tmp_path):
    root = tmp_path
    secret, alias = make_alias(root)
    with pytest.raises(ValueError, match="multiple hard links"):
        open_verified(alias)


# --- P2: ClamAV staged-file integrity ---------------------------------------

def _make_tampering_fake(script_dir, mode):
    """Fake clamscan that prints FOUND for every file arg, then tries
    to tamper with the staged copy it was given — and records whether
    each attempt SUCCEEDED in a JSON record next to the script:
    - 'replace': unlink the staged path, link the secret in its place.
    - 'modify': overwrite the staged bytes in place (same size, every
      byte flipped), then restore the original mtime_ns — Big Chat's
      exact attack (size preserved, mtime restored).
    - 'clean': no tampering (control).
    The fake never crashes: every attempt is caught and recorded."""
    script = script_dir / f"tamper_{mode}.py"
    record_name = f"tamper_{mode}_record.json"
    body = (
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "record = Path(__file__).with_name(%r)\n"
        "outcome = {}\n"
        "for arg in sys.argv[1:]:\n"
        "    if arg != '--no-summary':\n"
        "        print(f'{arg}: EICAR-Test FOUND')\n"
    )
    if mode == "replace":
        body += (
            "for arg in sys.argv[1:]:\n"
            "    if arg != '--no-summary':\n"
            "        try:\n"
            "            os.unlink(arg)\n"
            "            os.link(os.environ['FAKE_SECRET'], arg)\n"
            "            outcome[arg] = 'replaced'\n"
            "        except OSError as e:\n"
            "            outcome[arg] = f'failed: {e}'\n"
        )
    elif mode == "modify":
        body += (
            "for arg in sys.argv[1:]:\n"
            "    if arg != '--no-summary':\n"
            "        try:\n"
            "            st = os.stat(arg)\n"
            "            data = open(arg, 'rb').read()\n"
            "            tampered = bytes(b ^ 0xFF for b in data)\n"
            "            open(arg, 'wb').write(tampered)\n"
            "            os.utime(arg, ns=(st.st_mtime_ns, st.st_mtime_ns))\n"
            "            outcome[arg] = 'modified'\n"
            "        except OSError as e:\n"
            "            outcome[arg] = f'failed: {e}'\n"
        )
    body += (
        "with open(record, 'w') as f:\n"
        "    json.dump(outcome, f)\n"
    )
    script.write_text(body % record_name)
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def _read_tamper_record(script_dir, mode):
    rec = script_dir / f"tamper_{mode}_record.json"
    if not rec.exists():
        return {}
    return json.loads(rec.read_text())


def test_clamav_memfd_tamper_replace_attempt_fails(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_bytes(b"SECRET-BYTES")
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setenv("FAKE_SECRET", str(secret))
    script = _make_tampering_fake(tmp_path, "replace")
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    # Round 2.5: the staged copy is a sealed memfd — the replace
    # attempt cannot unlink /dev/fd/N, so the finding stands with the
    # clean bytes' digest, never the secret's.
    outcome = _read_tamper_record(tmp_path, "replace")
    assert outcome, "the fake never recorded its tamper attempt"
    assert all(v.startswith("failed") for v in outcome.values())
    assert report["staged"] is False
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()


def test_clamav_memfd_tamper_modify_attempt_fails(
        tmp_path, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_bytes(b"SECRET-BYTES")
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    monkeypatch.setenv("FAKE_SECRET", str(secret))
    script = _make_tampering_fake(tmp_path, "modify")
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    # Round 2.5: the staged copy is a sealed memfd — the in-place
    # write fails (the memfd cannot be written at all), so the finding
    # stands with the clean bytes' digest. The size-preserving,
    # mtime-restoring attack never gets to run.
    outcome = _read_tamper_record(tmp_path, "modify")
    assert outcome, "the fake never recorded its tamper attempt"
    assert all(v.startswith("failed") for v in outcome.values())
    assert report["staged"] is False
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()


def test_clamav_reports_clean_digest_when_staged_file_untouched(
        tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    script = _make_tampering_fake(tmp_path, "clean")
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["staged"] is False
    assert [f["path"] for f in report["findings"]] == [str(good)]
    assert report["findings"][0]["sha256"] == hashlib.sha256(
        b"clean exe").hexdigest()
