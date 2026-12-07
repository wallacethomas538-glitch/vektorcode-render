"""Remediation round 2.1 tests (Big Chat finding, Dec 7 2026).

The finding: work_antivirus() validated the scan target against the
filesystem boundary but then passed the directory to Antivirus.scan(),
whose builtin scanner recursively hashed every regular file — including
secret-bearing files — without applying the bot secret-file exclusions.
ClamAV scanned directories recursively too, and aegis.scan_file()
scanned the whole parent directory before filtering findings.

Covered here, with safe test doubles and synthetic content only (no real
secrets, no live ClamAV, no network):
- builtin directory scans never open secret-bearing files (proven two
  ways: content traps that WOULD trigger findings if read, and an
  open-tracking double on the only two file-open paths the scanner uses);
- ClamAV receives only explicit non-secret file arguments, never a bare
  directory; secret FOUND lines are dropped without hashing;
- aegis.scan_file() scans exactly the named file — siblings never opened;
- work_antivirus() uses the resolved, boundary-checked target and denies
  secret targets; scan_bytes still scans staged downloads by content
  regardless of their remote filename.
"""
import hashlib
import json
import os
import stat

import pytest

from vektor_cloud import aegis as aegis_mod
from vektor_cloud import bots
from vektor_cloud.bots import BotDenied, scan_bytes
from vektor_cloud.vektorbot_antivirus import Antivirus
from vektor_cloud.vektorbot_antivirus import is_secret_scan_path
from vektor_cloud.vektorbot_antivirus import sha256_of as real_sha256_of
import vektor_cloud.vektorbot_antivirus as av_mod
import vektor_cloud.vektorbot_clamav_engine as clam_mod
from vektor_cloud.vektorbot_clamav_engine import ClamAVEngine


# Content that triggers a builtin finding IF the scanner reads it:
# MZ header inside a non-executable file (high), and a blocklisted hash.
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


def plant_secret_files(root):
    """Secret-bearing files whose contents WOULD trigger findings if
    read (MZ header). If any of these is ever opened by a scan, the
    trap fires. Returns the list of secret paths."""
    secrets = []
    env = root / ".env"
    env.write_bytes(MZ_CONTENT)
    secrets.append(env)
    key = root / "id_rsa"
    key.write_bytes(MZ_CONTENT)
    secrets.append(key)
    creds = root / "my-credentials.json"
    creds.write_bytes(MZ_CONTENT)
    secrets.append(creds)
    pw = root / "passwords.txt"
    pw.write_bytes(MZ_CONTENT)
    secrets.append(pw)
    sshdir = root / ".ssh"
    sshdir.mkdir()
    inner = sshdir / "id_ed25519"
    inner.write_bytes(MZ_CONTENT)
    secrets.append(inner)
    return secrets


def make_fake_clamscan(script_dir, record_name="argv_record.jsonl"):
    """A fake clamscan that records its argv and prints a FOUND line
    for every .exe argument — plus a lying FOUND line for a secret path
    it was never given, to prove the engine drops it unhashed."""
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
        "# Lie: report a secret file we were never asked to scan.\n"
        "print(str(Path(sys.argv[2]).parent / '.env') + ': EICAR-Test FOUND')\n"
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


# --- builtin directory scan -----------------------------------------------

def test_builtin_dir_scan_skips_secret_files_and_never_opens_them(
        tmp_path, avbase, opened):
    root = tmp_path / "tree"
    root.mkdir()
    secrets = plant_secret_files(root)
    # Non-secret traps: these MUST be found, proving the scan ran.
    trap = root / "notes.txt"
    trap.write_bytes(MZ_CONTENT)
    bad = root / "report.pdf.exe"
    bad.write_bytes(b"not a real exe")
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    found_paths = {f["path"] for f in report["findings"]}
    assert str(trap) in found_paths
    assert str(bad) in found_paths
    for secret in secrets:
        assert str(secret) not in found_paths
        assert str(secret) not in opened


def test_builtin_dir_scan_skips_secret_directories(tmp_path, avbase, opened):
    root = tmp_path / "tree"
    aws = root / ".aws"
    aws.mkdir(parents=True)
    (aws / "credentials").write_bytes(MZ_CONTENT)
    (root / "clean.txt").write_text("clean\n")
    av = Antivirus(base_dir=avbase)
    report = av.scan(root, engine="builtin")
    assert report["findings"] == []
    assert str(aws / "credentials") not in opened


def test_builtin_blocklisted_content_in_secret_file_not_reported(
        tmp_path, avbase, opened):
    root = tmp_path / "tree"
    root.mkdir()
    marker = root / ".env"
    marker.write_bytes(MZ_CONTENT)
    digest = real_sha256_of(marker)
    av = Antivirus(base_dir=avbase)
    av.ensure_dirs()
    (av.blocklist_file).write_text(digest + "\n")
    # Same content under a non-secret name MUST be reported.
    evil = root / "evil.bin"
    evil.write_bytes(MZ_CONTENT)
    report = av.scan(root, engine="builtin")
    found_paths = {f["path"] for f in report["findings"]}
    assert str(evil) in found_paths
    assert str(marker) not in found_paths
    assert str(marker) not in opened


# --- single-file scan ------------------------------------------------------

def test_single_file_scan_refuses_secret_target(tmp_path, avbase):
    secret = tmp_path / ".env"
    secret.write_text("FAKE=1\n")
    av = Antivirus(base_dir=avbase)
    with pytest.raises(ValueError, match="secret-bearing"):
        av.scan_file(secret)
    with pytest.raises(ValueError, match="secret-bearing"):
        av.scan(secret)


def test_scan_dispatches_file_targets(tmp_path, avbase):
    target = tmp_path / "report.pdf.exe"
    target.write_bytes(b"not a real exe")
    av = Antivirus(base_dir=avbase)
    report = av.scan(target)
    assert report["engine"] == "builtin"
    assert [f["path"] for f in report["findings"]] == [str(target)]
    with pytest.raises(ValueError):
        av.scan(tmp_path / "does-not-exist")


# --- ClamAV engine ---------------------------------------------------------

def test_clamav_dir_scan_passes_only_nons_secret_files(tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    secrets = plant_secret_files(root)
    good = root / "clean.exe"
    good.write_bytes(b"clean exe")
    bad = root / "bad.exe"
    bad.write_bytes(b"bad exe")
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["engine"] == "clamav"
    assert report["staged"] is False
    records = read_argv_records(tmp_path)
    assert len(records) == 1
    argv = records[0]
    # No recursive directory argument, no -r: explicit files only.
    assert "-r" not in argv
    assert str(root) not in argv
    # Round 2.3: clamscan receives only staged copies — never an
    # original path, secret or not.
    assert str(good) not in argv
    assert str(bad) not in argv
    staged_exes = sorted(a for a in argv if a.endswith(".exe"))
    assert len(staged_exes) == 2
    assert all("clamav-stage-" in a for a in staged_exes)
    assert any(a.endswith("_clean.exe") for a in staged_exes)
    assert any(a.endswith("_bad.exe") for a in staged_exes)
    for secret in secrets:
        assert str(secret) not in argv
    # Findings map back to the original paths.
    found_paths = {f["path"] for f in report["findings"]}
    assert str(bad) in found_paths
    assert str(good) in found_paths
    for secret in secrets:
        assert str(secret) not in found_paths


def test_clamav_drops_secret_findings_without_hashing(
        tmp_path, avbase, monkeypatch):
    root = tmp_path / "tree"
    root.mkdir()
    secret = root / ".env"
    secret.write_bytes(MZ_CONTENT)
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
    # The fake's lying FOUND line for .env must be dropped, unhashed.
    assert all(f["path"] != str(secret) for f in report["findings"])
    assert str(secret) not in hashed
    assert [f["path"] for f in report["findings"]] == [str(clean)]


def test_clamav_single_file_scan(tmp_path):
    target = tmp_path / "bad.exe"
    target.write_bytes(b"bad exe")
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(target)
    assert report["engine"] == "clamav"
    assert [f["path"] for f in report["findings"]] == [str(target)]
    records = read_argv_records(tmp_path)
    assert len(records) == 1
    # Round 2.3: clamscan receives the staged copy, never the original.
    assert len(records[0]) == 2
    assert records[0][0] == "--no-summary"
    assert records[0][1] != str(target)
    assert "clamav-stage-" in records[0][1]
    assert records[0][1].endswith("_bad.exe")


def test_clamav_batches_many_files(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    for i in range(205):
        (root / f"f{i:03d}.exe").write_bytes(b"x")
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(root)
    assert report["staged"] is False
    records = read_argv_records(tmp_path)
    assert len(records) == 2
    assert sum(len(r) - 1 for r in records) == 205


def test_clamav_secret_single_file_target_staged(tmp_path):
    secret = tmp_path / ".env"
    secret.write_text("FAKE=1\n")
    script = make_fake_clamscan(tmp_path)
    engine = ClamAVEngine(binary=str(script))
    report = engine.scan(secret)
    assert report["staged"] is True
    assert report["findings"] == []
    assert read_argv_records(tmp_path) == []


# --- aegis.scan_file -------------------------------------------------------

def test_aegis_scan_file_never_opens_siblings(tmp_path, opened):
    root = tmp_path / "tree"
    root.mkdir()
    secrets = plant_secret_files(root)
    bad = root / "report.pdf.exe"
    bad.write_bytes(b"not a real exe")
    good = root / "clean.txt"
    good.write_text("clean\n")
    report = aegis_mod.scan_file(str(good))
    assert report["findings"] == []
    assert str(bad) not in opened
    for secret in secrets:
        assert str(secret) not in opened


def test_aegis_scan_file_reports_target_findings_only(tmp_path):
    root = tmp_path / "tree"
    root.mkdir()
    target = root / "report.pdf.exe"
    target.write_bytes(b"not a real exe")
    sibling = root / "other.pdf.exe"
    sibling.write_bytes(b"not a real exe either")
    report = aegis_mod.scan_file(str(target))
    assert [f["path"] for f in report["findings"]] == [str(target)]


def test_aegis_scan_file_refuses_secret_target(tmp_path):
    secret = tmp_path / ".env"
    secret.write_text("FAKE=1\n")
    with pytest.raises(ValueError, match="secret-bearing"):
        aegis_mod.scan_file(str(secret))


# --- work_antivirus / work_aegis -------------------------------------------

def _ctx(bot_id, tmp_path, avbase):
    sink_calls = []

    def sink(action, detail, sensitive=False, approved=False):
        sink_calls.append(action)
        return f"r{len(sink_calls)}"

    ctx = bots.BotContext(
        bots.BOTS[bot_id], sandbox_root=tmp_path,
        antivirus=Antivirus(base_dir=avbase), receipt_sink=sink)
    return ctx


def test_work_antivirus_excludes_secrets_uses_resolved_target(
        tmp_path, avbase):
    root = tmp_path / "tree"
    root.mkdir()
    secrets = plant_secret_files(root)
    trap = root / "notes.txt"
    trap.write_bytes(MZ_CONTENT)
    ctx = _ctx("antivirus", tmp_path, avbase)
    result = bots.work_antivirus(ctx, "", {"path": str(root)})
    assert result["target"] == str(root.resolve())
    found_paths = {f["path"] for f in result["findings"]}
    assert str(trap) in found_paths
    for secret in secrets:
        assert str(secret) not in found_paths


def test_work_antivirus_denies_secret_dir_target(tmp_path, avbase):
    root = tmp_path / "tree"
    ssh = root / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "id_ed25519").write_text("fake\n")
    ctx = _ctx("antivirus", tmp_path, avbase)
    with pytest.raises(BotDenied):
        bots.work_antivirus(ctx, "", {"path": str(ssh)})


def test_work_antivirus_file_target_scanned(tmp_path, avbase):
    target = tmp_path / "report.pdf.exe"
    target.write_bytes(b"not a real exe")
    ctx = _ctx("antivirus", tmp_path, avbase)
    result = bots.work_antivirus(ctx, "", {"path": str(target)})
    assert [f["path"] for f in result["findings"]] == [str(target)]
    clean = tmp_path / "clean.txt"
    clean.write_text("clean\n")
    result = bots.work_antivirus(ctx, "", {"path": str(clean)})
    assert result["findings"] == []


def test_work_aegis_scans_only_named_file(tmp_path, avbase, opened):
    root = tmp_path / "tree"
    root.mkdir()
    secrets = plant_secret_files(root)
    bad = root / "report.pdf.exe"
    bad.write_bytes(b"not a real exe")
    good = root / "clean.txt"
    good.write_text("clean\n")
    ctx = _ctx("aegis", tmp_path, avbase)
    result = bots.work_aegis(ctx, "", {"path": str(good)})
    assert result["findings"] == []
    assert str(bad) not in opened
    for secret in secrets:
        assert str(secret) not in opened


def test_work_aegis_denies_secret_file(tmp_path, avbase):
    secret = tmp_path / ".env"
    secret.write_text("FAKE=1\n")
    ctx = _ctx("aegis", tmp_path, avbase)
    with pytest.raises(BotDenied):
        bots.work_aegis(ctx, "", {"path": str(secret)})


# --- scan_bytes (untrusted staging lane) -----------------------------------

def test_scan_bytes_still_scans_secret_named_download(tmp_path, avbase):
    av = Antivirus(base_dir=avbase)
    # Downloaded bytes named .env with an MZ header: staged copy is
    # untrusted data we wrote, not a user secret — it must be scanned.
    result = scan_bytes(MZ_CONTENT, ".env", av)
    assert result["clean"] is False
    assert result["quarantined"] is not None
    assert result["findings"]


def test_scan_bytes_clean_download_removed(tmp_path, avbase):
    av = Antivirus(base_dir=avbase)
    result = scan_bytes(b"hello world\n", "notes.txt", av)
    assert result["clean"] is True
    assert not (av.base / "incoming" / "notes.txt").exists()


# --- legitimate scanning preserved -----------------------------------------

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


def test_is_secret_scan_path_matches_bots_rule(tmp_path):
    assert is_secret_scan_path(tmp_path / ".env") is True
    assert is_secret_scan_path(tmp_path / "id_rsa") is True
    assert is_secret_scan_path(tmp_path / ".ssh" / "config") is True
    assert is_secret_scan_path(tmp_path / "notes.txt") is False
    assert is_secret_scan_path(tmp_path / "report.pdf.exe") is False
