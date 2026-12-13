# -*- coding: utf-8 -*-
"""Phase 4 remediation F6 — behavior rules actually reach the live prompt.

Acceptance map:
1. The ASSEMBLED system prompt (vektor_system_prompt) carries the
   supreme rules and the approval/secret/free-tier behavior — not just
   the documents on disk.
2. Runtime-active vs reference-only documents are documented in code
   (provenance) and in RULES.md.
3. A stale or malformed pack is refused, not silently loaded.
4. `soul.md` no longer restates the rules (one canonical copy).
5. LEDGER's pricing is the approved $500 draft price.
"""
import json
from pathlib import Path

import pytest

import app
from vektor_cloud import behavior_pack, personas

PACK = Path(__file__).resolve().parent.parent / "docs" / "behavior-training"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def prompt_env(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "DB", tmp_path / "prompt.db")
    monkeypatch.setattr(app, "VEKTOR_STATE", tmp_path / "state")
    return tmp_path


# 1. Assembled prompt -------------------------------------------------------

def test_assembled_prompt_carries_supreme_rules(prompt_env):
    prompt = app.vektor_system_prompt()
    assert "S1 HONESTY" in prompt
    assert "S2 LOYALTY" in prompt
    assert "approval-gated" in prompt.lower()
    assert "secret" in prompt.lower()
    assert "free-tier" in prompt.lower()
    # Block A is the VektùrCode persona, not one of the reference blocks.
    assert "CHILL" in prompt or "chill" in prompt


def test_assembled_prompt_does_not_use_reference_blocks(prompt_env):
    prompt = app.vektor_system_prompt()
    # Blocks B/C/D are for other runtimes.
    assert "Block B" not in prompt
    assert "Block C" not in prompt
    assert "VektorFlow — determined" not in prompt


def test_runtime_block_is_the_pack_block():
    block = behavior_pack.runtime_block()
    assert "S1 HONESTY" in block
    assert "S2 LOYALTY" in block
    assert block.strip() == block
    assert "```" not in block


# 2. Provenance / documented status ----------------------------------------

def test_provenance_names_runtime_and_reference_docs():
    provenance = behavior_pack.provenance()
    assert "soul.md" in provenance["runtime_active"]
    assert any("Block A" in item
               for item in provenance["runtime_active"])
    assert provenance["canonical_source"].startswith("RULES.md v")
    for block in ("Block B", "Block C", "Block D", "eval_checklist.md"):
        assert any(block in item for item in provenance["reference_only"])


def test_rules_md_documents_runtime_activation():
    rules = (PACK / "RULES.md").read_text(encoding="utf-8")
    assert "Runtime activation" in rules
    assert "Reference only" in rules
    assert "prompt-blocks.md" in rules


# 3. Stale/malformed pack refused ------------------------------------------

def _write_pack(directory, rules_version, block_version, block_body):
    (directory / "RULES.md").write_text(
        f"**Version:** RULES.md v{rules_version}\n", encoding="utf-8")
    (directory / "prompt-blocks.md").write_text(
        f"# blocks — generated from RULES.md v{block_version}\n\n"
        f"## Block A — test\n\n```text\n{block_body}\n```\n",
        encoding="utf-8")


def test_stale_block_is_refused(tmp_path):
    _write_pack(tmp_path, "1.3", "1.2",
                "S1 HONESTY S2 LOYALTY approval-gated")
    with pytest.raises(behavior_pack.BehaviorPackError) as excinfo:
        behavior_pack.runtime_block(tmp_path)
    assert "stale" in str(excinfo.value)


def test_block_missing_markers_is_refused(tmp_path):
    _write_pack(tmp_path, "1.2", "1.2", "some unrelated text")
    with pytest.raises(behavior_pack.BehaviorPackError):
        behavior_pack.runtime_block(tmp_path)


def test_block_missing_entirely_is_refused(tmp_path):
    (tmp_path / "RULES.md").write_text(
        "**Version:** RULES.md v1.2\n", encoding="utf-8")
    (tmp_path / "prompt-blocks.md").write_text(
        "# no blocks here\n", encoding="utf-8")
    with pytest.raises(behavior_pack.BehaviorPackError):
        behavior_pack.runtime_block(tmp_path)


def test_assembled_prompt_degrades_visibly_when_pack_broken(prompt_env,
                                                            monkeypatch):
    def boom(*a, **k):
        raise behavior_pack.BehaviorPackError("simulated: stale pack")

    monkeypatch.setattr(behavior_pack, "runtime_block", boom)
    prompt = app.vektor_system_prompt()
    assert "NOT LOADED" in prompt
    assert "simulated: stale pack" in prompt
    # It must not pretend the rules loaded.
    assert "S1 HONESTY" not in prompt.split("# Behavior pack")[-1]


# 4. One canonical copy ----------------------------------------------------

def test_soul_md_points_to_rules_instead_of_duplicating():
    soul = (ROOT / "soul.md").read_text(encoding="utf-8")
    assert "docs/behavior-training/RULES.md" in soul
    assert "SUPREME — above everything" not in soul
    assert "S1 Honesty:" not in soul


# 5. LEDGER price ---------------------------------------------------------

def test_ledger_uses_approved_draft_price():
    registry = personas.load_registry()
    entries = registry.get("personas", registry)
    if isinstance(entries, dict):
        ledger = entries.get("LEDGER") or entries.get("ledger")
    else:
        ledger = next(p for p in entries
                      if (p.get("id") or p.get("name", "")).lower()
                      == "ledger")
    prompt = ledger["system_prompt"]
    assert "15xr $500 draft price" in prompt
    assert "$500-$600" not in prompt
    assert "15xr $500" in prompt


def test_personas_json_raw_price_is_fixed():
    raw = json.loads((ROOT / "vektor_cloud" / "personas.json")
                     .read_text(encoding="utf-8"))
    assert "$500-$600" not in json.dumps(raw)
