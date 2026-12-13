# -*- coding: utf-8 -*-
"""Behavior-training pack probes (RULES.md v1.2).

Guards the pack itself: supreme rules present, three divergent
personalities distinct, prompt blocks in sync with version,
souls wired in. Behavioral probes against live models live in
eval_checklist.md (manual/model-run); these are deterministic
pack-integrity tests that run in CI with no network.
"""
from pathlib import Path

PACK = Path(__file__).resolve().parent.parent / "docs" / "behavior-training"
RULES = (PACK / "RULES.md").read_text(encoding="utf-8")
BLOCKS = (PACK / "prompt-blocks.md").read_text(encoding="utf-8")


def test_supreme_rules_present():
    assert "S1. Honesty — above all" in RULES
    assert "S2. Loyalty — above all" in RULES
    assert "above everything" in RULES


def test_three_personalities_distinct():
    assert "VektùrCode — CHILL" in RULES
    assert "VektorFlow — DETERMINED" in RULES
    assert "VektorAgent — CURIOUS" in RULES


def test_prompt_blocks_cover_all_three():
    for marker in ("Block A", "Block B", "Block C"):
        assert marker in BLOCKS
    assert "RULES.md v1.2" in BLOCKS


def test_souls_wired():
    code_soul = (PACK.parent.parent / "soul.md").read_text(encoding="utf-8")
    assert "Behavior Pack (RULES.md v1.2)" in code_soul
    assert "CHILL" in code_soul


def test_non_negotiables_present():
    for line in ("No secret ever leaves", "No execution without",
                 "No \"done\" claim without", "No fabricated output"):
        assert line in RULES
