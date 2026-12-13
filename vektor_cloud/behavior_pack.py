# -*- coding: utf-8 -*-
"""Runtime behavior-pack loading (Phase 4 remediation, F6-A).

Finding A from the independent review: the system prompt loaded
``soul.md``/``SOUL.md``, but nothing proved the behavior-training rules
actually reached the live model prompt. The old tests checked document
markers, not runtime enforcement.

This module defines the contract:

* ``docs/behavior-training/prompt-blocks.md`` **Block A** is the
  runtime-active behavior block for VektùrCode. The live system prompt
  is assembled from it by `runtime_block()`.
* ``RULES.md`` is the canonical source those blocks are generated
  from; it is loaded into the prompt only through Block A (no second,
  competing copy of the rules).
* Blocks B/C/D are reference/training text for **other** runtimes
  (VektorFlow, VektorAgent, short prompts) and are NOT injected into
  VektùrCode's prompt.
* ``eval_checklist.md`` is manual/eval-only.

The loader refuses a pack whose blocks and rules disagree on version
(a stale generated block must not silently drive the live prompt), and
it raises `BehaviorPackError` when the block is missing or malformed.
The caller (``app.vektor_system_prompt``) degrades with a visible
marker instead of pretending the rules are loaded.
"""
from __future__ import annotations

import re
from pathlib import Path

DEFAULT_PACK_DIR = (Path(__file__).resolve().parent.parent
                    / "docs" / "behavior-training")
RUNTIME_BLOCK = "Block A"
RUNTIME_PERSONA = "VektùrCode"

_BLOCK_RE = re.compile(
    r"^##\s+" + re.escape(RUNTIME_BLOCK) + r"\b.*?```text\n(.*?)```",
    re.DOTALL | re.MULTILINE)
_VERSION_RE = re.compile(r"RULES\.md\s+v(\d+\.\d+)")
# Rules every runtime block must carry; used by the self-check below
# and by the tests that assert the ASSEMBLED prompt, not the docs.
REQUIRED_MARKERS = ("S1 HONESTY", "S2 LOYALTY", "approval-gated")


class BehaviorPackError(RuntimeError):
    """The behavior pack is missing, malformed, or version-divergent."""


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BehaviorPackError(f"cannot read {path}: {exc}") from exc


def pack_versions(pack_dir: str | Path | None = None) -> dict:
    """Version declared by RULES.md and by prompt-blocks.md."""
    directory = Path(pack_dir or DEFAULT_PACK_DIR)
    rules = _read(directory / "RULES.md")
    blocks = _read(directory / "prompt-blocks.md")
    rules_match = _VERSION_RE.search(rules)
    blocks_match = _VERSION_RE.search(blocks)
    if not rules_match or not blocks_match:
        raise BehaviorPackError(
            "behavior pack does not declare RULES.md vX.Y in both "
            "RULES.md and prompt-blocks.md")
    return {"rules": rules_match.group(1),
            "blocks": blocks_match.group(1)}


def runtime_block(pack_dir: str | Path | None = None) -> str:
    """The runtime-active prompt block (Block A), version-checked.

    Raises BehaviorPackError when the block is missing/empty, when the
    generated block is stale relative to RULES.md, or when the block
    is missing a required rule marker.
    """
    directory = Path(pack_dir or DEFAULT_PACK_DIR)
    versions = pack_versions(directory)
    if versions["rules"] != versions["blocks"]:
        raise BehaviorPackError(
            "prompt-blocks.md is stale: generated from RULES.md "
            f"v{versions['blocks']} but RULES.md is v{versions['rules']}")
    text = _read(directory / "prompt-blocks.md")
    match = _BLOCK_RE.search(text)
    if not match:
        raise BehaviorPackError(
            f"{RUNTIME_BLOCK} not found in prompt-blocks.md")
    block = match.group(1).strip()
    if not block:
        raise BehaviorPackError(f"{RUNTIME_BLOCK} is empty")
    missing = [m for m in REQUIRED_MARKERS
               if m.lower() not in block.lower()]
    if missing:
        raise BehaviorPackError(
            "runtime block is missing required markers: "
            + ", ".join(missing))
    return block


def provenance(pack_dir: str | Path | None = None) -> dict:
    """Which documents are runtime-active vs reference-only (documented
    so nobody has to guess, and so tests can pin it)."""
    versions = pack_versions(pack_dir)
    return {
        "runtime_active": ["soul.md", "prompt-blocks.md#Block A"],
        "canonical_source": "RULES.md v%s" % versions["rules"],
        "reference_only": ["prompt-blocks.md#Block B",
                           "prompt-blocks.md#Block C",
                           "prompt-blocks.md#Block D",
                           "eval_checklist.md"],
    }
