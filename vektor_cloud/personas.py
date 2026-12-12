# -*- coding: utf-8 -*-
"""JoJoes AI Systems persona registry + loader for VektùrCode.

The 10 operating personas (FOUNDER, CLOSER, SCRIPTWRITER, LEDGER, SIFTER,
SECOND-EYES, HERALD, STOREHAND, PITCH, LAUNCH-PAD) live in personas.json
next to this module, UTF-8 with the ù unescaped. A persona only sets
system-prompt text: it grants no approval, no tool access, and no change
to dispatch classification or secret isolation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "personas.json"


def load_registry(config_path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Load personas.json using explicit UTF-8 encoding."""
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Persona config not found at: {path}")
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def persona_names(config_path: str | Path = DEFAULT_CONFIG_PATH) -> list[str]:
    return sorted(load_registry(config_path).get("personas", {}).keys())


def roster(config_path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Public roster for GET /api/personas (names + roles, no prompts)."""
    registry = load_registry(config_path)
    baseline = registry.get("brand_baseline", {})
    return {
        "ok": True,
        "company": baseline.get("company"),
        "platform": baseline.get("flagship_platform"),
        "domain": baseline.get("domain"),
        "personas": [
            {"name": name, "role": meta.get("role", "")}
            for name, meta in sorted(registry.get("personas", {}).items())
        ],
    }


def build_agent_system_prompt(
    persona_name: str,
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    include_baseline: bool = True,
) -> str:
    """Resolve a persona name and return the composed system prompt.

    Raises ValueError for an unknown persona (callers turn that into a
    clean 400; nothing executes).
    """
    registry = load_registry(config_path)
    personas: dict[str, Any] = registry.get("personas", {})
    key = persona_name.strip().upper()

    if key not in personas:
        available = ", ".join(sorted(personas.keys()))
        raise ValueError(f"Unknown persona '{persona_name}'. Available: {available}")

    persona_block = personas[key]["system_prompt"]
    if not include_baseline:
        return persona_block

    baseline: dict[str, Any] = registry.get("brand_baseline", {})
    mandates = "\n".join(f"- {m}" for m in baseline.get("operational_mandates", []))
    suite = ", ".join(baseline.get("core_suite", []))

    header = (
        f"# Identity & Brand Baseline\n"
        f"- Company: {baseline.get('company', 'JoJoes AI Systems')} "
        f"(Founder: {baseline.get('founder', 'Wallace J. Thomas III')})\n"
        f"- Flagship Platform: {baseline.get('flagship_platform', 'VektùrFlow')}\n"
        f"- Official Domain: {baseline.get('domain', 'https://gojojoes.com')}\n"
        f"- Core Suite: {suite}\n"
        f"- Operational Mandates:\n{mandates}\n\n"
    )
    return f"{header}# Active Persona: {key}\n{persona_block}"
