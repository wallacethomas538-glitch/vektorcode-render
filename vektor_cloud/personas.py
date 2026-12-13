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

# A persona name is a short registry key, never free text. Anything
# longer is rejected before the registry is even read.
MAX_PERSONA_NAME_CHARS = 64


class PersonaRegistryError(Exception):
    """The persona registry is missing, unreadable, or malformed.

    Callers turn this into a clean 500 ("Persona registry unavailable")
    instead of a traceback: a broken registry must degrade chat, never
    crash the handler. Distinct from ValueError, which means "unknown
    persona name" (a clean 400 — the client's fault, not the server's).
    """


def load_registry(config_path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Load personas.json using explicit UTF-8 encoding.

    Raises PersonaRegistryError (never json/KeyError/TypeError) for a
    missing, unreadable, invalid-UTF-8, invalid-JSON, or structurally
    malformed registry.
    """
    path = Path(config_path)
    if not path.is_file():
        raise PersonaRegistryError(f"Persona config not found at: {path}")
    try:
        with path.open("r", encoding="utf-8") as fh:
            registry = json.load(fh)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        # ValueError covers json.JSONDecodeError.
        raise PersonaRegistryError(
            f"Persona registry unreadable at {path}: {exc}") from exc
    if not isinstance(registry, dict):
        raise PersonaRegistryError(
            f"Persona registry at {path} is not a JSON object")
    personas = registry.get("personas", {})
    if not isinstance(personas, dict):
        raise PersonaRegistryError(
            f"Persona registry at {path} has a malformed 'personas' section")
    for name, meta in personas.items():
        if not isinstance(meta, dict) or not isinstance(
                meta.get("system_prompt"), str):
            raise PersonaRegistryError(
                f"Persona registry at {path} has a malformed entry "
                f"for persona {name!r}")
        if "role" in meta and not isinstance(meta["role"], str):
            raise PersonaRegistryError(
                f"Persona registry at {path} has a malformed entry "
                f"for persona {name!r}")
    baseline = registry.get("brand_baseline", {})
    if not isinstance(baseline, dict):
        raise PersonaRegistryError(
            f"Persona registry at {path} has a malformed "
            f"'brand_baseline' section")
    for field in ("operational_mandates", "core_suite"):
        value = baseline.get(field, [])
        if (not isinstance(value, list)
                or not all(isinstance(item, str) for item in value)):
            raise PersonaRegistryError(
                f"Persona registry at {path} has a malformed "
                f"'brand_baseline.{field}' section "
                f"(must be a list of strings)")
    for field in ("company", "founder", "flagship_platform", "domain"):
        if field in baseline and not isinstance(baseline[field], str):
            raise PersonaRegistryError(
                f"Persona registry at {path} has a malformed "
                f"'brand_baseline.{field}' section (must be a string)")
    return registry


def persona_names(config_path: str | Path = DEFAULT_CONFIG_PATH) -> list[str]:
    return sorted(load_registry(config_path).get("personas", {}).keys())


def roster(config_path: str | Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    """Public roster for GET /api/personas (names + roles, no prompts).

    Raises PersonaRegistryError for a missing/malformed registry; the
    endpoint turns that into a clean 500.
    """
    registry = load_registry(config_path)
    baseline = registry.get("brand_baseline", {})
    if not isinstance(baseline, dict):
        raise PersonaRegistryError(
            "Persona registry has a malformed 'brand_baseline' section")
    personas = registry.get("personas", {})
    return {
        "ok": True,
        "company": baseline.get("company"),
        "platform": baseline.get("flagship_platform"),
        "domain": baseline.get("domain"),
        "personas": [
            {"name": name,
             "role": meta.get("role", "") if isinstance(meta, dict) else ""}
            for name, meta in sorted(personas.items())
        ],
    }


def build_agent_system_prompt(
    persona_name: str,
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    include_baseline: bool = True,
) -> tuple[str, str]:
    """Resolve a persona name and return (canonical_name, system_prompt).

    The canonical name is the registry key (trimmed, uppercased) — the
    value audit receipts attribute to, never the raw client input.
    Raises ValueError for an unknown or over-long persona (callers turn
    that into a clean 400; nothing executes) and PersonaRegistryError
    for a missing/malformed registry (clean 500).
    """
    if not isinstance(persona_name, str):
        raise ValueError("persona must be a string")
    if len(persona_name) > MAX_PERSONA_NAME_CHARS:
        raise ValueError(
            f"persona name too long (max {MAX_PERSONA_NAME_CHARS} characters)")
    registry = load_registry(config_path)
    personas: dict[str, Any] = registry.get("personas", {})
    key = persona_name.strip().upper()

    if key not in personas:
        available = ", ".join(sorted(personas.keys()))
        raise ValueError(f"Unknown persona '{persona_name}'. Available: {available}")

    persona_block = personas[key]["system_prompt"]
    if not include_baseline:
        return key, persona_block

    baseline: dict[str, Any] = registry.get("brand_baseline", {})
    if not isinstance(baseline, dict):
        raise PersonaRegistryError(
            "Persona registry has a malformed 'brand_baseline' section")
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
    return key, f"{header}# Active Persona: {key}\n{persona_block}"
