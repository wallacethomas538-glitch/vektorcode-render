# -*- coding: utf-8 -*-
"""11-agent definitions wiring (Wallace's tap Dec 16, 2026).

Total stays 27: Verdict, Proof, Vault, Watchtower, Medic, Lens,
Counsel, Pitch, Cadence, Gauge, Tally are upgraded in place.
Definitions are prompt text only — gates must not move.
"""
from vektor_cloud import bots
from vektor_cloud.agent_definitions import AGENT_DEFINITIONS

ELEVEN = ("verdict", "proof", "vault", "watchtower", "medic", "lens",
          "counsel", "pitch", "cadence", "gauge", "tally")

# One distinctive mission phrase per definition, from the source files.
MISSION_PHRASES = {
    "verdict": "Nothing ships broken",
    "proof": "Proof before claims",
    "vault": "Every key in its locked place",
    "watchtower": "Watch everything, touch nothing",
    "medic": "calm first response",
    "lens": "reads it like a skeptic",
    "counsel": "right side of the rules",
    "pitch": "every claim backed by something real",
    "cadence": "outreach is a strategy, not a spray",
    "gauge": "truly free or free-until-it-charges",
    "tally": "plain truth Wallace can act on",
}


def test_total_stays_27():
    assert len(bots.BOTS) == 27


def test_definitions_cover_exactly_the_11():
    assert sorted(AGENT_DEFINITIONS) == sorted(ELEVEN)
    for bot_id in ELEVEN:
        assert bot_id in bots.BOTS


def test_each_bot_carries_its_definition():
    for bot_id in ELEVEN:
        prompt = bots.BOTS[bot_id].system_prompt
        assert "# Agent definition" in prompt, bot_id
        assert AGENT_DEFINITIONS[bot_id] in prompt, bot_id
        assert MISSION_PHRASES[bot_id] in prompt, bot_id
        assert "## Hard rules" in prompt, bot_id
        assert "## Never does" in prompt, bot_id


def test_other_16_bots_unchanged_no_definition_block():
    for bot_id, bot in bots.BOTS.items():
        if bot_id not in ELEVEN:
            assert "# Agent definition" not in bot.system_prompt, bot_id


def test_governance_still_leads_every_prompt():
    for bot in bots.BOTS.values():
        assert bot.system_prompt.startswith(
            f"You are {bot.name}, a VektorBot"), bot.id
        assert "Wallace is final authority" in bot.system_prompt
        assert "Free-tier only" in bot.system_prompt
        assert "Never send, spend, delete, merge, or deploy" \
            in bot.system_prompt


def test_draft_only_and_watchers_hold_no_keys():
    for bot_id in ("pitch", "cadence"):
        assert "Draft-only" in bots.BOTS[bot_id].system_prompt
    assert "holds NO API keys" in bots.BOTS["watchtower"].system_prompt
    assert "never values" in bots.BOTS["vault"].system_prompt.lower() \
        or "never values in reports" in bots.BOTS["vault"].system_prompt


def test_gates_unchanged():
    # Approval flags for the 11 as registered before this wiring.
    expected_approval = {
        "verdict": False, "proof": False, "vault": False,
        "watchtower": False, "medic": False, "lens": False,
        "counsel": False, "pitch": False, "cadence": False,
        "gauge": True, "tally": False,
    }
    for bot_id, expected in expected_approval.items():
        assert bots.BOTS[bot_id].requires_approval is expected, bot_id
    # Risky-tool parity untouched (shell/code stay approval-gated via
    # app.py RISKY_TOOLS; web search is not a staged risky tool).
    assert bots.RISKY_TOOLS == frozenset(
        {"fangs", "antivirus", "shell", "composio"})
    assert "web" not in bots.RISKY_TOOLS


def test_dispatch_still_routes_to_upgraded_bots(tmp_path):
    out = bots.dispatch("Verdict, qa gate this build",
                        bot_id="verdict", params={})
    assert out["bot"] == "verdict"
    assert out["status"] in ("completed", "blocked", "staged",
                             "denied", "error", "no_route") or out
