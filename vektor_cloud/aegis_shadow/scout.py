"""Scout layer v0 (Scout-and-Probe adaptation): per-bot behavior baseline
counters + anomaly flag + quarantine RECOMMENDATION. Phase 1 recommends
only — no auto-kill, no auto-quarantine. Wallace decides."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .events import Event, Verdict


@dataclass
class BotBaseline:
    bot_id: str
    observations: int = 0
    tool_counts: Counter = field(default_factory=Counter)
    target_counts: Counter = field(default_factory=Counter)
    verdict_counts: Counter = field(default_factory=Counter)
    calibrated: bool = False


@dataclass
class ScoutFlag:
    bot_id: str
    level: str  # "watch" | "quarantine_recommended"
    score: int
    signals: list[str]
    calibrated: bool


class Scout:
    def __init__(self, calibration_observations: int = 50, quarantine_score: int = 70, watch_score: int = 35):
        self.calibration_observations = calibration_observations
        self.quarantine_score = quarantine_score
        self.watch_score = watch_score
        self.baselines: dict[str, BotBaseline] = {}
        self._recent: dict[str, list[tuple[Event, Verdict]]] = {}

    def _baseline(self, bot_id: str) -> BotBaseline:
        if bot_id not in self.baselines:
            self.baselines[bot_id] = BotBaseline(bot_id=bot_id)
            self._recent[bot_id] = []
        return self.baselines[bot_id]

    def observe(self, event: Event, verdict: Verdict) -> ScoutFlag | None:
        """Score event against baseline BEFORE folding it in, then update.
        During calibration, flags cap at 'watch' (baseline may be poisoned —
        known limitation from the paper/design)."""
        base = self._baseline(event.bot_id)
        signals: list[str] = []
        score = 0
        if base.observations >= 5:
            if event.tool and base.tool_counts.get(event.tool, 0) == 0:
                score += 30
                signals.append(f"new_tool:{event.tool}")
            tgt = event.target_host or event.target_path
            if tgt and base.target_counts.get(tgt, 0) == 0:
                score += 20
                signals.append(f"new_target:{tgt}")
            rejects = base.verdict_counts.get(Verdict.REJECT.value, 0)
            if base.observations and rejects / base.observations > 0.2:
                score += 30
                signals.append("high_reject_rate")
        if verdict == Verdict.REJECT:
            score += 25
            signals.append("hard_reject")
        recent_rejects = sum(1 for _, v in self._recent[event.bot_id][-10:] if v == Verdict.REJECT)
        if recent_rejects >= 3:
            score += 30
            signals.append("reject_burst")

        base.observations += 1
        if event.tool:
            base.tool_counts[event.tool] += 1
        tgt = event.target_host or event.target_path
        if tgt:
            base.target_counts[tgt] += 1
        base.verdict_counts[verdict.value] += 1
        self._recent[event.bot_id].append((event, verdict))
        if base.observations >= self.calibration_observations:
            base.calibrated = True

        score = min(score, 100)
        if score >= self.quarantine_score and base.calibrated:
            level = "quarantine_recommended"
        elif score >= self.watch_score:
            level = "watch"
        else:
            return None
        return ScoutFlag(bot_id=event.bot_id, level=level, score=score,
                         signals=signals, calibrated=base.calibrated)


def format_batched_alert(flags: list[ScoutFlag]) -> str:
    """One message per incident batch, evidence included, no per-event spam."""
    if not flags:
        return ""
    by_bot: dict[str, list[ScoutFlag]] = {}
    for f in flags:
        by_bot.setdefault(f.bot_id, []).append(f)
    lines = ["Aegis Scout alert (recommendation only — Wallace decides):"]
    for bot, bot_flags in sorted(by_bot.items()):
        worst = max(bot_flags, key=lambda f: f.score)
        all_signals = sorted({s for f in bot_flags for s in f.signals})
        lines.append(
            f"- {bot}: {worst.level} (score {worst.score}, {len(bot_flags)} flag(s), "
            f"calibrated={worst.calibrated}) signals: {', '.join(all_signals)}"
        )
    return "\n".join(lines)
