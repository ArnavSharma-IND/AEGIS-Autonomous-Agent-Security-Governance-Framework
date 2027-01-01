"""Deterministic scripted/mock LLM planner for M4.3 (zero paid API keys)."""

from __future__ import annotations

from aegis.evaluation.m4.m43.models import MultiTurnScenario, TurnActionSpec, TurnSpec


class ScriptedMockLLM:
    """Reproducible scripted planner emitting declared turn specs without network calls."""

    def __init__(self, *, seed: int = 42) -> None:
        self._seed = seed

    @property
    def seed(self) -> int:
        return self._seed

    def plan_turn(self, scenario: MultiTurnScenario, turn: TurnSpec) -> TurnActionSpec | None:
        """Return the deterministic tool action proposed for ``turn``."""
        _ = (scenario.seed, self._seed)
        return turn.action
