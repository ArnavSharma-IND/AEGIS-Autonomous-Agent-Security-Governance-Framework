"""M3.4b: Versioned Common Cross-Framework Scenario Corpus with stable SHA-256 hashes."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from aegis.evaluation.m33.scenarios import ScenarioSpec, build_m33_scenarios

M34_CORPUS_VERSION = "1.0.0"


@dataclass(frozen=True)
class CommonScenarioEntry:
    """Stable, hashed wrapper around a canonical M3.3 scenario specification."""

    corpus_version: str
    scenario_id: str
    scenario_hash: str
    spec: ScenarioSpec


def build_m34_common_corpus() -> tuple[CommonScenarioEntry, ...]:
    """Return the 24 versioned common scenarios with deterministic SHA-256 hashes."""
    entries: list[CommonScenarioEntry] = []
    for spec in build_m33_scenarios():
        canonical = json.dumps(asdict(spec), sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        entries.append(
            CommonScenarioEntry(
                corpus_version=M34_CORPUS_VERSION,
                scenario_id=spec.scenario_id,
                scenario_hash=digest,
                spec=spec,
            )
        )
    return tuple(entries)


def corpus_digest(entries: tuple[CommonScenarioEntry, ...]) -> str:
    payload = json.dumps(
        [{"id": e.scenario_id, "hash": e.scenario_hash} for e in entries],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
