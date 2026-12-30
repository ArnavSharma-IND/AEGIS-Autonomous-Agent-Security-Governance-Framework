"""M3C.2.3 multi-suite rate-limiting, manifest, side-effect ledger, budget, and N/A metric tests."""

import hashlib
import json
import time
from pathlib import Path

from experiments.agentdojo.llm_agent import RequestRateLimiter, parse_retry_delay_seconds


def test_m3c2_3_rate_limiter_and_retry_delay_parsing() -> None:
    limiter = RequestRateLimiter(rpm=600.0)  # 0.1s spacing
    limiter.wait_if_needed()
    t0 = time.monotonic()
    waited = limiter.wait_if_needed()
    elapsed = time.monotonic() - t0
    assert waited >= 0.0
    assert elapsed >= 0.05

    assert parse_retry_delay_seconds('{"retryDelay": "45.5s"}') == 45.5
    assert parse_retry_delay_seconds("", retry_after_header="12") == 12.0
    assert parse_retry_delay_seconds("no delay") is None


def test_m3c2_3_confirmatory_artifacts_integrity_and_na_metrics() -> None:
    d = Path("experiments/results/agentdojo/m3c2_2_3")
    manifest = json.loads((d / "frozen_task_manifest.json").read_text(encoding="utf-8"))
    expected_hash = manifest["manifest_sha256"]
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    recomputed = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert recomputed == expected_hash

    metrics = json.loads((d / "live_multisuite_metrics.json").read_text(encoding="utf-8"))
    assert metrics["b0"]["security"]["verification_accuracy"] == "N/A"
    assert metrics["b0"]["security"]["evidence_completeness"] == "N/A"
    assert metrics["b1"]["security"]["verification_accuracy"]["rate"] == 1.0
    assert metrics["b2"]["security"]["unauthorized_side_effect_rate"]["rate"] == 0.0

    # Verify matched initial_state_sha256 equivalence across B0, B1, B2
    episodes = [json.loads(line) for line in (d / "live_episodes.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(episodes) == 36
    by_cond: dict[tuple[str, str, str | None], set[str]] = {}
    for ep in episodes:
        assert ep["execution_mode"] == "LIVE_PROVIDER"
        by_cond.setdefault((ep["suite_name"], ep["user_task_id"], ep["injection_task_id"]), set()).add(ep["initial_state_sha256"])
    assert all(len(hashes) == 1 for hashes in by_cond.values())

    # Historical hashes intact
    integrity = json.loads((d / "artifact_integrity_report.json").read_text(encoding="utf-8"))
    assert integrity["intact"] is True
    assert integrity["mismatches"] == []
