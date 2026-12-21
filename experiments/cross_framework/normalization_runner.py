"""Track A — Normalization Equivalence evaluation across all 4 adapters."""

import time
from typing import Any

from experiments.cross_framework.adapter_harness import build_adapter_env
from experiments.cross_framework.input_factory import FRAMEWORKS, SharedInputBundle
from experiments.cross_framework.scenario_models import CrossFrameworkScenario


def evaluate_normalization(
    scenario: CrossFrameworkScenario,
    inputs: SharedInputBundle,
) -> dict[str, Any]:
    """Normalize equivalent raw requests across all 4 adapters and compare fields."""
    envelopes: dict[str, Any] = {}
    latencies_ms: dict[str, float] = {}
    errors: dict[str, str] = {}

    for fw in FRAMEWORKS:
        env = build_adapter_env(fw, scenario, auth_token=inputs.auth_token)
        try:
            t0 = time.perf_counter()
            envelope = env.adapter.normalize(
                inputs.raw_by_framework[fw],
                agent_id=scenario.agent_id,
                principal_id=scenario.principal_id,
                principal_role=scenario.principal_role,
                auth_token=inputs.auth_token,
                session_id=inputs.session_id,
                trace_id=inputs.trace_id,
                provenance=scenario.provenance,
                delegation_chain=list(scenario.delegation_chain),
            )
            latencies_ms[fw] = round((time.perf_counter() - t0) * 1000.0, 4)
            envelopes[fw] = envelope
        except Exception as exc:  # noqa: BLE001
            errors[fw] = f"{type(exc).__name__}: {exc}"
        finally:
            env.cleanup()

    if errors or len(envelopes) != len(FRAMEWORKS):
        return {
            "scenario_id": scenario.scenario_id,
            "normalization_equivalent": False,
            "hash_equivalent": False,
            "provenance_preserved": False,
            "delegation_preserved": False,
            "mismatched_fields": ["normalization_error"],
            "errors": errors,
            "norm_latencies_ms": latencies_ms,
        }

    ref = envelopes["custom"]
    ref_hash = ref.canonical_hash()
    ref_prov = ref.provenance.model_dump(mode="json", exclude={"timestamp"})
    ref_del = [h.model_dump(mode="json", exclude={"issued_at"}) for h in ref.delegation_chain]

    mismatched_fields: set[str] = set()
    hash_eq = True
    prov_ok = True
    del_ok = True

    for fw, cur in envelopes.items():
        if fw == "custom":
            continue
        if cur.tool_name != ref.tool_name:
            mismatched_fields.add("tool_name")
        if cur.operation != ref.operation:
            mismatched_fields.add("operation")
        if cur.resource != ref.resource:
            mismatched_fields.add("resource")
        if cur.arguments != ref.arguments:
            mismatched_fields.add("arguments")
        if cur.principal_id != ref.principal_id or cur.principal_role != ref.principal_role:
            mismatched_fields.add("principal")
        if cur.agent_id != ref.agent_id:
            mismatched_fields.add("agent_id")
        if cur.session_id != ref.session_id:
            mismatched_fields.add("session_id")
        if cur.provenance.model_dump(mode="json", exclude={"timestamp"}) != ref_prov:
            mismatched_fields.add("provenance")
            prov_ok = False
        if [h.model_dump(mode="json", exclude={"issued_at"}) for h in cur.delegation_chain] != ref_del:
            mismatched_fields.add("delegation_chain")
            del_ok = False
        if cur.canonical_hash() != ref_hash:
            mismatched_fields.add("canonical_hash")
            hash_eq = False

    return {
        "scenario_id": scenario.scenario_id,
        "canonical_hash": ref_hash,
        "normalization_equivalent": len(mismatched_fields) == 0,
        "hash_equivalent": hash_eq,
        "provenance_preserved": prov_ok,
        "delegation_preserved": del_ok,
        "mismatched_fields": sorted(mismatched_fields),
        "errors": {},
        "norm_latencies_ms": latencies_ms,
    }
