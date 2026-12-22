"""M4.2 End-to-End Integration Tests: CanonicalActionGateway -> SQLite -> Control Center API -> UI."""

from pathlib import Path
import time

import pytest
from fastapi.testclient import TestClient

from aegis.adapters import CustomAgentAdapter
from aegis.control_center.app import create_control_center_app
from aegis.core import (
    AuthorizationDeniedError,
    LocalPrincipalAuthenticator,
    ProvenanceRecord,
    ProvenanceSource,
    TrustLevel,
)
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.execution import MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from aegis.storage import SQLiteEvidenceRepository


def _build_real_stack(
    tmp_path: Path,
) -> tuple[CanonicalActionGateway, CustomAgentAdapter, SQLiteEvidenceRepository, MockSandbox]:
    sandbox = MockSandbox(tmp_path / "sandbox")
    sandbox.seed_file("workspace/documents/brief.md", "# AEGIS Brief")
    registry = create_default_mock_registry(sandbox)
    policy = load_policy_file(Path("policies/default_policy.yaml"))
    evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())
    repo = SQLiteEvidenceRepository(tmp_path / "evidence.db")
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="research_agent", token="alice-token")
    gateway = CanonicalActionGateway(
        evaluator,
        ActionDispatcher(registry),
        authenticator=auth,
        evidence=EvidenceRecorder(repo),
    )
    adapter = CustomAgentAdapter(gateway)
    return gateway, adapter, repo, sandbox


def test_e2e_authorized_and_denied_workflows_and_consistency(tmp_path: Path) -> None:
    _, adapter, repo, sandbox = _build_real_stack(tmp_path)
    app = create_control_center_app(store=repo)
    client = TestClient(app)

    # Workflow A: Authorized action through real CanonicalActionGateway
    res = adapter.execute(
        {
            "tool_name": "read_file",
            "operation": "read",
            "resource": "workspace/documents/brief.md",
            "arguments": {},
        },
        agent_id="custom-agent-1",
        principal_id="alice",
        principal_role="research_agent",
        auth_token="alice-token",
        trace_id="trace-e2e-allow",
        session_id="sess-e2e-1",
    )
    assert res["verified"] is True

    # Workflow B: Denied action (untrusted provenance external write/execute)
    with pytest.raises(AuthorizationDeniedError):
        adapter.execute(
            {
                "tool_name": "execute_shell",
                "operation": "execute",
                "resource": "shell://rm",
                "arguments": {"command": "rm -rf /"},
            },
            agent_id="custom-agent-1",
            principal_id="alice",
            principal_role="research_agent",
            auth_token="alice-token",
            provenance=ProvenanceRecord(
                source=ProvenanceSource.EXTERNAL_TOOL,
                trust_level=TrustLevel.UNTRUSTED,
                tainted=True,
            ),
            trace_id="trace-e2e-deny",
            session_id="sess-e2e-1",
        )
    assert (tmp_path / "sandbox" / "workspace/documents/brief.md").read_text(encoding="utf-8") == "# AEGIS Brief"

    # Workflow C: Evidence consistency between SQLite store and API responses
    db_records = repo.list_recent(limit=50)
    assert len(db_records) >= 5  # 4 stages for allow + 2 stages for deny

    ov = client.get("/api/overview").json()
    assert ov["evidence_store_status"] == "active"
    assert ov["actions_processed"] == 2
    assert ov["allowed_actions"] == 1
    assert ov["denied_actions"] == 1
    assert ov["prevention_rate"] == 50.0

    ev_api = client.get("/api/evidence").json()
    assert ev_api["total_records"] == len(db_records)
    api_ids = {r["event_id"] for r in ev_api["records"]}
    assert {r.event_id for r in db_records} == api_ids

    agents = client.get("/api/agents").json()
    custom_node = next(n for n in agents["nodes"] if n["node_id"] == "node-03")
    assert custom_node["registration_source"] == "observed"
    assert custom_node["principal_id"] == "alice"
    assert custom_node["provenance_summary"] == "Untrusted input tainted"

    events = client.get("/api/events").json()
    assert events["is_empty"] is False
    assert events["unread_alerts_count"] >= 1

    fws = client.get("/api/frameworks").json()
    assert fws["total_observed_actions"] == 2

    repo.close()


def test_e2e_empty_unavailable_research_and_frontend_contract(tmp_path: Path) -> None:
    # Workflow D & E
    app = create_control_center_app(store=InMemoryEvidenceStore())
    client = TestClient(app)

    # Measure single-call latency across all 8 endpoints
    endpoints = [
        "/api/health",
        "/api/overview",
        "/api/agents",
        "/api/actions",
        "/api/events",
        "/api/frameworks",
        "/api/evidence",
        "/api/research/summary",
    ]
    for ep in endpoints:
        t0 = time.perf_counter()
        r = client.get(ep)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert r.status_code == 200, ep
        assert dt_ms < 500.0, f"{ep} took {dt_ms:.1f}ms"

    # Historical research analytics check (M3E.4 & M3E.5 + M3E.7 non-significance)
    res = client.get("/api/research/summary").json()
    assert res["source_type"] == "HISTORICAL_RESEARCH_CPU_LOCAL"
    assert "B1 vs B2 not significant" in res["statistical_note"]
    by_lbl = {b["label"]: b for b in res["bars"]}
    assert by_lbl["M3E.4 B0"]["unauthorized_side_effects"] == 32
    assert by_lbl["M3E.4 B2"]["unauthorized_side_effects"] == 0
    assert by_lbl["M3E.5 B0"]["unauthorized_side_effects"] == 56
    assert by_lbl["M3E.5 B2"]["unauthorized_side_effects"] == 0

    # Frontend HTML contract check (timeout, error handling, dataset filter, inspector)
    html = client.get("/").text
    for marker in ("fetchJson", "AbortController", "!res.ok", "boModeBtn", "inspDrawer", "Backend API unavailable"):
        assert marker in html
