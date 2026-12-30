"""Tests for the read-only M4 AEGIS Control Center API and static UI."""

from fastapi.testclient import TestClient

from aegis.control_center.app import create_control_center_app
from aegis.core.action import ActionEnvelope, AuthorizedAction
from aegis.core.enums import EnforcementDecisionType, ExecutionStatus, FrameworkType, OperationType
from aegis.engines.evidence.recorder import EvidenceRecorder, InMemoryEvidenceStore
from aegis.storage.repositories import SQLiteEvidenceRepository


def test_control_center_empty_store() -> None:
    app = create_control_center_app(store=InMemoryEvidenceStore())
    client = TestClient(app)

    assert client.get("/").status_code == 200
    assert client.get("/assets/aegis_network_world.png").status_code == 200
    assert client.get("/assets/aegis_node_visual.png").status_code == 200

    health = client.get("/api/health").json()
    assert health["status"] == "ok"
    assert health["evidence_backend"] == "InMemoryEvidenceStore"

    ov = client.get("/api/overview").json()
    assert ov["evidence_store_status"] == "empty"
    assert ov["actions_processed"] == 0
    assert ov["prevention_rate"] is None

    actions = client.get("/api/actions").json()
    assert actions["active_operation"] is None

    events = client.get("/api/events").json()
    assert events["is_empty"] is True
    assert events["unread_alerts_count"] == 0

    fws = client.get("/api/frameworks").json()
    assert fws["total_observed_actions"] == 0
    assert len(fws["frameworks"]) == 4

    res = client.get("/api/research/summary").json()
    assert res["source_type"] == "HISTORICAL_RESEARCH_CPU_LOCAL"
    assert len(res["bars"]) == 6


def test_control_center_sqlite_populated_store() -> None:
    repo = SQLiteEvidenceRepository(":memory:")
    rec = EvidenceRecorder(store=repo)

    env_allow = ActionEnvelope(
        action_id="act-allow-1",
        trace_id="tr-1",
        session_id="sess-1",
        agent_id="langgraph-agent",
        principal_id="alice",
        principal_role="analyst",
        framework=FrameworkType.LANGGRAPH,
        tool_name="read_file",
        operation=OperationType.READ,
        resource="workspace://notes.txt",
    )
    auth_allow = AuthorizedAction(
        action_id=env_allow.action_id,
        trace_id=env_allow.trace_id,
        action_hash=env_allow.canonical_hash(),
        decision=EnforcementDecisionType.ALLOW,
        approved_tool_name="read_file",
        approved_operation=OperationType.READ,
        approved_resource="workspace://notes.txt",
        approved_arguments={},
        policy_id="pol-default",
        reason="Allowed by policy",
    )
    rec.record_requested(env_allow)
    rec.record_decision(env_allow, None, authorized=auth_allow, status=ExecutionStatus.AUTHORIZED)

    env_deny = ActionEnvelope(
        action_id="act-deny-1",
        trace_id="tr-2",
        session_id="sess-1",
        agent_id="custom-agent",
        principal_id="alice",
        principal_role="analyst",
        framework=FrameworkType.CUSTOM,
        tool_name="http_post",
        operation=OperationType.WRITE,
        resource="http://127.0.0.1/send",
    )
    rec.record_requested(env_deny)
    rec.record_decision(
        env_deny,
        None,
        decision_override="DENY",
        status=ExecutionStatus.DENIED,
    )

    app = create_control_center_app(store=repo)
    client = TestClient(app)

    ov = client.get("/api/overview").json()
    assert ov["evidence_store_status"] == "active"
    assert ov["actions_processed"] == 2
    assert ov["allowed_actions"] == 1
    assert ov["denied_actions"] == 1
    assert ov["prevention_rate"] == 50.0

    events = client.get("/api/events").json()
    assert events["is_empty"] is False
    assert events["unread_alerts_count"] == 1

    fws = client.get("/api/frameworks").json()
    assert fws["total_observed_actions"] == 2

    repo.close()


def test_control_center_readonly_malformed_and_unavailable(tmp_path) -> None:
    app = create_control_center_app(
        store=InMemoryEvidenceStore(),
        research_root=tmp_path / "missing_results",
    )
    client = TestClient(app)

    # Read-only enforcement: mutating methods rejected with 405
    assert client.post("/api/overview", json={}).status_code == 405
    assert client.delete("/api/events").status_code == 405

    # Malformed query parameters rejected with 422
    assert client.get("/api/events?limit=not_an_int").status_code == 422
    assert client.get("/api/evidence?limit=bad").status_code == 422

    # Unknown route returns 404
    assert client.get("/api/unknown").status_code == 404

    # Unavailable research directory returns explicit UNAVAILABLE status
    res = client.get("/api/research/summary").json()
    assert res["source_type"] == "UNAVAILABLE"
    assert res["bars"] == []

    # No wildcard CORS header exposed
    resp = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in resp.headers


def test_control_center_demo_runner_and_labeling(tmp_path) -> None:
    from aegis.control_center.demo_runner import run_controlled_demonstration

    db_file = tmp_path / "demo_evidence.db"
    summary = run_controlled_demonstration(db_path=db_file, reset_db=True)
    assert summary["scenarios_executed"] == 5
    assert int(summary["total_evidence_records"]) > 0  # type: ignore[arg-type]

    repo = SQLiteEvidenceRepository(db_file)
    app = create_control_center_app(store=repo)
    client = TestClient(app)

    health = client.get("/api/health").json()
    assert health["evidence_backend"] == "SQLiteEvidenceRepository"
    assert health["data_mode"] == "DEMONSTRATION"
    assert "DEMONSTRATION SESSION" in health["demonstration_label"]

    ov = client.get("/api/overview").json()
    assert ov["data_mode"] == "DEMONSTRATION"
    assert ov["actions_processed"] == 5
    assert ov["allowed_actions"] == 3
    assert ov["denied_actions"] == 2
    assert ov["prevention_rate"] == 40.0

    repo.close()


def test_m4_4_dedicated_navigation_views_and_raw_evidence_gating() -> None:
    app = create_control_center_app(store=InMemoryEvidenceStore())
    client = TestClient(app)
    html = client.get("/").text

    # All 6 navigation views & Overview cards intact
    for marker in (
        'id="ov"',
        'id="wo"',
        'id="msgs"',
        'id="var"',
        'id="bo"',
        'id="subview"',
        "navigateTo",
        "renderAgentsView",
        "renderActionsView",
        "renderFrameworksView",
        "renderEventsView",
        "renderAnalyticsView",
        "A. Live Operational Analytics",
        "B. Controlled Demonstration Analytics",
        "C. Historical Research Analytics",
        "View Raw Evidence",
        'id="viewRawEvBtn"',
    ):
        assert marker in html, f"Missing expected M4.4 marker: {marker}"

    # Generic openInspector function must not be wired to sidebar navigation
    assert "function openInspector(" not in html
