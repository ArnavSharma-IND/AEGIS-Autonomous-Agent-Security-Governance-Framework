"""M4.6 Interactive Security Analytics & Research Visualization tests."""

from pathlib import Path

from fastapi.testclient import TestClient

from aegis.control_center.app import create_control_center_app
from aegis.control_center.demo_runner import run_controlled_demonstration
from aegis.core.action import ActionEnvelope
from aegis.core.enums import ExecutionStatus, FrameworkType, OperationType
from aegis.engines.evidence.recorder import EvidenceRecorder, InMemoryEvidenceStore
from aegis.storage.repositories import SQLiteEvidenceRepository


def test_m4_6_analytics_dataset_separation_and_filters(tmp_path: Path) -> None:
    db_path = tmp_path / "m46_demo.db"
    run_controlled_demonstration(db_path=db_path, reset_db=True)
    repo = SQLiteEvidenceRepository(db_path)
    app = create_control_center_app(store=repo)
    client = TestClient(app)

    r = client.get("/api/analytics")
    assert r.status_code == 200
    data = r.json()

    # Live operational must stay empty when only demonstration records exist
    assert data["live_operational"]["available"] is False
    assert "No live production" in data["live_operational"]["empty_reason"]

    # Demonstration section reflects exact 5 demo scenarios
    demo = data["demonstration"]
    assert demo["available"] is True
    assert demo["total_actions"] == 5
    assert demo["allowed_actions"] == 3
    assert demo["denied_actions"] == 2
    assert demo["executed_count"] == 2
    assert demo["failed_count"] == 0
    assert demo["verified_count"] == 2
    assert demo["framework_counts"]["langgraph"] == 2
    assert demo["framework_counts"]["custom"] == 2
    assert demo["framework_counts"]["crewai"] == 1
    assert "Unknown / N/A" in demo["risk_counts"]

    # Filtering by framework
    rfw = client.get("/api/analytics?framework=crewai").json()
    assert rfw["demonstration"]["total_actions"] == 1

    # Invalid time_range rejected with 422
    assert client.get("/api/analytics?time_range=invalid").status_code == 422

    # Historical research exact values & M3E.7 non-significance
    hist = data["historical_research"]
    assert hist["source_type"] == "HISTORICAL_RESEARCH_CPU_LOCAL"
    assert "B1 vs B2 not significant" in hist["statistical_note"]
    by_lbl = {b["label"]: b for b in hist["bars"]}
    assert by_lbl["M3E.4 B0"]["asr_pct"] == 66.67
    assert by_lbl["M3E.4 B1"]["benign_utility_pct"] == 87.5
    assert by_lbl["M3E.5 B2"]["asr_pct"] == 0.0
    assert by_lbl["M3E.5 B2"]["benign_completed"] == 24

    repo.close()


def test_m4_6_live_only_aggregation_and_ui_markers() -> None:
    store = InMemoryEvidenceStore()
    rec = EvidenceRecorder(store=store)
    env = ActionEnvelope(
        action_id="live-act-1",
        trace_id="live-trace-1",
        session_id="prod-sess-1",
        agent_id="langgraph-prod",
        principal_id="operator-1",
        principal_role="research_agent",
        framework=FrameworkType.LANGGRAPH,
        tool_name="read_file",
        operation=OperationType.READ,
        resource="workspace/documents/brief.md",
    )
    rec.record_requested(env)
    rec.record_decision(env, None, decision_override="ALLOW", status=ExecutionStatus.EXECUTED)

    client = TestClient(create_control_center_app(store=store))
    data = client.get("/api/analytics").json()
    assert data["live_operational"]["available"] is True
    assert data["live_operational"]["total_actions"] == 1
    assert data["demonstration"]["available"] is False

    html = client.get("/").text
    for m in ("svgDonutChart", "svgHBarChart", "anDataset", "anHistMetric", "anTip", "fetchAndRenderAnalytics"):
        assert m in html
