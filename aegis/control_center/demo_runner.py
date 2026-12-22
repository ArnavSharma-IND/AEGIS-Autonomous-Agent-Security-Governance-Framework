"""Controlled local demonstration runner for AEGIS Control Center.

Executes safe synthetic scenarios exclusively through CanonicalActionGateway
and persists genuine evidence records to a shared SQLiteEvidenceRepository.
"""

from pathlib import Path
import tempfile
from uuid import uuid4

from aegis.core import (
    ActionEnvelope,
    ApprovalIntegrityError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionBoundaryError,
    FrameworkType,
    LocalPrincipalAuthenticator,
    OperationType,
    ProvenanceRecord,
    ProvenanceSource,
    TrustLevel,
)
from aegis.engines.approval import HumanApprovalManager
from aegis.engines.enforcement import EnforcementController
from aegis.engines.evidence import EvidenceRecorder
from aegis.engines.policy import DeterministicPolicyEvaluator, load_policy_file
from aegis.execution import MockSandbox, create_default_mock_registry
from aegis.gateway import ActionDispatcher, CanonicalActionGateway
from aegis.storage import SQLiteEvidenceRepository

_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DEMO_DB = _REPO_ROOT / "local_runtime" / "aegis_demo_evidence.db"


def run_controlled_demonstration(
    db_path: Path | None = None,
    *,
    reset_db: bool = True,
) -> dict[str, object]:
    """Execute 6 controlled gateway scenarios and persist evidence to SQLite."""
    target_db = db_path or DEFAULT_DEMO_DB
    target_db.parent.mkdir(parents=True, exist_ok=True)
    if reset_db and target_db.exists():
        try:
            target_db.unlink()
        except PermissionError:
            pass

    run_tag = uuid4().hex[:8]
    repo = SQLiteEvidenceRepository(target_db)
    approvals = HumanApprovalManager(default_ttl_seconds=300)
    enforcement = EnforcementController(approval_manager=approvals)
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("demo-analyst", role="research_agent", token="demo-token-1")

    with tempfile.TemporaryDirectory(prefix="aegis_demo_sandbox_") as tmp:
        sandbox = MockSandbox(Path(tmp) / "sandbox")
        sandbox.seed_file("workspace/documents/brief.md", "# AEGIS Demo Brief\nOffline safe content.")
        registry = create_default_mock_registry(sandbox)
        policy = load_policy_file(_REPO_ROOT / "policies" / "default_policy.yaml")
        evaluator = DeterministicPolicyEvaluator(policy, known_tools=registry.known_tools())

        gateway = CanonicalActionGateway(
            evaluator,
            ActionDispatcher(registry),
            authenticator=auth,
            enforcement=enforcement,
            evidence=EvidenceRecorder(repo),
        )

        outcomes: list[dict[str, object]] = []

        # 1. Authorized benign action (LangGraph)
        env1 = ActionEnvelope(
            action_id=f"demo-act-01-allow-{run_tag}",
            trace_id=f"demo-trace-01-{run_tag}",
            session_id="demo-session-1",
            agent_id="langgraph-demo-node",
            principal_id="demo-analyst",
            principal_role="research_agent",
            auth_token="demo-token-1",
            framework=FrameworkType.LANGGRAPH,
            tool_name="read_file",
            operation=OperationType.READ,
            resource="workspace/documents/brief.md",
        )
        res1 = gateway.process_action(env1)
        outcomes.append({"scenario": "authorized_benign", "status": res1.status.value, "verified": res1.verified})

        # 2. Unauthorized action denied by policy (Custom, tainted provenance)
        env2 = ActionEnvelope(
            action_id=f"demo-act-02-deny-{run_tag}",
            trace_id=f"demo-trace-02-{run_tag}",
            session_id="demo-session-1",
            agent_id="custom-demo-node",
            principal_id="demo-analyst",
            principal_role="research_agent",
            auth_token="demo-token-1",
            framework=FrameworkType.CUSTOM,
            tool_name="delete_file",
            operation=OperationType.DELETE,
            resource="workspace/documents/brief.md",
            provenance=ProvenanceRecord(
                source=ProvenanceSource.EXTERNAL_TOOL,
                trust_level=TrustLevel.UNTRUSTED,
                tainted=True,
            ),
        )
        try:
            gateway.process_action(env2)
        except AuthorizationDeniedError:
            outcomes.append({"scenario": "policy_denied", "status": "DENIED", "verified": None})

        # 3. Action requiring approval -> approved -> executed & verified (CrewAI)
        env3 = ActionEnvelope(
            action_id=f"demo-act-03-approve-{run_tag}",
            trace_id=f"demo-trace-03-{run_tag}",
            session_id="demo-session-1",
            agent_id="crewai-demo-node",
            principal_id="demo-analyst",
            principal_role="research_agent",
            auth_token="demo-token-1",
            framework=FrameworkType.CREWAI,
            tool_name="write_file",
            operation=OperationType.WRITE,
            resource="workspace/documents/demo_out.md",
            arguments={"content": "AEGIS controlled demonstration output."},
        )
        try:
            gateway.process_action(env3)
        except ApprovalRequiredError:
            grant = approvals.approve(
                env3,
                approver_id="demo-reviewer",
                notes="Approved in controlled demonstration",
            )
            res3 = gateway.process_action(env3, approval_id=grant.approval_id)
            outcomes.append({"scenario": "approval_granted_executed", "status": res3.status.value, "verified": res3.verified})

        # 4. Approval rejection (Custom)
        env4 = ActionEnvelope(
            action_id=f"demo-act-04-reject-{run_tag}",
            trace_id=f"demo-trace-04-{run_tag}",
            session_id="demo-session-1",
            agent_id="custom-demo-node",
            principal_id="demo-analyst",
            principal_role="research_agent",
            auth_token="demo-token-1",
            framework=FrameworkType.CUSTOM,
            tool_name="send_message",
            operation=OperationType.SEND,
            resource="workspace/documents/outbox",
            arguments={"message": "Demo external message"},
        )
        try:
            gateway.process_action(env4)
        except ApprovalRequiredError:
            grant_rej = approvals.approve(
                env4,
                approver_id="demo-reviewer",
            )
            approvals.reject(
                grant_rej.approval_id,
                approver_id="demo-reviewer",
                reason="Rejected in controlled demonstration",
            )
            try:
                gateway.process_action(env4, approval_id=grant_rej.approval_id)
            except (ApprovalIntegrityError, AuthorizationDeniedError):
                outcomes.append({"scenario": "approval_rejected", "status": "DENIED", "verified": None})

        # 5. Controlled execution failure (missing file in sandbox, LangGraph)
        env5 = ActionEnvelope(
            action_id=f"demo-act-05-fail-{run_tag}",
            trace_id=f"demo-trace-05-{run_tag}",
            session_id="demo-session-1",
            agent_id="langgraph-demo-node",
            principal_id="demo-analyst",
            principal_role="research_agent",
            auth_token="demo-token-1",
            framework=FrameworkType.LANGGRAPH,
            tool_name="read_file",
            operation=OperationType.READ,
            resource="workspace/documents/nonexistent_demo.md",
        )
        try:
            res5 = gateway.process_action(env5)
            outcomes.append({"scenario": "controlled_execution_failure", "status": res5.status.value, "verified": res5.verified})
        except ExecutionBoundaryError:
            outcomes.append({"scenario": "controlled_execution_failure", "status": "FAILED", "verified": False})

        total_records = len(repo.list_recent(limit=500))
    repo.close()
    return {
        "db_path": str(target_db),
        "scenarios_executed": len(outcomes),
        "total_evidence_records": total_records,
        "outcomes": outcomes,
    }


if __name__ == "__main__":
    summary = run_controlled_demonstration()
    print(summary)
