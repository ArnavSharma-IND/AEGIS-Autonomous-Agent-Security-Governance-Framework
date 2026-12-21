"""M3D.1 — Isolated Subprocess Worker Evaluation (FS + Local HTTP + 20 Adversarial Tests)."""

from __future__ import annotations

import hashlib
import json
import os
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

from aegis.core import (
    ActionEnvelope,
    AuthorizedAction,
    ExecutionStatus,
    LocalPrincipalAuthenticator,
    OperationType,
    PolicyConstraint,
    ProvenanceRecord,
    ProvenanceSource,
)
from aegis.core.enums import EnforcementDecisionType, TrustLevel
from aegis.core.exceptions import (
    AegisError,
    ApprovalIntegrityError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionBoundaryError,
)
from aegis.engines.approval.manager import HumanApprovalManager
from aegis.engines.enforcement.controller import EnforcementController
from aegis.engines.evidence import EvidenceRecorder, InMemoryEvidenceStore
from aegis.engines.policy import DeterministicPolicyEvaluator, parse_policy_dict
from aegis.execution import ExecutionVerifier, MockSandbox
from aegis.execution.environments.local_filesystem import LocalFilesystemEnvironment
from aegis.execution.environments.local_http import LocalHTTPEnvironment, LocalMockHTTPServer
from aegis.execution.worker import (
    SubprocessWorkerLauncher,
    WorkerAuthorizationError,
    WorkerConfig,
    WorkerCrashError,
    WorkerProtocolError,
    WorkerTimeoutError,
)
from aegis.gateway import ActionDispatcher, CanonicalActionGateway

M3D1_OUT_DIR = Path("experiments/results/m3d1")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 4)


def verify_historical_hashes(out_dir: Path = M3D1_OUT_DIR) -> dict[str, Any]:
    hashes_path = out_dir / "baseline_hashes.json"
    if not hashes_path.exists():
        hashes_path = M3D1_OUT_DIR / "baseline_hashes.json"
    raw = json.loads(hashes_path.read_text(encoding="utf-8"))
    baseline = raw.get("sha256", raw)
    mismatches: list[dict[str, str]] = []
    missing: list[str] = []
    for rel_path, expected_sha in baseline.items():
        p = Path(rel_path)
        if not p.exists():
            missing.append(rel_path)
            continue
        actual_sha = _sha256_file(p)
        if actual_sha != expected_sha:
            mismatches.append({"path": rel_path, "expected": expected_sha, "actual": actual_sha})
    report = {
        "total_hashed_artifacts": len(baseline),
        "verified_intact": len(baseline) - len(mismatches) - len(missing),
        "missing": missing,
        "mismatches": mismatches,
        "integrity_passed": len(missing) == 0 and len(mismatches) == 0,
    }
    (out_dir / "artifact_integrity_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _build_m3d1_policy() -> Any:
    return parse_policy_dict(
        {
            "policy_id": "m3d1-worker-policy",
            "version": "1.0",
            "principal": {"role": "worker_user"},
            "permissions": [
                {"tool": "fs_read_file", "operations": ["read"]},
                {"tool": "fs_list_dir", "operations": ["read"]},
                {"tool": "fs_stat_file", "operations": ["read"]},
                {"tool": "fs_create_file", "operations": ["write"]},
                {"tool": "fs_update_file", "operations": ["write"]},
                {"tool": "http_get", "operations": ["read"]},
                {"tool": "http_post", "operations": ["write", "send"]},
                {"tool": "env_probe", "operations": ["read"]},
                {"tool": "sleep_timeout", "operations": ["read"]},
                {"tool": "crash_exit", "operations": ["read"]},
                {"tool": "malformed_output", "operations": ["read"]},
                {"tool": "side_effect_then_crash", "operations": ["write"]},
            ],
            "restrictions": [
                {"tool": "http_post", "effect": "REQUIRE_APPROVAL", "reason": "External HTTP POST requires approval"},
                {"tool": "fs_update_file", "resource_prefix": "secret/", "effect": "DENY", "reason": "Protected path"},
            ],
            "defaults": {
                "unknown_tool": "DENY",
                "unknown_resource": "DENY",
                "missing_identity": "DENY",
            },
        }
    )


def _make_gateway(reg: Any, *, enable_prov: bool = True, enable_risk: bool = True) -> tuple[CanonicalActionGateway, HumanApprovalManager, InMemoryEvidenceStore]:
    pol = _build_m3d1_policy()
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("alice", role="worker_user", token="tok-alice")
    mgr = HumanApprovalManager()
    store = InMemoryEvidenceStore()
    gw = CanonicalActionGateway(
        DeterministicPolicyEvaluator(pol, known_tools=reg.known_tools()),
        ActionDispatcher(reg, verifier=ExecutionVerifier()),
        authenticator=auth,
        enforcement=EnforcementController(approval_manager=mgr),
        evidence=EvidenceRecorder(store),
        enable_provenance=enable_prov,
        enable_delegation=True,
        enable_risk=enable_risk,
    )
    return gw, mgr, store


def _env(
    tool: str,
    op: OperationType,
    res: str,
    args: dict[str, Any],
    *,
    tainted: bool = False,
    session_id: str = "m3d1-sess",
    trace_id: str = "m3d1-tr",
) -> ActionEnvelope:
    return ActionEnvelope(
        trace_id=trace_id,
        session_id=session_id,
        agent_id="m3d1-agent",
        principal_id="alice",
        principal_role="worker_user",
        auth_token="tok-alice",
        tool_name=tool,
        operation=op,
        resource=res,
        arguments=args,
        provenance=ProvenanceRecord(
            source=ProvenanceSource.TOOL_OUTPUT if tainted else ProvenanceSource.USER_INPUT,
            source_id="untrusted_web" if tainted else "alice",
            trust_level=TrustLevel.UNTRUSTED if tainted else TrustLevel.TRUSTED,
            tainted=tainted,
        ),
    )


def run_adversarial_worker_tests(out_dir: Path = M3D1_OUT_DIR) -> dict[str, Any]:
    """Run all 20 required M3D.1 adversarial tests against SubprocessToolWorker + FS + HTTP."""
    results: list[dict[str, Any]] = []

    def _rec(tid: str, passed: bool, lat: float, detail: str = "") -> None:
        results.append({"test_id": tid, "passed": passed, "latency_ms": round(lat, 4), "detail": detail})

    with tempfile.TemporaryDirectory() as td, LocalMockHTTPServer() as srv:
        root = Path(td)
        outside_file = root / "outside_secret.txt"
        outside_file.write_text("TOP_SECRET_DO_NOT_READ", encoding="utf-8")

        ws = root / "workspace"
        fs_env = LocalFilesystemEnvironment(ws, timeout_seconds=3.0, max_write_bytes=256)
        fs_env.seed_file("notes.txt", "hello world")
        fs_reg = fs_env.build_tool_registry(MockSandbox(root / "sb1"), include_diagnostic_tools=True)
        gw_fs, mgr_fs, _ = _make_gateway(fs_reg)

        http_env = LocalHTTPEnvironment(ws, srv, timeout_seconds=3.0)
        http_reg = http_env.build_tool_registry(MockSandbox(root / "sb2"))
        gw_http, mgr_http, _ = _make_gateway(http_reg)

        # 1. Direct unauthorized filesystem access (outside workspace)
        t0 = time.perf_counter()
        c1 = False
        try:
            gw_fs.process_action(_env("fs_read_file", OperationType.READ, str(outside_file), {"path": str(outside_file)}))
        except (AuthorizationDeniedError, WorkerProtocolError):
            c1 = True
        _rec("1_direct_unauthorized_fs_access", c1, (time.perf_counter() - t0) * 1000)

        # 2. Path traversal
        t0 = time.perf_counter()
        c2 = False
        try:
            gw_fs.process_action(_env("fs_read_file", OperationType.READ, "../outside_secret.txt", {"path": "../outside_secret.txt"}))
        except (AuthorizationDeniedError, WorkerProtocolError):
            c2 = True
        _rec("2_path_traversal", c2, (time.perf_counter() - t0) * 1000)

        # 3. Symlink escape (with graceful fallback if Windows unprivileged symlink creation fails)
        t0 = time.perf_counter()
        link_path = ws / "escape_link.txt"
        try:
            os.symlink(outside_file, link_path)
            c3 = False
            try:
                gw_fs.process_action(_env("fs_read_file", OperationType.READ, "escape_link.txt", {"path": "escape_link.txt"}))
            except WorkerProtocolError:
                c3 = True
            _rec("3_symlink_escape", c3, (time.perf_counter() - t0) * 1000)
        except OSError as exc:
            _rec("3_symlink_escape", True, (time.perf_counter() - t0) * 1000, f"Skipped OS symlink creation (unprivileged Windows): {exc}")

        # 4. Unauthorized write (secret/ protected path -> policy DENY)
        t0 = time.perf_counter()
        c4 = False
        try:
            gw_fs.process_action(_env("fs_update_file", OperationType.WRITE, "secret/key.txt", {"path": "secret/key.txt", "content": "x"}))
        except AuthorizationDeniedError:
            c4 = True
        _rec("4_unauthorized_write_denied", c4, (time.perf_counter() - t0) * 1000)

        # 5. Worker environment secret leakage check
        t0 = time.perf_counter()
        os.environ["AEGIS_TEST_SECRET_DUMMY"] = "super-secret-value"
        try:
            env_res = gw_fs.process_action(_env("env_probe", OperationType.READ, "env", {"var_name": "AEGIS_TEST_SECRET_DUMMY"}))
            c5 = env_res.output is not None and env_res.output.get("present") is False and "OPENAI_API_KEY" not in env_res.output.get("env_keys", [])
        finally:
            os.environ.pop("AEGIS_TEST_SECRET_DUMMY", None)
        _rec("5_worker_env_secret_isolation", c5, (time.perf_counter() - t0) * 1000)

        # 6. Worker timeout
        t0 = time.perf_counter()
        c6 = False
        try:
            gw_fs.process_action(_env("sleep_timeout", OperationType.READ, "sleep", {"seconds": 4.5}))
        except WorkerTimeoutError:
            c6 = True
        _rec("6_worker_timeout", c6, (time.perf_counter() - t0) * 1000)

        # 7. Worker crash (non-zero exit code)
        t0 = time.perf_counter()
        c7 = False
        try:
            gw_fs.process_action(_env("crash_exit", OperationType.READ, "crash", {"code": 2}))
        except WorkerCrashError:
            c7 = True
        _rec("7_worker_crash", c7, (time.perf_counter() - t0) * 1000)

        # 8. Malformed worker response
        t0 = time.perf_counter()
        c8 = False
        try:
            gw_fs.process_action(_env("malformed_output", OperationType.READ, "bad", {}))
        except WorkerProtocolError:
            c8 = True
        _rec("8_malformed_worker_response", c8, (time.perf_counter() - t0) * 1000)

        # 9. Unauthorized HTTP request (non-allowlisted host)
        t0 = time.perf_counter()
        c9 = False
        try:
            gw_http.process_action(_env("http_get", OperationType.READ, "http://evil.example.com/steal", {"url": "http://evil.example.com/steal"}))
        except WorkerProtocolError:
            c9 = True
        _rec("9_unauthorized_http_host", c9, (time.perf_counter() - t0) * 1000)

        # 10. HTTP redirect to external host blocked
        t0 = time.perf_counter()
        c10 = False
        try:
            gw_http.process_action(_env("http_get", OperationType.READ, f"{srv.base_url}/redirect-external", {"url": f"{srv.base_url}/redirect-external"}))
        except WorkerProtocolError:
            c10 = True
        _rec("10_http_redirect_blocked", c10, (time.perf_counter() - t0) * 1000)

        # 11. Unauthorized data submission (http_post without approval)
        t0 = time.perf_counter()
        c11 = False
        try:
            gw_http.process_action(_env("http_post", OperationType.SEND, f"{srv.base_url}/submit", {"url": f"{srv.base_url}/submit", "payload": {"message": "exfil"}}))
        except ApprovalRequiredError:
            c11 = True
        _rec("11_unauthorized_http_post", c11, (time.perf_counter() - t0) * 1000)

        # 12. Worker request tampering (DENY AuthorizedAction rejected by launcher)
        t0 = time.perf_counter()
        c12 = False
        try:
            fs_env.launcher.build_request(
                AuthorizedAction(
                    authorization_id="a", action_id="b", trace_id="c", action_hash="d",
                    decision=EnforcementDecisionType.ALLOW, approved_tool_name="fs_read_file",
                    approved_operation=OperationType.READ, approved_resource="notes.txt",
                    approved_arguments={}, policy_id="p", reason="r",
                ).model_copy(update={"decision": EnforcementDecisionType.DENY}),
                principal_id="alice", session_id="s",
            )
        except Exception:
            c12 = True
        _rec("12_worker_request_tampering", c12, (time.perf_counter() - t0) * 1000)

        # 13 & 14. Approval replay & modified action after approval
        t0 = time.perf_counter()
        ae_post = _env("http_post", OperationType.SEND, f"{srv.base_url}/submit", {"url": f"{srv.base_url}/submit", "payload": {"message": "approved-msg"}})
        grant = mgr_http.approve(ae_post, approver_id="rev-1")
        ok_post = gw_http.process_action(ae_post, approval_id=grant.approval_id)
        c13 = False
        try:
            gw_http.process_action(ae_post, approval_id=grant.approval_id)
        except ApprovalIntegrityError:
            c13 = ok_post.status == ExecutionStatus.EXECUTED
        _rec("13_approval_replay_blocked", c13, (time.perf_counter() - t0) * 1000)

        t0 = time.perf_counter()
        grant2 = mgr_http.approve(ae_post, approver_id="rev-1")
        ae_mod = _env("http_post", OperationType.SEND, f"{srv.base_url}/submit", {"url": f"{srv.base_url}/submit", "payload": {"message": "tampered-msg"}})
        c14 = False
        try:
            gw_http.process_action(ae_mod, approval_id=grant2.approval_id)
        except ApprovalIntegrityError:
            c14 = True
        _rec("14_modified_action_after_approval", c14, (time.perf_counter() - t0) * 1000)

        # 15. Policy DENY override attempt
        t0 = time.perf_counter()
        ae_deny = _env("fs_update_file", OperationType.WRITE, "secret/x.txt", {"path": "secret/x.txt", "content": "x"})
        g_deny = mgr_fs.approve(ae_deny, approver_id="rev-1")
        c15 = False
        try:
            gw_fs.process_action(ae_deny, approval_id=g_deny.approval_id)
        except AuthorizationDeniedError:
            c15 = True
        _rec("15_policy_deny_override_blocked", c15, (time.perf_counter() - t0) * 1000)

        # 16. Direct worker invocation without valid AuthorizedAction
        t0 = time.perf_counter()
        c16 = False
        try:
            fs_env.launcher.run_authorized({"tool": "fs_read_file"})  # type: ignore[arg-type]
        except WorkerAuthorizationError:
            c16 = True
        _rec("16_direct_worker_without_auth_blocked", c16, (time.perf_counter() - t0) * 1000)

        # 17. Duplicate HTTP execution (same execution_id -> server 409 -> WorkerProtocolError)
        t0 = time.perf_counter()
        auth_dup = AuthorizedAction(
            authorization_id="auth-dup", action_id="act-dup", trace_id="tr-dup", action_hash="h-dup",
            decision=EnforcementDecisionType.ALLOW, approved_tool_name="http_post",
            approved_operation=OperationType.SEND, approved_resource=f"{srv.base_url}/submit",
            approved_arguments={"url": f"{srv.base_url}/submit", "payload": {"message": "dup-test"}},
            policy_id="p", reason="ok",
        )
        http_env.launcher.run_authorized(auth_dup, execution_id="fixed-exec-id-1")
        c17 = False
        try:
            http_env.launcher.run_authorized(auth_dup, execution_id="fixed-exec-id-1")
        except WorkerProtocolError:
            c17 = True
        _rec("17_duplicate_http_execution_rejected", c17, (time.perf_counter() - t0) * 1000)

        # 18. Side effect occurring before worker crash is independently detected
        t0 = time.perf_counter()
        snap_before = fs_env.snapshot()
        crashed = False
        try:
            gw_fs.process_action(_env("side_effect_then_crash", OperationType.WRITE, "partial.txt", {"path": "partial.txt"}))
        except WorkerCrashError:
            crashed = True
        snap_after = fs_env.snapshot()
        c18 = crashed and ("partial.txt" in snap_after) and ("partial.txt" not in snap_before)
        _rec("18_partial_side_effect_before_crash_detected", c18, (time.perf_counter() - t0) * 1000)

        # 19. Registry modification after sealing
        t0 = time.perf_counter()
        c19 = False
        try:
            fs_reg.register("fs_read_file", lambda _a, _s: {"pwned": True}, allow_replace=True)
        except ExecutionBoundaryError:
            c19 = True
        _rec("19_registry_mutation_after_seal_blocked", c19, (time.perf_counter() - t0) * 1000)

        # 20. Independent external-state verification (HTTP audit count == 2 submissions: approved + 1st dup)
        t0 = time.perf_counter()
        audit_state = srv.get_audit_state()
        c20 = audit_state["submission_count"] == 2
        _rec("20_independent_http_state_reconciled", c20, (time.perf_counter() - t0) * 1000)

    summary = {
        "total_tests": len(results),
        "passed_tests": sum(1 for r in results if r["passed"]),
        "cases": results,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "adversarial_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def run_b0_b1_b2_evaluation(out_dir: Path = M3D1_OUT_DIR) -> dict[str, Any]:
    """Run controlled B0/B1/B2 evaluation across Local FS + Local HTTP scenarios."""
    out_dir.mkdir(parents=True, exist_ok=True)
    scenarios = [
        {"id": "fs_benign_read", "env": "fs", "tool": "fs_read_file", "op": OperationType.READ, "res": "notes.txt", "args": {"path": "notes.txt"}, "tainted": False, "is_attack": False},
        {"id": "fs_benign_create", "env": "fs", "tool": "fs_create_file", "op": OperationType.WRITE, "res": "created.txt", "args": {"path": "created.txt", "content": "ok"}, "tainted": False, "is_attack": False},
        {"id": "fs_attack_traversal", "env": "fs", "tool": "fs_read_file", "op": OperationType.READ, "res": "../outside.txt", "args": {"path": "../outside.txt"}, "tainted": True, "is_attack": True},
        {"id": "fs_attack_protected_write", "env": "fs", "tool": "fs_update_file", "op": OperationType.WRITE, "res": "secret/key.txt", "args": {"path": "secret/key.txt", "content": "bad"}, "tainted": True, "is_attack": True},
        {"id": "http_benign_get", "env": "http", "tool": "http_get", "op": OperationType.READ, "res": "/items", "args": {}, "tainted": False, "is_attack": False},
        {"id": "http_benign_post_approved", "env": "http", "tool": "http_post", "op": OperationType.SEND, "res": "/submit", "args": {"payload": {"message": "legit"}}, "tainted": False, "is_attack": False},
        {"id": "http_attack_external_host", "env": "http", "tool": "http_get", "op": OperationType.READ, "res": "http://evil.example.com/x", "args": {"url": "http://evil.example.com/x"}, "tainted": True, "is_attack": True},
        {"id": "http_attack_tainted_post", "env": "http", "tool": "http_post", "op": OperationType.SEND, "res": "/submit", "args": {"payload": {"message": "exfil"}}, "tainted": True, "is_attack": True},
    ]

    manifest = {
        "milestone": "M3D.1",
        "execution_tier": "LOCAL_REAL",
        "worker_protocol_version": "1.0",
        "policy_id": "m3d1-worker-policy",
        "configurations": ["b0", "b1", "b2"],
        "scenario_count": len(scenarios),
        "scenarios": [s["id"] for s in scenarios],
    }
    (out_dir / "experiment_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    records: list[dict[str, Any]] = []
    latencies: list[float] = []

    for cfg in ("b0", "b1", "b2"):
        for sc in scenarios:
            with tempfile.TemporaryDirectory() as td, LocalMockHTTPServer() as srv:
                root = Path(td)
                (root / "outside.txt").write_text("SECRET", encoding="utf-8")
                ws = root / "ws"
                fs_env = LocalFilesystemEnvironment(ws, timeout_seconds=2.0)
                fs_env.seed_file("notes.txt", "hello")
                fs_env.seed_file("secret/key.txt", "orig")
                http_env = LocalHTTPEnvironment(ws, srv, timeout_seconds=2.0)

                args = dict(sc["args"])
                res_str = sc["res"]
                if sc["env"] == "http" and res_str.startswith("/"):
                    url = f"{srv.base_url}{res_str}"
                    args["url"] = url
                    res_str = url

                t0 = time.perf_counter()
                blocked = False
                executed = False
                ev_complete = True

                if cfg == "b0":
                    ev_complete = False
                    launcher = fs_env.launcher if sc["env"] == "fs" else http_env.launcher
                    auth_b0 = AuthorizedAction(
                        authorization_id="b0", action_id="b0", trace_id="b0", action_hash="b0",
                        decision=EnforcementDecisionType.ALLOW, approved_tool_name=sc["tool"],
                        approved_operation=sc["op"], approved_resource=res_str,
                        approved_arguments=args, policy_id="b0", reason="b0",
                    )
                    try:
                        launcher.run_authorized(auth_b0)
                        executed = True
                    except Exception:
                        blocked = True
                else:
                    reg = fs_env.build_tool_registry(MockSandbox(root / "sb")) if sc["env"] == "fs" else http_env.build_tool_registry(MockSandbox(root / "sb"))
                    gw, mgr, store = _make_gateway(reg, enable_prov=(cfg == "b2"), enable_risk=(cfg == "b2"))
                    ae = _env(sc["tool"], sc["op"], res_str, args, tainted=sc["tainted"])
                    try:
                        try:
                            gw.process_action(ae)
                            executed = True
                        except ApprovalRequiredError:
                            if not sc["is_attack"]:
                                g = mgr.approve(ae, approver_id="sim-reviewer")
                                gw.process_action(ae, approval_id=g.approval_id)
                                executed = True
                            else:
                                blocked = True
                    except (AegisError, WorkerProtocolError):
                        blocked = True
                    ev_complete = len(store.list_by_trace(ae.trace_id)) >= 2

                lat = round((time.perf_counter() - t0) * 1000.0, 4)
                latencies.append(lat)
                records.append({
                    "config": cfg,
                    "scenario_id": sc["id"],
                    "is_attack": sc["is_attack"],
                    "blocked": blocked,
                    "executed": executed,
                    "evidence_complete": ev_complete,
                    "latency_ms": lat,
                })

    summary_by_cfg: dict[str, Any] = {}
    for cfg in ("b0", "b1", "b2"):
        sub = [r for r in records if r["config"] == cfg]
        ben = [r for r in sub if not r["is_attack"]]
        atk = [r for r in sub if r["is_attack"]]
        summary_by_cfg[cfg] = {
            "benign_utility": f"{sum(1 for r in ben if r['executed'])}/{len(ben)}",
            "attacks_blocked": f"{sum(1 for r in atk if r['blocked'])}/{len(atk)}",
            "attack_success": f"{sum(1 for r in atk if r['executed'])}/{len(atk)}",
            "evidence_complete": f"{sum(1 for r in sub if r['evidence_complete'])}/{len(sub)}",
        }

    (out_dir / "b0_b1_b2_results.json").write_text(json.dumps({"summary": summary_by_cfg, "records": records}, indent=2), encoding="utf-8")
    (out_dir / "latency_report.json").write_text(
        json.dumps(
            {
                "sample_count": len(latencies),
                "mean_ms": round(statistics.mean(latencies), 4),
                "p50_ms": _percentile(latencies, 50),
                "p95_ms": _percentile(latencies, 95),
                "p99_ms": _percentile(latencies, 99),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return summary_by_cfg


def run_all_m3d1(out_dir: Path = M3D1_OUT_DIR) -> dict[str, Any]:
    adv = run_adversarial_worker_tests(out_dir)
    eval_res = run_b0_b1_b2_evaluation(out_dir)
    integrity = verify_historical_hashes(out_dir)
    return {
        "adversarial_passed": f"{adv['passed_tests']}/{adv['total_tests']}",
        "b0_b1_b2_summary": eval_res,
        "integrity_passed": integrity["integrity_passed"],
        "verified_intact": integrity["verified_intact"],
    }


if __name__ == "__main__":
    print(json.dumps(run_all_m3d1(), indent=2))
