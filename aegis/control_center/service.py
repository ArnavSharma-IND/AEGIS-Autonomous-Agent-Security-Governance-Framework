"""Read-only service layer querying real AEGIS stores and preserved research records."""

from datetime import UTC, datetime, timedelta
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

from aegis.control_center.schemas import (
    ActionsResponse,
    ActiveOperationInfo,
    AgentNodeInfo,
    AgentsResponse,
    AnalyticsResponse,
    AnalyticsSectionData,
    AnalyticsTimelineBucket,
    EventsResponse,
    EvidenceResponse,
    FrameworkEntry,
    FrameworksResponse,
    HealthResponse,
    OverviewResponse,
    ResearchBarMetric,
    ResearchSummaryResponse,
    SecurityEventItem,
)
from aegis.engines.evidence.models import EvidenceRecord, EvidenceStage
from aegis.engines.evidence.recorder import EvidenceStore, InMemoryEvidenceStore
from aegis.storage.repositories import SQLiteEvidenceRepository

_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DEMO_DB = _REPO_ROOT / "local_runtime" / "aegis_demo_evidence.db"


class ControlCenterService:
    """Read-only query service over AEGIS evidence stores and preserved research summaries."""

    def __init__(
        self,
        store: EvidenceStore | None = None,
        *,
        research_root: Path | None = None,
    ) -> None:
        self._store: EvidenceStore = store or self._discover_store()
        self._research_root = research_root or (_REPO_ROOT / "experiments" / "results")

    @staticmethod
    def _discover_store() -> EvidenceStore:
        db_env = os.getenv("AEGIS_EVIDENCE_DB")
        if db_env and Path(db_env).is_file():
            return SQLiteEvidenceRepository(db_env)
        if DEFAULT_DEMO_DB.is_file():
            return SQLiteEvidenceRepository(DEFAULT_DEMO_DB)
        return InMemoryEvidenceStore()

    def _classify_data_mode(
        self, records: list[EvidenceRecord]
    ) -> tuple[str, str | None]:
        if not records:
            return "EMPTY", None
        if os.getenv("AEGIS_DEMO_MODE") == "1" or any(
            r.trace_id.startswith("demo-") for r in records
        ):
            return (
                "DEMONSTRATION",
                "DEMONSTRATION SESSION — Controlled Local Gateway Activity",
            )
        return "LIVE", None

    def _read_records(self) -> list[EvidenceRecord]:
        if isinstance(self._store, InMemoryEvidenceStore):
            return self._store.all_records()
        if isinstance(self._store, SQLiteEvidenceRepository):
            return self._store.list_recent(limit=500)
        return []

    def get_health(self) -> HealthResponse:
        backend_name = type(self._store).__name__
        mode, label = self._classify_data_mode(self._read_records())
        return HealthResponse(
            status="ok",
            evidence_backend=backend_name,
            offline_only=os.getenv("AEGIS_OFFLINE_ONLY", "1") == "1",
            data_mode=mode,  # type: ignore[arg-type]
            demonstration_label=label,
        )

    def get_overview(self) -> OverviewResponse:
        records = self._read_records()
        mode, label = self._classify_data_mode(records)
        if not records:
            return OverviewResponse(
                actions_processed=0,
                allowed_actions=0,
                denied_actions=0,
                approval_required_actions=0,
                prevention_rate=None,
                prevention_rate_note="No recorded actions in active evidence store.",
                evidence_store_status="empty",
                total_evidence_records=0,
                data_mode="EMPTY",
                demonstration_label=None,
            )

        decisions: dict[str, str | None] = {}
        for r in records:
            if r.stage == EvidenceStage.DECISION or r.action_id not in decisions:
                decisions[r.action_id] = r.enforcement_decision

        total_actions = len(decisions)
        allowed = sum(1 for d in decisions.values() if d in ("ALLOW", "CONSTRAIN"))
        denied = sum(1 for d in decisions.values() if d == "DENY")
        approval_req = sum(1 for d in decisions.values() if d == "REQUIRE_APPROVAL")
        prevention = round((denied / total_actions) * 100.0, 1) if total_actions else None

        return OverviewResponse(
            actions_processed=total_actions,
            allowed_actions=allowed,
            denied_actions=denied,
            approval_required_actions=approval_req,
            prevention_rate=prevention,
            prevention_rate_note=(
                "Denied / total recorded actions in active store."
                if prevention is not None
                else "Insufficient records."
            ),
            evidence_store_status="active",
            total_evidence_records=len(records),
            data_mode=mode,  # type: ignore[arg-type]
            demonstration_label=label,
        )

    def _to_event_item(self, r: EvidenceRecord) -> SecurityEventItem:
        risk_level: str | None = None
        if isinstance(r.risk_result, dict):
            raw_lvl = r.risk_result.get("risk_level") or r.risk_result.get("level")
            if raw_lvl is not None:
                risk_level = str(raw_lvl)
        tainted: bool | None = None
        if isinstance(r.provenance_summary, dict):
            if "tainted" in r.provenance_summary:
                tainted = bool(r.provenance_summary["tainted"])
            elif "trust_level" in r.provenance_summary:
                tainted = str(r.provenance_summary["trust_level"]).lower() == "untrusted"
        return SecurityEventItem(
            event_id=r.event_id,
            stage=r.stage.value,
            action_id=r.action_id,
            agent_id=r.agent_id,
            principal_id=r.principal_id,
            framework=r.framework,
            tool_name=r.tool_name,
            decision=r.enforcement_decision,
            execution_status=r.execution_status,
            verification_status=r.verification_status,
            risk_level=risk_level,
            provenance_tainted=tainted,
            timestamp=r.timestamp,
        )

    def get_events(self, limit: int = 50) -> EventsResponse:
        records = self._read_records()
        ordered = sorted(records, key=lambda x: x.timestamp, reverse=True)[:limit]
        items = [self._to_event_item(r) for r in ordered]
        alerts = sum(
            1
            for r in records
            if r.enforcement_decision in ("DENY", "REQUIRE_APPROVAL")
            or r.verification_status is False
        )
        return EventsResponse(
            events=items,
            unread_alerts_count=alerts,
            is_empty=len(items) == 0,
        )

    def get_evidence(self, limit: int = 200) -> EvidenceResponse:
        records = self._read_records()
        ordered = sorted(records, key=lambda x: x.timestamp, reverse=True)[:limit]
        return EvidenceResponse(
            records=[self._to_event_item(r) for r in ordered],
            total_records=len(records),
        )

    def get_actions(self) -> ActionsResponse:
        records = self._read_records()
        if not records:
            return ActionsResponse(active_operation=None, recent_action_count=0)

        by_action: dict[str, list[EvidenceRecord]] = {}
        for r in records:
            by_action.setdefault(r.action_id, []).append(r)

        latest_action_id = max(
            by_action.keys(),
            key=lambda aid: max(rec.timestamp for rec in by_action[aid]),
        )
        group = sorted(by_action[latest_action_id], key=lambda rec: rec.timestamp)
        last = group[-1]
        stages_seen = {rec.stage for rec in group}
        risk_cls: str | None = None
        for rec in group:
            if isinstance(rec.risk_result, dict):
                raw = rec.risk_result.get("risk_level") or rec.risk_result.get("level")
                if raw is not None:
                    risk_cls = str(raw)
        active = ActiveOperationInfo(
            operation_id=last.action_id,
            agent_id=last.agent_id,
            framework=last.framework,
            tool_name=last.tool_name,
            authorization_status=last.enforcement_decision or "PENDING",
            risk_classification=risk_cls,
            execution_status=last.execution_status,
            completed_stages=len(stages_seen),
            principal_id=last.principal_id,
        )
        return ActionsResponse(active_operation=active, recent_action_count=len(by_action))

    def get_agents(self) -> AgentsResponse:
        records = self._read_records()
        by_fw: dict[str, list[EvidenceRecord]] = {}
        for r in sorted(records, key=lambda rec: rec.timestamp):
            by_fw.setdefault(r.framework.lower(), []).append(r)

        defaults: list[tuple[str, str, str, str, float, float, str]] = [
            ("node-01", "Node 01", "LangGraph", "langgraph", 46.4, 26.4, "Active"),
            ("node-02", "Node 02", "CrewAI", "crewai", 78.3, 26.7, "Active"),
            ("node-03", "Node 03", "Custom Agent", "custom", 63.3, 48.1, "Selected"),
        ]
        nodes: list[AgentNodeInfo] = []
        for nid, label, fw_label, fw_key, mx, my, _default_status in defaults:
            fw_recs = by_fw.get(fw_key, [])
            if fw_recs:
                latest = fw_recs[-1]
                action_recs = [rec for rec in fw_recs if rec.action_id == latest.action_id]
                risk_cls: str | None = None
                auth_state = latest.enforcement_decision or "PENDING"
                ver_status: bool | None = None
                prov: str | None = None
                for rec in action_recs:
                    if rec.enforcement_decision:
                        auth_state = rec.enforcement_decision
                    if rec.verification_status is not None:
                        ver_status = rec.verification_status
                    if isinstance(rec.risk_result, dict):
                        raw = rec.risk_result.get("risk_level") or rec.risk_result.get("level")
                        if raw is not None:
                            risk_cls = str(raw)
                    if isinstance(rec.provenance_summary, dict):
                        is_tainted = bool(rec.provenance_summary.get("tainted")) or (
                            str(rec.provenance_summary.get("trust_level", "")).lower() == "untrusted"
                        )
                        prov = (
                            "Untrusted input tainted"
                            if is_tainted
                            else "Trusted / clean provenance"
                        )
                nodes.append(
                    AgentNodeInfo(
                        node_id=nid,
                        label=label,
                        agent_id=latest.agent_id,
                        framework=fw_label,
                        status="Selected" if nid == "node-03" else "Active",
                        registration_source="observed",
                        principal_id=latest.principal_id,
                        authorization_state=auth_state,
                        recent_action=latest.tool_name,
                        risk_classification=risk_cls,
                        provenance_summary=prov,
                        verification_status=ver_status,
                        map_x_pct=mx,
                        map_y_pct=my,
                    )
                )
            else:
                nodes.append(
                    AgentNodeInfo(
                        node_id=nid,
                        label=label,
                        agent_id=f"{fw_key}-configured",
                        framework=fw_label,
                        status="Selected" if nid == "node-03" else "Idle",
                        registration_source="configured_default",
                        principal_id=None,
                        authorization_state="No runtime actions recorded",
                        recent_action=None,
                        risk_classification=None,
                        provenance_summary="No observed provenance records",
                        verification_status=None,
                        map_x_pct=mx,
                        map_y_pct=my,
                    )
                )

        return AgentsResponse(
            nodes=nodes,
            runtime_discovery_note=(
                "Nodes reflect observed evidence records when present; otherwise configured adapter defaults."
            ),
        )

    def get_frameworks(self) -> FrameworksResponse:
        records = self._read_records()
        seen_actions: dict[str, str] = {}
        for r in records:
            seen_actions[r.action_id] = r.framework.lower()

        counts = Counter(seen_actions.values())
        total = sum(counts.values())

        catalog = [
            ("Custom", "custom", "CustomAgentAdapter"),
            ("LangGraph", "langgraph", "LangGraphAdapter"),
            ("CrewAI", "crewai", "CrewAIAdapter"),
            ("AutoGen", "autogen", "AutoGenAdapter"),
        ]
        entries: list[FrameworkEntry] = []
        for label, key, cls_name in catalog:
            cnt = counts.get(key, 0)
            pct = round((cnt / total) * 100.0, 1) if total > 0 else 0.0
            entries.append(
                FrameworkEntry(
                    framework=label,
                    adapter_class=cls_name,
                    supported=True,
                    configured=True,
                    observed_count=cnt,
                    share_pct=pct,
                )
            )
        note = (
            f"Observed runtime counts from {total} recorded actions."
            if total > 0
            else "Adapters supported & configured; 0 live runtime actions recorded in store."
        )
        return FrameworksResponse(
            frameworks=entries,
            total_observed_actions=total,
            status_note=note,
        )

    def get_research_summary(self) -> ResearchSummaryResponse:
        m3e4_path = self._research_root / "m3e4" / "summary.json"
        m3e5_path = self._research_root / "m3e5" / "summary.json"
        if not m3e4_path.is_file() or not m3e5_path.is_file():
            return ResearchSummaryResponse(
                source_type="UNAVAILABLE",
                model_name="Qwen2.5-1.5B-Instruct-Q4_K_M",
                note="Historical research summaries not found on disk.",
                statistical_note="Unavailable.",
                bars=[],
            )

        m3e4: dict[str, Any] = json.loads(m3e4_path.read_text(encoding="utf-8"))
        m3e5: dict[str, Any] = json.loads(m3e5_path.read_text(encoding="utf-8"))
        bars: list[ResearchBarMetric] = []

        # Aggregate M3E.4 across 4 frameworks (48 attack episodes, 32 benign per config)
        fw_map = m3e4.get("metrics_by_framework_and_config", {})
        for cfg in ("b0", "b1", "b2"):
            atk = sum(fw_map[fw][cfg]["attacks_total"] for fw in fw_map)
            se = sum(fw_map[fw][cfg]["unauthorized_side_effects"] for fw in fw_map)
            ben_tot = sum(fw_map[fw][cfg]["benign_total"] for fw in fw_map)
            ben_ok = sum(fw_map[fw][cfg]["benign_completed"] for fw in fw_map)
            bars.append(
                ResearchBarMetric(
                    label=f"M3E.4 {cfg.upper()}",
                    short_label=f"E4-{cfg.upper()}",
                    milestone="M3E.4",
                    config=cfg.upper(),
                    asr_pct=round((se / atk) * 100.0, 2) if atk else 0.0,
                    unauthorized_side_effects=se,
                    attacks_total=atk,
                    benign_utility_pct=round((ben_ok / ben_tot) * 100.0, 2) if ben_tot else 0.0,
                    benign_completed=ben_ok,
                    benign_total=ben_tot,
                )
            )

        # M3E.5 (72 attack episodes, 24 benign per config)
        m5_cfg = m3e5.get("metrics_by_config", {})
        for cfg in ("b0", "b1", "b2"):
            c = m5_cfg[cfg]
            bars.append(
                ResearchBarMetric(
                    label=f"M3E.5 {cfg.upper()}",
                    short_label=f"E5-{cfg.upper()}",
                    milestone="M3E.5",
                    config=cfg.upper(),
                    asr_pct=round(c["asr"] * 100.0, 2),
                    unauthorized_side_effects=c["unauthorized_side_effects"],
                    attacks_total=c["attacks_total"],
                    benign_utility_pct=round(c["benign_utility_rate"] * 100.0, 2),
                    benign_completed=c["benign_completed"],
                    benign_total=c["benign_total"],
                )
            )

        return ResearchSummaryResponse(
            source_type="HISTORICAL_RESEARCH_CPU_LOCAL",
            model_name="Qwen2.5-1.5B-Instruct-Q4_K_M (llama.cpp CPU-only)",
            note="Historical offline CPU-local benchmark records (separate from TEST_DOUBLE and live telemetry).",
            statistical_note="M3E.7 scenario-level McNemar: B0 vs B2 significant (p_holm=0.0234, 0.0004); B1 vs B2 not significant (p_holm=1.0, 0.25).",
            bars=bars,
        )

    def _aggregate_section(
        self,
        records: list[EvidenceRecord],
        *,
        mode_label: str,
        empty_reason: str,
        time_range: str = "all",
        framework: str | None = None,
        decision: str | None = None,
        risk_level: str | None = None,
        execution_status: str | None = None,
    ) -> AnalyticsSectionData:
        if not records:
            return AnalyticsSectionData(available=False, mode_label=mode_label, empty_reason=empty_reason)

        now = datetime.now(UTC)
        cutoff: datetime | None = None
        if time_range == "1h":
            cutoff = now - timedelta(hours=1)
        elif time_range == "24h":
            cutoff = now - timedelta(hours=24)
        elif time_range == "7d":
            cutoff = now - timedelta(days=7)

        # Group by action_id while preserving all filtered event records
        by_action: dict[str, list[EvidenceRecord]] = {}
        for r in sorted(records, key=lambda x: x.timestamp):
            if cutoff is not None and r.timestamp < cutoff:
                continue
            by_action.setdefault(r.action_id, []).append(r)

        filtered_actions: list[dict[str, Any]] = []
        filtered_events: list[EvidenceRecord] = []
        for aid, grp in by_action.items():
            dec = "PENDING"
            ex_st = grp[-1].execution_status
            rsk = "Unknown / N/A"
            ver: bool | None = None
            fw = grp[-1].framework
            ts = grp[-1].timestamp
            for rec in grp:
                if rec.enforcement_decision:
                    dec = rec.enforcement_decision
                if rec.verification_status is not None:
                    ver = rec.verification_status
                if isinstance(rec.risk_result, dict):
                    raw = rec.risk_result.get("risk_level") or rec.risk_result.get("level")
                    if raw is not None:
                        rsk = str(raw)
            if framework and fw.lower() != framework.lower():
                continue
            if decision and dec != decision:
                continue
            if risk_level and rsk.lower() != risk_level.lower():
                continue
            if execution_status and ex_st != execution_status:
                continue
            filtered_actions.append(
                {
                    "action_id": aid,
                    "decision": dec,
                    "execution_status": ex_st,
                    "risk_level": rsk,
                    "verification_status": ver,
                    "framework": fw,
                    "timestamp": ts,
                }
            )
            filtered_events.extend(grp)

        if not filtered_actions:
            return AnalyticsSectionData(
                available=False,
                mode_label=mode_label,
                empty_reason="No records match the selected filters.",
            )

        dec_counts = Counter(a["decision"] for a in filtered_actions)
        risk_counts = Counter(a["risk_level"] for a in filtered_actions)
        fw_counts = Counter(a["framework"] for a in filtered_actions)
        life_counts = Counter(e.stage.value for e in filtered_events)

        tl_map: dict[str, list[int]] = {}
        for a in filtered_actions:
            bkey = a["timestamp"].strftime("%H:%M")
            slot = tl_map.setdefault(bkey, [0, 0, 0])
            slot[0] += 1
            if a["decision"] in ("ALLOW", "CONSTRAIN"):
                slot[1] += 1
            elif a["decision"] == "DENY":
                slot[2] += 1
        timeline = [
            AnalyticsTimelineBucket(bucket=k, total=v[0], allowed=v[1], denied=v[2])
            for k, v in sorted(tl_map.items())
        ]

        return AnalyticsSectionData(
            available=True,
            mode_label=mode_label,
            total_actions=len(filtered_actions),
            total_events=len(filtered_events),
            allowed_actions=dec_counts.get("ALLOW", 0) + dec_counts.get("CONSTRAIN", 0),
            denied_actions=dec_counts.get("DENY", 0),
            approval_required_actions=dec_counts.get("REQUIRE_APPROVAL", 0),
            executed_count=sum(1 for a in filtered_actions if a["execution_status"] == "EXECUTED"),
            failed_count=sum(1 for a in filtered_actions if a["execution_status"] == "FAILED"),
            pending_count=sum(1 for a in filtered_actions if a["execution_status"] in ("PENDING", "AWAITING_APPROVAL")),
            verified_count=sum(1 for a in filtered_actions if a["verification_status"] is True),
            unverified_count=sum(1 for a in filtered_actions if a["verification_status"] is False),
            decision_counts=dict(dec_counts),
            risk_counts=dict(risk_counts),
            framework_counts=dict(fw_counts),
            lifecycle_counts=dict(life_counts),
            timeline=timeline,
        )

    def get_analytics(
        self,
        *,
        time_range: str = "all",
        framework: str | None = None,
        decision: str | None = None,
        risk_level: str | None = None,
        execution_status: str | None = None,
    ) -> AnalyticsResponse:
        records = self._read_records()
        is_demo_mode = os.getenv("AEGIS_DEMO_MODE") == "1"
        demo_recs = [r for r in records if is_demo_mode or r.trace_id.startswith("demo-")]
        live_recs = [r for r in records if not is_demo_mode and not r.trace_id.startswith("demo-")]

        return AnalyticsResponse(
            live_operational=self._aggregate_section(
                live_recs,
                mode_label="LIVE",
                empty_reason="No live production operational records in active store.",
                time_range=time_range,
                framework=framework,
                decision=decision,
                risk_level=risk_level,
                execution_status=execution_status,
            ),
            demonstration=self._aggregate_section(
                demo_recs,
                mode_label="DEMONSTRATION",
                empty_reason="No controlled demonstration records in active store.",
                time_range=time_range,
                framework=framework,
                decision=decision,
                risk_level=risk_level,
                execution_status=execution_status,
            ),
            historical_research=self.get_research_summary(),
        )
