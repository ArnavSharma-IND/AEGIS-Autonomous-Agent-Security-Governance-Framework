"""Pydantic response schemas for the AEGIS Control Center read-only API."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    service: str = "AEGIS Control Center"
    evidence_backend: str
    offline_only: bool
    data_mode: Literal["LIVE", "DEMONSTRATION", "EMPTY"] = "EMPTY"
    demonstration_label: str | None = None


class OverviewResponse(BaseModel):
    actions_processed: int
    allowed_actions: int
    denied_actions: int
    approval_required_actions: int
    prevention_rate: float | None = None
    prevention_rate_note: str
    evidence_store_status: Literal["active", "empty", "unavailable"]
    total_evidence_records: int
    data_mode: Literal["LIVE", "DEMONSTRATION", "EMPTY"] = "EMPTY"
    demonstration_label: str | None = None


class AgentNodeInfo(BaseModel):
    node_id: str
    label: str
    agent_id: str
    framework: str
    status: Literal["Active", "Idle", "Selected", "Restricted", "Unavailable"]
    registration_source: Literal["observed", "configured_default"]
    principal_id: str | None = None
    authorization_state: str
    recent_action: str | None = None
    risk_classification: str | None = None
    provenance_summary: str | None = None
    verification_status: bool | None = None
    map_x_pct: float
    map_y_pct: float


class AgentsResponse(BaseModel):
    nodes: list[AgentNodeInfo]
    runtime_discovery_note: str


class ActiveOperationInfo(BaseModel):
    operation_id: str
    agent_id: str
    framework: str
    tool_name: str
    authorization_status: str
    risk_classification: str | None = None
    execution_status: str
    completed_stages: int
    total_stages: int = 4
    stage_labels: list[str] = Field(
        default_factory=lambda: ["REQUESTED", "DECISION", "EXECUTED", "RESULT"]
    )
    principal_id: str


class ActionsResponse(BaseModel):
    active_operation: ActiveOperationInfo | None = None
    recent_action_count: int


class SecurityEventItem(BaseModel):
    event_id: str
    stage: str
    action_id: str
    agent_id: str
    principal_id: str
    framework: str
    tool_name: str
    decision: str | None = None
    execution_status: str
    verification_status: bool | None = None
    risk_level: str | None = None
    provenance_tainted: bool | None = None
    timestamp: datetime


class EventsResponse(BaseModel):
    events: list[SecurityEventItem]
    unread_alerts_count: int
    is_empty: bool


class FrameworkEntry(BaseModel):
    framework: str
    adapter_class: str
    supported: bool
    configured: bool
    observed_count: int
    share_pct: float


class FrameworksResponse(BaseModel):
    frameworks: list[FrameworkEntry]
    total_observed_actions: int
    status_note: str


class EvidenceResponse(BaseModel):
    records: list[SecurityEventItem]
    total_records: int


class ResearchBarMetric(BaseModel):
    label: str
    short_label: str
    milestone: str
    config: str
    asr_pct: float
    unauthorized_side_effects: int
    attacks_total: int
    benign_utility_pct: float
    benign_completed: int = 0
    benign_total: int = 0


class ResearchSummaryResponse(BaseModel):
    source_type: Literal["HISTORICAL_RESEARCH_CPU_LOCAL", "UNAVAILABLE"]
    model_name: str
    note: str
    statistical_note: str
    bars: list[ResearchBarMetric]


class AnalyticsTimelineBucket(BaseModel):
    bucket: str
    total: int
    allowed: int
    denied: int


class AnalyticsSectionData(BaseModel):
    available: bool
    mode_label: str
    empty_reason: str | None = None
    total_actions: int = 0
    total_events: int = 0
    allowed_actions: int = 0
    denied_actions: int = 0
    approval_required_actions: int = 0
    executed_count: int = 0
    failed_count: int = 0
    pending_count: int = 0
    verified_count: int = 0
    unverified_count: int = 0
    decision_counts: dict[str, int] = Field(default_factory=dict)
    risk_counts: dict[str, int] = Field(default_factory=dict)
    framework_counts: dict[str, int] = Field(default_factory=dict)
    lifecycle_counts: dict[str, int] = Field(default_factory=dict)
    timeline: list[AnalyticsTimelineBucket] = Field(default_factory=list)


class AnalyticsResponse(BaseModel):
    live_operational: AnalyticsSectionData
    demonstration: AnalyticsSectionData
    historical_research: ResearchSummaryResponse
