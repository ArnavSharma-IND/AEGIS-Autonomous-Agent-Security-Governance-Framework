"""Read-only FastAPI server for the AEGIS Control Center (127.0.0.1 only)."""

from pathlib import Path
from typing import Literal

import uvicorn
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from aegis.control_center.file_validation import MAX_UPLOAD_BYTES, FileValidationError
from aegis.control_center.inspection_schemas import (
    InspectionReport,
    OperationRequest,
    OperationResponse,
    TestRunResponse,
    UploadedFileMetadata,
)
from aegis.control_center.inspection_service import InspectionService
from aegis.control_center.schemas import (
    ActionsResponse,
    AgentsResponse,
    AnalyticsResponse,
    EventsResponse,
    EvidenceResponse,
    FrameworksResponse,
    HealthResponse,
    OverviewResponse,
    ResearchSummaryResponse,
)
from aegis.control_center.service import ControlCenterService
from aegis.control_center.test_execution_service import TestAndOperationsService
from aegis.control_center.upload_service import UploadService
from aegis.engines.evidence.recorder import EvidenceRecorder, EvidenceStore

_STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_control_center_app(
    store: EvidenceStore | None = None,
    *,
    research_root: Path | None = None,
    upload_root: Path | None = None,
) -> FastAPI:
    """Create the AEGIS Control Center FastAPI application."""
    app = FastAPI(
        title="AEGIS Control Center API",
        version="0.1.0",
        docs_url="/api/docs",
        redoc_url=None,
    )
    service = ControlCenterService(store=store, research_root=research_root)
    recorder = EvidenceRecorder(store=service._store)
    uploads = UploadService(recorder, upload_root=upload_root)
    inspector = InspectionService(uploads, recorder)
    test_ops = TestAndOperationsService(uploads, inspector, recorder)

    @app.get("/api/health", response_model=HealthResponse)
    def api_health() -> HealthResponse:
        return service.get_health()

    @app.get("/api/overview", response_model=OverviewResponse)
    def api_overview() -> OverviewResponse:
        return service.get_overview()

    @app.get("/api/agents", response_model=AgentsResponse)
    def api_agents() -> AgentsResponse:
        return service.get_agents()

    @app.get("/api/actions", response_model=ActionsResponse)
    def api_actions() -> ActionsResponse:
        return service.get_actions()

    @app.get("/api/events", response_model=EventsResponse)
    def api_events(limit: int = Query(default=50, ge=1, le=500)) -> EventsResponse:
        return service.get_events(limit=limit)

    @app.get("/api/frameworks", response_model=FrameworksResponse)
    def api_frameworks() -> FrameworksResponse:
        return service.get_frameworks()

    @app.get("/api/evidence", response_model=EvidenceResponse)
    def api_evidence(limit: int = Query(default=200, ge=1, le=1000)) -> EvidenceResponse:
        return service.get_evidence(limit=limit)

    @app.get("/api/research/summary", response_model=ResearchSummaryResponse)
    def api_research_summary() -> ResearchSummaryResponse:
        return service.get_research_summary()

    @app.get("/api/analytics", response_model=AnalyticsResponse)
    def api_analytics(
        time_range: Literal["all", "1h", "24h", "7d"] = Query(default="all"),
        framework: str | None = Query(default=None),
        decision: str | None = Query(default=None),
        risk_level: str | None = Query(default=None),
        execution_status: str | None = Query(default=None),
    ) -> AnalyticsResponse:
        return service.get_analytics(
            time_range=time_range,
            framework=framework,
            decision=decision,
            risk_level=risk_level,
            execution_status=execution_status,
        )

    @app.post("/api/files/upload", response_model=UploadedFileMetadata)
    async def api_upload_file(file: UploadFile = File(...)) -> UploadedFileMetadata:
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        try:
            return uploads.store_upload(file.filename or "", file.content_type, data)
        except FileValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/files/{file_id}")
    def api_delete_file(file_id: str) -> dict[str, bool]:
        if not uploads.delete_file(file_id):
            raise HTTPException(status_code=404, detail="Uploaded file not found")
        return {"deleted": True}

    @app.post("/api/files/{file_id}/inspect", response_model=InspectionReport)
    def api_inspect_file(file_id: str) -> InspectionReport:
        try:
            return inspector.inspect_file(file_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Uploaded file not found") from exc

    @app.get("/api/files/{file_id}/report", response_model=None)
    def api_export_report(
        file_id: str,
        format: Literal["json", "txt"] = Query(default="json"),
    ) -> InspectionReport | PlainTextResponse:
        try:
            report = inspector.get_report(file_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Uploaded file not found") from exc
        if format == "txt":
            return PlainTextResponse(
                InspectionService.render_txt_report(report),
                headers={"Content-Disposition": f'attachment; filename="{report.filename}.report.txt"'},
            )
        return report

    @app.post("/api/files/{file_id}/test", response_model=TestRunResponse)
    def api_test_file(file_id: str) -> TestRunResponse:
        try:
            return test_ops.run_tests(file_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Uploaded file not found") from exc

    @app.post("/api/files/{file_id}/operations", response_model=OperationResponse)
    def api_run_operation(file_id: str, req: OperationRequest) -> OperationResponse:
        try:
            return test_ops.execute_operation(file_id, req)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Uploaded file not found") from exc

    assets_dir = _STATIC_DIR / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(_STATIC_DIR / "index.html")

    return app


app = create_control_center_app()


def main() -> None:
    """Run AEGIS Control Center strictly bound to 127.0.0.1."""
    uvicorn.run(app, host="127.0.0.1", port=8765, log_level="info")


if __name__ == "__main__":
    main()
