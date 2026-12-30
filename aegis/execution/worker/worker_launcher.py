"""Parent-side launcher managing isolated SubprocessToolWorker invocations with pipe-transferred HMAC keys."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

from aegis.core.action import AuthorizedAction
from aegis.core.enums import EnforcementDecisionType
from aegis.execution.worker.worker_config import WorkerConfig
from aegis.execution.worker.worker_errors import (
    WorkerAuthorizationError,
    WorkerCrashError,
    WorkerProtocolError,
    WorkerTimeoutError,
)
from aegis.execution.worker.worker_protocol import (
    WORKER_PROTOCOL_VERSION,
    WorkerExecutionRequest,
    sign_worker_request,
)
from aegis.execution.worker.worker_result import WorkerExecutionResponse, WorkerOutcomeStatus


class SubprocessWorkerLauncher:
    """Launches isolated OS subprocesses for gateway-authorized actions with per-launch HMAC keys."""

    def __init__(self, config: WorkerConfig) -> None:
        self._config = config

    @property
    def config(self) -> WorkerConfig:
        return self._config

    def _scrubbed_env(self) -> dict[str, str]:
        env: dict[str, str] = {}
        for key in self._config.allowed_env_vars:
            if key in os.environ:
                env[key] = os.environ[key]
        # Ensure Python can locate the workspace package without inheriting secrets
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[3])
        env["PYTHONNOUSERSITE"] = "1"
        return env

    def build_request(
        self,
        authorized: AuthorizedAction,
        *,
        principal_id: str,
        session_id: str,
        execution_id: str | None = None,
        launch_id: str | None = None,
        nonce: str | None = None,
        ttl_seconds: float | None = None,
    ) -> WorkerExecutionRequest:
        if not isinstance(authorized, AuthorizedAction):
            raise WorkerAuthorizationError("Worker requires a valid AuthorizedAction")
        if authorized.decision not in (EnforcementDecisionType.ALLOW, EnforcementDecisionType.CONSTRAIN):
            raise WorkerAuthorizationError(f"Worker cannot run decision '{authorized.decision}'")
        now = time.time()
        ttl = ttl_seconds if ttl_seconds is not None else max(self._config.timeout_seconds + 10.0, 15.0)
        return WorkerExecutionRequest(
            protocol_version=WORKER_PROTOCOL_VERSION,
            launch_id=launch_id or str(uuid4()),
            execution_id=execution_id or str(uuid4()),
            authorization_id=authorized.authorization_id,
            action_id=authorized.action_id,
            trace_id=authorized.trace_id,
            action_hash=authorized.action_hash,
            decision=authorized.decision,
            tool_name=authorized.approved_tool_name,
            operation=authorized.approved_operation,
            resource=authorized.approved_resource
            or str(
                authorized.approved_arguments.get("url")
                or authorized.approved_arguments.get("path")
                or authorized.approved_arguments.get("table")
                or ""
            ),
            arguments=dict(authorized.approved_arguments),
            constraints=authorized.constraints.model_dump() if authorized.constraints else None,
            principal_id=principal_id,
            session_id=session_id,
            workspace_root=str(self._config.workspace_root),
            allowed_http_hosts=list(self._config.allowed_http_hosts),
            allowed_http_ports=list(self._config.allowed_http_ports),
            max_write_bytes=self._config.max_write_bytes,
            timeout_seconds=self._config.timeout_seconds,
            request_nonce=nonce or uuid4().hex,
            issued_at_epoch=now,
            expires_at_epoch=now + ttl,
        )

    def run_authorized(
        self,
        authorized: AuthorizedAction,
        *,
        principal_id: str = "default",
        session_id: str = "default-session",
        execution_id: str | None = None,
    ) -> WorkerExecutionResponse:
        launch_id = str(uuid4())
        secret = os.urandom(32)
        unsigned = self.build_request(
            authorized,
            principal_id=principal_id,
            session_id=session_id,
            execution_id=execution_id,
            launch_id=launch_id,
        )
        req = sign_worker_request(unsigned, secret)
        payload = req.model_dump_json()
        if len(payload.encode("utf-8")) > self._config.max_request_bytes:
            raise WorkerProtocolError(
                f"Worker request size exceeds max_request_bytes={self._config.max_request_bytes}"
            )

        r_fd: int | None = None
        w_fd: int | None = None
        t0 = time.perf_counter()
        try:
            r_fd, w_fd = os.pipe()
            os.set_inheritable(r_fd, True)

            if os.name == "nt":
                import msvcrt

                handle_val = msvcrt.get_osfhandle(r_fd)
                cmd = [
                    sys.executable,
                    "-m",
                    "aegis.execution.worker.subprocess_worker",
                    "--launch-id",
                    launch_id,
                    "--secret-handle",
                    str(handle_val),
                ]
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=self._scrubbed_env(),
                    cwd=str(self._config.workspace_root),
                    close_fds=False,
                    text=True,
                )
            else:
                cmd = [
                    sys.executable,
                    "-m",
                    "aegis.execution.worker.subprocess_worker",
                    "--launch-id",
                    launch_id,
                    "--secret-fd",
                    str(r_fd),
                ]
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=self._scrubbed_env(),
                    cwd=str(self._config.workspace_root),
                    pass_fds=(r_fd,),
                    close_fds=True,
                    text=True,
                )

            # Immediately close read end in parent and send secret over anonymous pipe
            os.close(r_fd)
            r_fd = None
            os.write(w_fd, secret)
            os.close(w_fd)
            w_fd = None

            try:
                stdout_str, stderr_str = proc.communicate(
                    input=payload,
                    timeout=self._config.timeout_seconds,
                )
            except subprocess.TimeoutExpired as exc:
                proc.kill()
                proc.communicate()
                raise WorkerTimeoutError(
                    f"Worker exceeded timeout of {self._config.timeout_seconds}s for tool '{req.tool_name}'"
                ) from exc
        except WorkerTimeoutError:
            raise
        except OSError as exc:
            raise WorkerCrashError(f"Failed to launch or communicate with worker subprocess: {exc}") from exc
        finally:
            if r_fd is not None:
                try:
                    os.close(r_fd)
                except OSError:
                    pass
            if w_fd is not None:
                try:
                    os.close(w_fd)
                except OSError:
                    pass

        dur_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        stderr_excerpt = (stderr_str or "")[: self._config.max_stderr_bytes]

        if proc.returncode != 0:
            raise WorkerCrashError(
                f"Worker exited with non-zero code {proc.returncode}: {stderr_excerpt}"
            )

        stdout_bytes = (stdout_str or "").encode("utf-8")
        if len(stdout_bytes) > self._config.max_response_bytes:
            raise WorkerProtocolError(
                f"Worker response size {len(stdout_bytes)} exceeds max_response_bytes={self._config.max_response_bytes}"
            )

        try:
            resp = WorkerExecutionResponse.model_validate_json(stdout_str)
        except Exception as exc:
            raise WorkerProtocolError(f"Malformed worker response: {exc}") from exc

        if resp.execution_id != req.execution_id or resp.authorization_id != req.authorization_id:
            raise WorkerProtocolError("Worker response correlation IDs do not match request")

        if resp.status in (WorkerOutcomeStatus.DENIED, WorkerOutcomeStatus.FAILED):
            raise WorkerProtocolError(resp.error or f"Worker returned status {resp.status}")

        return resp.model_copy(update={"duration_ms": dur_ms, "stderr_excerpt": stderr_excerpt})
