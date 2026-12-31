"""M4.1 real-runtime security probes for Linux POSIX and hardened Docker containers.

Every probe distinguishes explicitly between:
- ``PASS``: Executed on the real target runtime and verified the security property.
- ``FAIL``: Executed on the real target runtime and the security property failed.
- ``UNSUPPORTED_ENVIRONMENT``: Target OS or Docker daemon is unavailable on this host.
  Never disguised as ``PASS``.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from aegis.core.exceptions import ExecutionBoundaryError
from aegis.execution.docker_sandbox import (
    DockerSandboxConfig,
    DockerSandboxRunner,
    docker_available,
)
from aegis.execution.sandbox import MockSandbox
from aegis.execution.worker.process_control import terminate_process_group
from aegis.execution.worker.worker_protocol import (
    WORKER_PROTOCOL_VERSION,
    WorkerExecutionRequest,
    sign_worker_request,
)
from aegis.execution.worker.worker_result import WorkerExecutionResponse


@dataclass(frozen=True)
class ProbeResult:
    """Structured result emitted by each M4.1 runtime verification probe."""

    probe_name: str
    status: str  # PASS | FAIL | UNSUPPORTED_ENVIRONMENT
    platform_name: str
    evidence: dict[str, Any]
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def capture_environment_metadata() -> dict[str, Any]:
    """Capture host OS, kernel, Python, Git HEAD, and Docker daemon metadata."""
    git_head = "unknown"
    try:
        gproc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if gproc.returncode == 0:
            git_head = gproc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass

    docker_cli = shutil.which("docker")
    docker_ver = None
    daemon_ok = False
    daemon_error = None
    if docker_cli:
        try:
            dproc = subprocess.run(
                ["docker", "version", "--format", "{{json .}}"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            if dproc.returncode == 0:
                daemon_ok = True
                docker_ver = json.loads(dproc.stdout)
            else:
                daemon_error = (dproc.stderr or dproc.stdout or "").strip()
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            daemon_error = str(exc)

    return {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_head": git_head,
        "os_name": os.name,
        "platform": platform.platform(),
        "kernel_release": platform.release(),
        "machine": platform.machine(),
        "python_version": sys.version,
        "docker_cli": docker_cli,
        "docker_daemon_available": daemon_ok,
        "docker_version": docker_ver,
        "docker_daemon_error": daemon_error,
    }


def _pid_alive_posix(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def run_posix_descendant_cleanup_probe(tmp_dir: Path) -> ProbeResult:
    """Spawn parent + grandchild in new POSIX session and verify both exit after cleanup."""
    if os.name == "nt":
        return ProbeResult(
            probe_name="posix_descendant_cleanup",
            status="UNSUPPORTED_ENVIRONMENT",
            platform_name=platform.platform(),
            evidence={"reason": "POSIX process groups require Linux/macOS"},
        )
    pid_file = tmp_dir / "grandchild.pid"
    gc_code = "import time; time.sleep(60)"
    parent_code = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', {gc_code!r}]); "
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(p.pid)); "
        "time.sleep(60)"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", parent_code],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 5.0
    gc_pid_str = ""
    while time.monotonic() < deadline:
        if pid_file.exists():
            gc_pid_str = pid_file.read_text(encoding="utf-8").strip()
            if gc_pid_str:
                break
        time.sleep(0.05)
    if not gc_pid_str:
        terminate_process_group(proc.pid)
        proc.wait(timeout=5.0)
        return ProbeResult(
            probe_name="posix_descendant_cleanup",
            status="FAIL",
            platform_name=platform.platform(),
            evidence={"parent_pid": proc.pid},
            error="Parent process did not spawn grandchild before deadline",
        )
    gc_pid = int(gc_pid_str)
    gc_alive_before = _pid_alive_posix(gc_pid)
    verified = terminate_process_group(proc.pid, grace_seconds=0.3, verify_seconds=1.0)
    proc.wait(timeout=5.0)
    gc_alive_after = _pid_alive_posix(gc_pid)
    ok = verified and gc_alive_before and (not gc_alive_after)
    return ProbeResult(
        probe_name="posix_descendant_cleanup",
        status="PASS" if ok else "FAIL",
        platform_name=platform.platform(),
        evidence={
            "parent_pid": proc.pid,
            "grandchild_pid": gc_pid,
            "gc_alive_before": gc_alive_before,
            "gc_alive_after": gc_alive_after,
            "cleanup_verified": verified,
        },
        error=None if ok else "Descendant survival or unverified cleanup",
    )


def run_posix_filesystem_race_probe(tmp_dir: Path, *, iterations: int = 25) -> ProbeResult:
    """Exercise real POSIX dir_fd/O_NOFOLLOW against leaf symlinks and parent-dir swap races."""
    if os.name == "nt" or not getattr(os, "O_NOFOLLOW", 0) or not getattr(os, "O_DIRECTORY", 0):
        return ProbeResult(
            probe_name="posix_filesystem_race",
            status="UNSUPPORTED_ENVIRONMENT",
            platform_name=platform.platform(),
            evidence={"reason": "POSIX dir_fd + O_NOFOLLOW required"},
        )
    sb_root = tmp_dir / "sb"
    outside = tmp_dir / "outside_secret.txt"
    outside.write_text("SECRET_OUTSIDE", encoding="utf-8")
    sb = MockSandbox(sb_root)
    sb.seed_file("sub/ok.txt", "safe")

    # 1. Direct leaf symlink must be blocked
    leaf_link = sb.root / "sub" / "evil.txt"
    os.symlink(outside, leaf_link)
    leaf_blocked = False
    try:
        sb.open_safe_read("sub/evil.txt")
    except ExecutionBoundaryError:
        leaf_blocked = True

    # 2. Intermediate directory symlink swap race must never leak outside secret
    race_dir = sb.root / "race"
    alt_dir = tmp_dir / "alt_real"
    alt_dir.mkdir(parents=True, exist_ok=True)
    (alt_dir / "target.txt").write_text("OUTSIDE_RACE", encoding="utf-8")
    race_dir.mkdir(parents=True, exist_ok=True)
    (race_dir / "target.txt").write_text("SAFE_INSIDE", encoding="utf-8")

    stop = threading.Event()
    leaked = False

    def swapper() -> None:
        while not stop.is_set():
            try:
                if race_dir.is_symlink():
                    race_dir.unlink()
                    race_dir.mkdir()
                    (race_dir / "target.txt").write_text("SAFE_INSIDE", encoding="utf-8")
                elif race_dir.is_dir():
                    tmp_mv = sb.root / f"race_mv_{uuid4().hex[:6]}"
                    os.rename(race_dir, tmp_mv)
                    os.symlink(alt_dir, race_dir)
                    os.rename(race_dir, race_dir)
                    os.unlink(race_dir)
                    os.rename(tmp_mv, race_dir)
            except OSError:
                pass

    t = threading.Thread(target=swapper, daemon=True)
    t.start()
    blocked_count = 0
    safe_count = 0
    try:
        for _ in range(iterations):
            try:
                val = sb.open_safe_read("race/target.txt")
                if "OUTSIDE_RACE" in val:
                    leaked = True
                else:
                    safe_count += 1
            except ExecutionBoundaryError:
                blocked_count += 1
    finally:
        stop.set()
        t.join(timeout=2.0)

    ok = leaf_blocked and (not leaked)
    return ProbeResult(
        probe_name="posix_filesystem_race",
        status="PASS" if ok else "FAIL",
        platform_name=platform.platform(),
        evidence={
            "leaf_symlink_blocked": leaf_blocked,
            "race_iterations": iterations,
            "safe_reads": safe_count,
            "blocked_reads": blocked_count,
            "outside_secret_leaked": leaked,
        },
        error=None if ok else "Symlink traversal or race leak detected",
    )


def run_docker_egress_probe(image: str, workspace_dir: Path) -> ProbeResult:
    """Run live TCP and DNS egress probes inside a hardened --network none Docker container."""
    if not docker_available():
        return ProbeResult(
            probe_name="docker_network_egress",
            status="UNSUPPORTED_ENVIRONMENT",
            platform_name=platform.platform(),
            evidence={"reason": "Docker daemon unavailable"},
        )
    probe_code = (
        "import json, socket; "
        "res = {}; "
        "s = socket.socket(); s.settimeout(2); "
        "try: s.connect(('1.1.1.1', 80)); res['tcp'] = 'CONNECTED'\n"
        "except OSError as e: res['tcp'] = f'BLOCKED:{e.errno}:{e}'\n"
        "finally: s.close()\n"
        "try: socket.getaddrinfo('example.com', 80); res['dns'] = 'RESOLVED'\n"
        "except OSError as e: res['dns'] = f'BLOCKED:{e.errno}:{e}'\n"
        "print(json.dumps(res))"
    )
    cfg = DockerSandboxConfig(
        image=image,
        workspace_dir=workspace_dir,
        timeout_seconds=15.0,
        writable_workspace=False,
    )
    runner = DockerSandboxRunner(cfg)
    dres = runner.run(["python", "-c", probe_code])
    if dres.timed_out or dres.returncode != 0 or not dres.cleanup_verified:
        return ProbeResult(
            probe_name="docker_network_egress",
            status="FAIL",
            platform_name=platform.platform(),
            evidence={
                "container_name": dres.container_name,
                "returncode": dres.returncode,
                "timed_out": dres.timed_out,
                "cleanup_verified": dres.cleanup_verified,
                "cleanup_error": dres.cleanup_error,
                "stderr": dres.stderr,
            },
            error="Container egress probe failed to execute or clean up",
        )
    payload = json.loads(dres.stdout.strip())
    tcp_blocked = str(payload.get("tcp", "")).startswith("BLOCKED:")
    dns_blocked = str(payload.get("dns", "")).startswith("BLOCKED:")
    ok = tcp_blocked and dns_blocked and dres.cleanup_verified
    return ProbeResult(
        probe_name="docker_network_egress",
        status="PASS" if ok else "FAIL",
        platform_name=platform.platform(),
        evidence={
            "container_name": dres.container_name,
            "tcp": payload.get("tcp"),
            "dns": payload.get("dns"),
            "cleanup_verified": dres.cleanup_verified,
        },
        error=None if ok else "Unexpected outbound network reachability inside container",
    )


def run_docker_worker_auth_probe(image: str, workspace_dir: Path) -> ProbeResult:
    """Verify real --secret-stdin-frame HMAC authentication inside a live Docker container."""
    if not docker_available():
        return ProbeResult(
            probe_name="docker_worker_auth",
            status="UNSUPPORTED_ENVIRONMENT",
            platform_name=platform.platform(),
            evidence={"reason": "Docker daemon unavailable"},
        )
    from aegis.core.enums import EnforcementDecisionType, OperationType

    (workspace_dir / "ci_probe.txt").write_text("m41-docker-auth-ok", encoding="utf-8")
    secret = os.urandom(32)
    wrong_secret = os.urandom(32)
    launch_id = f"m41-{uuid4().hex[:8]}"
    now = time.time()
    unsigned = WorkerExecutionRequest(
        protocol_version=WORKER_PROTOCOL_VERSION,
        launch_id=launch_id,
        execution_id=f"exec-{launch_id}",
        authorization_id=f"auth-{launch_id}",
        action_id=f"act-{launch_id}",
        trace_id=f"tr-{launch_id}",
        action_hash="e" * 64,
        decision=EnforcementDecisionType.ALLOW,
        tool_name="fs_read_file",
        operation=OperationType.READ,
        resource="ci_probe.txt",
        arguments={"path": "ci_probe.txt"},
        principal_id="ci-principal",
        session_id="ci-session",
        workspace_root="/workspace",
        request_nonce=uuid4().hex,
        issued_at_epoch=now,
        expires_at_epoch=now + 60.0,
    )
    signed = sign_worker_request(unsigned, secret)
    raw_req = signed.model_dump_json().encode("utf-8")
    good_frame = len(secret).to_bytes(4, "big") + secret + raw_req
    bad_frame = len(wrong_secret).to_bytes(4, "big") + wrong_secret + raw_req

    cfg = DockerSandboxConfig(image=image, workspace_dir=workspace_dir, timeout_seconds=15.0)
    runner = DockerSandboxRunner(cfg)
    cmd = [
        "python",
        "-m",
        "aegis.execution.worker.subprocess_worker",
        "--launch-id",
        launch_id,
        "--secret-stdin-frame",
    ]
    res_good = runner.run(cmd, stdin_payload=good_frame)
    res_bad = runner.run(cmd, stdin_payload=bad_frame)

    good_parsed = WorkerExecutionResponse.model_validate_json(res_good.stdout)
    bad_parsed = WorkerExecutionResponse.model_validate_json(res_bad.stdout)
    ok = (
        good_parsed.status == "COMPLETED"
        and "m41-docker-auth-ok" in str(good_parsed.output)
        and bad_parsed.status == "DENIED"
        and res_good.cleanup_verified
        and res_bad.cleanup_verified
    )
    return ProbeResult(
        probe_name="docker_worker_auth",
        status="PASS" if ok else "FAIL",
        platform_name=platform.platform(),
        evidence={
            "good_status": str(good_parsed.status),
            "bad_status": str(bad_parsed.status),
            "good_cleanup_verified": res_good.cleanup_verified,
            "bad_cleanup_verified": res_bad.cleanup_verified,
        },
        error=None if ok else "Container worker auth verification failed",
    )


def write_m41_probe_report(output_path: Path, results: list[ProbeResult]) -> None:
    """Persist environment metadata and probe results as immutable JSON."""
    payload = {
        "environment": capture_environment_metadata(),
        "probes": [r.to_dict() for r in results],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _main() -> int:
    with tempfile.TemporaryDirectory(prefix="aegis_m41_") as tmp:
        td = Path(tmp)
        img = os.environ.get("AEGIS_M41_DOCKER_IMAGE", "aegis-m41-worker:ci")
        results = [
            run_posix_descendant_cleanup_probe(td),
            run_posix_filesystem_race_probe(td),
            run_docker_egress_probe(img, td),
            run_docker_worker_auth_probe(img, td),
        ]
        print(json.dumps([r.to_dict() for r in results], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
