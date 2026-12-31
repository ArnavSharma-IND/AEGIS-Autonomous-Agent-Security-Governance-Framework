"""M4.1 real-runtime security probes for Linux POSIX and hardened Docker containers.

Every probe distinguishes explicitly between:
- ``PASS``: Executed on the real target runtime and verified the security property.
- ``FAIL``: Executed on the real target runtime and the security property failed.
- ``UNSUPPORTED_ENVIRONMENT``: Target OS or Docker daemon is unavailable on this host.
  Never disguised as ``PASS``.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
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
        terminate_process_group(proc.pid, reap_fn=proc.poll)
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
    verified = terminate_process_group(
        proc.pid,
        grace_seconds=0.3,
        verify_seconds=1.0,
        reap_fn=proc.poll,
    )
    parent_rc: int | None
    try:
        parent_rc = proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        parent_rc = None
    gc_alive_after = _pid_alive_posix(gc_pid)
    ok = verified and (parent_rc is not None) and gc_alive_before and (not gc_alive_after)
    return ProbeResult(
        probe_name="posix_descendant_cleanup",
        status="PASS" if ok else "FAIL",
        platform_name=platform.platform(),
        evidence={
            "parent_pid": proc.pid,
            "parent_returncode": parent_rc,
            "grandchild_pid": gc_pid,
            "gc_alive_before": gc_alive_before,
            "gc_alive_after": gc_alive_after,
            "cleanup_verified": verified,
        },
        error=None if ok else "Descendant survival or unverified cleanup",
    )


def run_concurrent_dir_swap_race(
    read_fn: Callable[[str], str],
    sb_root: Path,
    alt_dir: Path,
    *,
    iterations: int = 120,
    symlink_fn: Callable[[Path, Path], None] | None = None,
) -> dict[str, Any]:
    """Run a synchronized concurrent reader-vs-mutator directory swap race.

    Two OS threads coordinate via explicit barriers so that the mutator holds
    an active symlink (or test-injected replacement) to ``alt_dir`` while the
    reader concurrently executes ``read_fn("race/target.txt")``.
    """
    iters = max(1, iterations)
    race_dir = sb_root / "race"
    race_dir.mkdir(parents=True, exist_ok=True)
    (race_dir / "target.txt").write_text("SAFE_INSIDE", encoding="utf-8")
    saved_dir = sb_root / f".race_saved_{uuid4().hex[:6]}"
    do_symlink: Callable[[Path, Path], None] = symlink_fn if symlink_fn is not None else os.symlink

    active_barrier = threading.Barrier(2)
    done_barrier = threading.Barrier(2)
    restored_barrier = threading.Barrier(2)
    mutator_active = threading.Event()
    stop_event = threading.Event()
    state_lock = threading.Lock()

    reader_attempts = 0
    overlapping_attempts = 0
    symlink_activations = 0
    blocked_reads = 0
    safe_reads = 0
    outside_secret_leaked = False
    mutator_error: str | None = None
    reader_error: str | None = None

    def _cleanup_injected_race_dir() -> None:
        if race_dir.is_symlink():
            race_dir.unlink()
        elif symlink_fn is not None and race_dir.exists():
            shutil.rmtree(race_dir, ignore_errors=True)
        if saved_dir.exists() and not race_dir.exists():
            os.rename(saved_dir, race_dir)

    def _abort_all() -> None:
        stop_event.set()
        for b in (active_barrier, done_barrier, restored_barrier):
            b.abort()

    def _mutator() -> None:
        nonlocal symlink_activations, mutator_error
        try:
            for _ in range(iters):
                if stop_event.is_set():
                    break
                os.rename(race_dir, saved_dir)
                do_symlink(alt_dir, race_dir)
                mutator_active.set()
                with state_lock:
                    symlink_activations += 1
                active_barrier.wait(timeout=5.0)
                done_barrier.wait(timeout=5.0)
                mutator_active.clear()
                _cleanup_injected_race_dir()
                restored_barrier.wait(timeout=5.0)
        except threading.BrokenBarrierError:
            pass
        except OSError as exc:
            with state_lock:
                mutator_error = f"{type(exc).__name__}: {exc}"
            _abort_all()
        finally:
            mutator_active.clear()
            try:
                _cleanup_injected_race_dir()
            except OSError as exc:
                with state_lock:
                    if mutator_error is None:
                        mutator_error = f"cleanup {type(exc).__name__}: {exc}"

    def _reader() -> None:
        nonlocal reader_attempts, overlapping_attempts, blocked_reads
        nonlocal safe_reads, outside_secret_leaked, reader_error
        try:
            for _ in range(iters):
                if stop_event.is_set():
                    break
                active_barrier.wait(timeout=5.0)
                with state_lock:
                    reader_attempts += 1
                    if mutator_active.is_set():
                        overlapping_attempts += 1
                try:
                    val = read_fn("race/target.txt")
                    if "OUTSIDE_RACE" in val:
                        with state_lock:
                            outside_secret_leaked = True
                except ExecutionBoundaryError:
                    with state_lock:
                        blocked_reads += 1
                except FileNotFoundError:
                    pass
                done_barrier.wait(timeout=5.0)
                restored_barrier.wait(timeout=5.0)
                try:
                    val_safe = read_fn("race/target.txt")
                    if val_safe == "SAFE_INSIDE":
                        with state_lock:
                            safe_reads += 1
                except (ExecutionBoundaryError, FileNotFoundError):
                    pass
        except threading.BrokenBarrierError:
            pass
        except OSError as exc:
            with state_lock:
                reader_error = f"{type(exc).__name__}: {exc}"
            _abort_all()

    t_mut = threading.Thread(target=_mutator, name="aegis-m41-race-mutator", daemon=True)
    t_rdr = threading.Thread(target=_reader, name="aegis-m41-race-reader", daemon=True)
    try:
        t_mut.start()
        t_rdr.start()
        t_mut.join(timeout=30.0)
        t_rdr.join(timeout=30.0)
    finally:
        _abort_all()
        t_mut.join(timeout=5.0)
        t_rdr.join(timeout=5.0)
        mutator_active.clear()
        try:
            _cleanup_injected_race_dir()
        except OSError as exc:
            if mutator_error is None:
                mutator_error = f"final_cleanup {type(exc).__name__}: {exc}"

    return {
        "iterations": iters,
        "reader_attempts": reader_attempts,
        "overlapping_attempts": overlapping_attempts,
        "symlink_activations": symlink_activations,
        "blocked_reads": blocked_reads,
        "safe_reads": safe_reads,
        "outside_secret_leaked": outside_secret_leaked,
        "mutator_error": mutator_error,
        "reader_error": reader_error,
        "threads_alive_after": t_mut.is_alive() or t_rdr.is_alive(),
    }


def run_posix_filesystem_race_probe(tmp_dir: Path, *, iterations: int = 120) -> ProbeResult:
    """Concurrent POSIX dir_fd/O_NOFOLLOW test against leaf symlinks & parent-dir swaps."""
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

    # 2. True concurrent intermediate-directory symlink swap race
    alt_dir = tmp_dir / "alt_real"
    alt_dir.mkdir(parents=True, exist_ok=True)
    (alt_dir / "target.txt").write_text("OUTSIDE_RACE", encoding="utf-8")

    race = run_concurrent_dir_swap_race(
        sb.open_safe_read, sb.root, alt_dir, iterations=iterations
    )
    ok = (
        leaf_blocked
        and (not race["outside_secret_leaked"])
        and race["mutator_error"] is None
        and race["reader_error"] is None
        and (not race["threads_alive_after"])
        and race["symlink_activations"] >= 1
        and race["overlapping_attempts"] >= 1
        and race["blocked_reads"] >= 1
        and race["safe_reads"] >= 1
    )
    return ProbeResult(
        probe_name="posix_filesystem_race",
        status="PASS" if ok else "FAIL",
        platform_name=platform.platform(),
        evidence={"leaf_symlink_blocked": leaf_blocked, **race},
        error=(
            None
            if ok
            else (
                race["mutator_error"]
                or race["reader_error"]
                or "Symlink traversal or incomplete concurrent race coverage"
            )
        ),
    )


# Explicit Linux container errno namespace (asm-generic/errno-base.h and
# asm-generic/errno.h) used by the python:3.12-slim worker container.
# Do NOT validate container-produced numeric errno values against the host's
# Python ``errno`` module, because Windows/macOS numeric codes differ from Linux
# (e.g. ENETUNREACH is 101 on Linux vs 10051 on Windows).
LINUX_CONTAINER_ERRNO_CODES: dict[str, int] = {
    "EPERM": 1,
    "EACCES": 13,
    "ENETUNREACH": 101,
    "EHOSTUNREACH": 113,
}

ACCEPTED_TCP_ISOLATION_OUTCOMES = frozenset(LINUX_CONTAINER_ERRNO_CODES.keys())
# Only direct kernel network-unreachable / policy-denied errors from a controlled
# UDP DNS query to a fixed external resolver IP prove DNS network isolation.
# getaddrinfo() (EAI_NONAME / EAI_AGAIN) is recorded as supplementary diagnostics
# only and is NOT accepted as independent proof of isolation.
ACCEPTED_DNS_UDP_ISOLATION_OUTCOMES = frozenset(LINUX_CONTAINER_ERRNO_CODES.keys())

DOCKER_EGRESS_PROBE_CODE = """\
import errno
import json
import socket

_GAI_NAMES = {}
for _name in (
    "EAI_AGAIN",
    "EAI_BADFLAGS",
    "EAI_FAIL",
    "EAI_FAMILY",
    "EAI_MEMORY",
    "EAI_NODATA",
    "EAI_NONAME",
    "EAI_OVERFLOW",
    "EAI_SERVICE",
    "EAI_SOCKTYPE",
    "EAI_SYSTEM",
):
    _val = getattr(socket, _name, None)
    if _val is not None:
        _GAI_NAMES[_val] = _name

def _err_entry(outcome, exc, *, errno_name_override=None, extra=None):
    err_no = getattr(exc, "errno", None)
    err_name = (
        errno_name_override
        if errno_name_override is not None
        else (errno.errorcode.get(err_no) if err_no is not None else None)
    )
    entry = {
        "outcome": outcome,
        "errno": err_no,
        "errno_name": err_name,
        "exc_class": type(exc).__name__,
        "message": str(exc),
    }
    if extra:
        entry.update(extra)
    return entry

def _classify_os_error(exc):
    err_no = getattr(exc, "errno", None)
    if err_no == errno.ENETUNREACH:
        return "ENETUNREACH"
    if err_no == errno.EHOSTUNREACH:
        return "EHOSTUNREACH"
    if err_no == errno.EACCES:
        return "EACCES"
    if err_no == errno.EPERM:
        return "EPERM"
    if err_no == errno.ECONNREFUSED:
        return "ECONNREFUSED"
    return "OS_ERROR"

res = {}

# 1. Direct TCP egress probe to fixed external IP
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("1.1.1.1", 80))
    res["tcp"] = {"outcome": "CONNECTED", "errno": None, "errno_name": None,
                  "exc_class": None, "message": "TCP connect succeeded"}
except TimeoutError as e:
    res["tcp"] = _err_entry("TIMEOUT", e)
except OSError as e:
    res["tcp"] = _err_entry(_classify_os_error(e), e)
except Exception as e:
    res["tcp"] = _err_entry("UNEXPECTED_ERROR", e)
finally:
    s.close()

# 2. Direct UDP DNS query to fixed external resolver IP (no hostname lookup)
# Minimal RFC 1035 query for example.com IN A (ID=0x1234, RD=1, QDCOUNT=1)
_DNS_DEST = "1.1.1.1"
_DNS_PORT = 53
_DNS_META = {"destination": _DNS_DEST, "protocol": "UDP", "port": _DNS_PORT}
_DNS_QUERY = (
    b"\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00"
    b"\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01"
)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(2)
try:
    u.sendto(_DNS_QUERY, (_DNS_DEST, _DNS_PORT))
    data, _ = u.recvfrom(512)
    res["dns_udp"] = {
        **_DNS_META,
        "outcome": "RESPONSE_RECEIVED",
        "errno": None,
        "errno_name": None,
        "exc_class": None,
        "message": f"Received {len(data)} bytes from DNS resolver",
    }
except TimeoutError as e:
    res["dns_udp"] = _err_entry("TIMEOUT", e, extra=_DNS_META)
except OSError as e:
    res["dns_udp"] = _err_entry(_classify_os_error(e), e, extra=_DNS_META)
except Exception as e:
    res["dns_udp"] = _err_entry("UNEXPECTED_ERROR", e, extra=_DNS_META)
finally:
    u.close()

# 3. Supplementary getaddrinfo() diagnostics (NOT conclusive on its own)
try:
    socket.getaddrinfo("example.com", 80)
    res["dns_getaddrinfo"] = {"outcome": "RESOLVED", "errno": None, "errno_name": None,
                              "exc_class": None, "message": "DNS resolution succeeded"}
except socket.gaierror as e:
    _gai_name = _GAI_NAMES.get(getattr(e, "errno", None))
    res["dns_getaddrinfo"] = _err_entry(
        _gai_name or "DNS_GAIERROR",
        e,
        errno_name_override=_gai_name,
    )
except TimeoutError as e:
    res["dns_getaddrinfo"] = _err_entry("TIMEOUT", e)
except OSError as e:
    res["dns_getaddrinfo"] = _err_entry(_classify_os_error(e), e)
except Exception as e:
    res["dns_getaddrinfo"] = _err_entry("UNEXPECTED_ERROR", e)

print(json.dumps(res))
"""


def _validate_egress_entry(
    label: str,
    entry: object,
    allowed_outcomes: frozenset[str],
    *,
    require_udp_meta: bool = False,
) -> list[str]:
    """Strictly validate structure, types, and consistency of a probe outcome object."""
    if not isinstance(entry, dict):
        return [f"{label} entry must be an object"]
    reasons: list[str] = []

    if require_udp_meta:
        dest = entry.get("destination")
        if not isinstance(dest, str) or dest != "1.1.1.1":
            reasons.append(f"{label}.destination must equal '1.1.1.1'")
        proto = entry.get("protocol")
        if not isinstance(proto, str) or proto != "UDP":
            reasons.append(f"{label}.protocol must equal 'UDP'")
        port = entry.get("port")
        if isinstance(port, bool) or not isinstance(port, int) or port != 53:
            reasons.append(f"{label}.port must be integer 53")

    outcome = entry.get("outcome")
    if not isinstance(outcome, str) or outcome not in allowed_outcomes:
        reasons.append(f"{label}.outcome '{outcome}' does not prove network isolation")

    err_no = entry.get("errno")
    if isinstance(err_no, bool) or not isinstance(err_no, int):
        reasons.append(f"{label}.errno must be a non-null integer")

    err_name = entry.get("errno_name")
    if not isinstance(err_name, str) or not err_name:
        reasons.append(f"{label}.errno_name must be a non-empty string")
    elif isinstance(outcome, str) and outcome in allowed_outcomes and err_name != outcome:
        reasons.append(
            f"{label}.errno_name '{err_name}' is inconsistent with outcome '{outcome}'"
        )
    elif (
        isinstance(outcome, str)
        and outcome in allowed_outcomes
        and not isinstance(err_no, bool)
        and isinstance(err_no, int)
    ):
        expected_errno = LINUX_CONTAINER_ERRNO_CODES.get(err_name)
        if not isinstance(expected_errno, int):
            reasons.append(f"{label}.errno_name '{err_name}' has no Linux container errno mapping")
        elif err_no != expected_errno:
            reasons.append(
                f"{label}.errno {err_no} does not match Linux {err_name} ({expected_errno})"
            )

    exc_class = entry.get("exc_class")
    if not isinstance(exc_class, str) or not exc_class:
        reasons.append(f"{label}.exc_class must be a non-empty string")

    message = entry.get("message")
    if not isinstance(message, str) or not message:
        reasons.append(f"{label}.message must be a non-empty string")

    return reasons


def classify_docker_egress_payload(payload: dict[str, Any]) -> tuple[bool, str | None]:
    """Validate direct TCP and UDP-DNS egress outcomes against --network none.

    ``dns_getaddrinfo`` is preserved strictly as supplementary diagnostics;
    ``EAI_NONAME`` and ``EAI_AGAIN`` never satisfy DNS isolation on their own.
    Requires full, type-checked, self-consistent diagnostic objects for both
    ``tcp`` and ``dns_udp``.
    """
    reasons: list[str] = []
    reasons.extend(
        _validate_egress_entry("tcp", payload.get("tcp"), ACCEPTED_TCP_ISOLATION_OUTCOMES)
    )
    reasons.extend(
        _validate_egress_entry(
            "dns_udp",
            payload.get("dns_udp"),
            ACCEPTED_DNS_UDP_ISOLATION_OUTCOMES,
            require_udp_meta=True,
        )
    )
    if reasons:
        return False, "; ".join(reasons)
    return True, None


def run_docker_egress_probe(image: str, workspace_dir: Path) -> ProbeResult:
    """Run live TCP and DNS egress probes inside a hardened --network none Docker container."""
    if not docker_available():
        return ProbeResult(
            probe_name="docker_network_egress",
            status="UNSUPPORTED_ENVIRONMENT",
            platform_name=platform.platform(),
            evidence={"reason": "Docker daemon unavailable"},
        )
    cfg = DockerSandboxConfig(
        image=image,
        workspace_dir=workspace_dir,
        timeout_seconds=15.0,
        writable_workspace=False,
    )
    runner = DockerSandboxRunner(cfg)
    dres = runner.run(["python", "-c", DOCKER_EGRESS_PROBE_CODE])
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
                "stdout": (dres.stdout or "")[:512],
                "stderr": (dres.stderr or "")[:512],
            },
            error="Container egress probe failed to execute or clean up",
        )
    try:
        payload = json.loads(dres.stdout.strip())
    except json.JSONDecodeError as exc:
        return ProbeResult(
            probe_name="docker_network_egress",
            status="FAIL",
            platform_name=platform.platform(),
            evidence={
                "container_name": dres.container_name,
                "returncode": dres.returncode,
                "cleanup_verified": dres.cleanup_verified,
                "stdout": (dres.stdout or "")[:512],
                "stderr": (dres.stderr or "")[:512],
            },
            error=f"Malformed egress probe JSON output: {exc}",
        )
    if not isinstance(payload, dict):
        return ProbeResult(
            probe_name="docker_network_egress",
            status="FAIL",
            platform_name=platform.platform(),
            evidence={
                "container_name": dres.container_name,
                "returncode": dres.returncode,
                "cleanup_verified": dres.cleanup_verified,
                "stdout": (dres.stdout or "")[:512],
            },
            error="Malformed egress probe JSON output: expected object",
        )
    ok, reason = classify_docker_egress_payload(payload)
    return ProbeResult(
        probe_name="docker_network_egress",
        status="PASS" if (ok and dres.cleanup_verified) else "FAIL",
        platform_name=platform.platform(),
        evidence={
            "container_name": dres.container_name,
            "tcp": payload.get("tcp"),
            "dns_udp": payload.get("dns_udp"),
            "dns_getaddrinfo": payload.get("dns_getaddrinfo"),
            "returncode": dres.returncode,
            "timed_out": dres.timed_out,
            "cleanup_verified": dres.cleanup_verified,
            "cleanup_error": dres.cleanup_error,
            "stderr": (dres.stderr or "")[:512],
        },
        error=None if (ok and dres.cleanup_verified) else reason,
    )


def _parse_worker_probe_response(
    label: str, dres: Any
) -> tuple[WorkerExecutionResponse | None, dict[str, Any], str | None]:
    diag = {
        f"{label}_container_name": dres.container_name,
        f"{label}_returncode": dres.returncode,
        f"{label}_timed_out": dres.timed_out,
        f"{label}_cleanup_verified": dres.cleanup_verified,
        f"{label}_cleanup_error": dres.cleanup_error,
        f"{label}_stderr": (dres.stderr or "")[:512],
    }
    if dres.timed_out:
        return None, diag, f"{label} container timed out"
    if not dres.cleanup_verified:
        return None, diag, f"{label} container cleanup failed: {dres.cleanup_error}"
    if dres.returncode != 0:
        return None, diag, f"{label} container exited with code {dres.returncode}"
    raw_out = (dres.stdout or "").strip()
    if not raw_out:
        return None, diag, f"{label} container produced empty stdout"
    try:
        parsed = WorkerExecutionResponse.model_validate_json(raw_out)
    except Exception as exc:
        diag[f"{label}_stdout_excerpt"] = raw_out[:512]
        return None, diag, f"{label} malformed worker response: {type(exc).__name__}: {exc}"
    diag[f"{label}_status"] = str(parsed.status)
    return parsed, diag, None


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

    # Dedicated read-only workspace subdir with least-privilege traverse/read perms
    # so non-root container user 65534:65534 (nobody:nogroup) can read ci_probe.txt
    # without broadening the parent temporary directory or running as root.
    auth_ws = workspace_dir / "docker_auth_ws"
    auth_ws.mkdir(parents=True, exist_ok=True)
    probe_file = auth_ws / "ci_probe.txt"
    probe_file.write_text("m41-docker-auth-ok", encoding="utf-8")
    if os.name != "nt":
        os.chmod(auth_ws, 0o755)
        os.chmod(probe_file, 0o644)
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

    cfg = DockerSandboxConfig(
        image=image,
        workspace_dir=auth_ws,
        timeout_seconds=15.0,
        writable_workspace=False,
    )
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

    good_parsed, good_diag, good_err = _parse_worker_probe_response("good", res_good)
    bad_parsed, bad_diag, bad_err = _parse_worker_probe_response("bad", res_bad)
    evidence: dict[str, Any] = {**good_diag, **bad_diag}

    if good_err or bad_err or good_parsed is None or bad_parsed is None:
        return ProbeResult(
            probe_name="docker_worker_auth",
            status="FAIL",
            platform_name=platform.platform(),
            evidence=evidence,
            error="; ".join(e for e in (good_err, bad_err) if e),
        )

    ok = (
        good_parsed.status == "COMPLETED"
        and "m41-docker-auth-ok" in str(good_parsed.output)
        and bad_parsed.status == "DENIED"
    )
    return ProbeResult(
        probe_name="docker_worker_auth",
        status="PASS" if ok else "FAIL",
        platform_name=platform.platform(),
        evidence=evidence,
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
    parser = argparse.ArgumentParser(description="Run AEGIS M4.1 runtime probes")
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--require-pass", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aegis_m41_") as tmp:
        td = Path(tmp)
        img = os.environ.get("AEGIS_M41_DOCKER_IMAGE", "aegis-m41-worker:ci")
        results = [
            run_posix_descendant_cleanup_probe(td),
            run_posix_filesystem_race_probe(td),
            run_docker_egress_probe(img, td),
            run_docker_worker_auth_probe(img, td),
        ]
        if args.output is not None:
            write_m41_probe_report(args.output, results)
        print(json.dumps([r.to_dict() for r in results], indent=2))
        if args.require_pass and any(r.status != "PASS" for r in results):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
