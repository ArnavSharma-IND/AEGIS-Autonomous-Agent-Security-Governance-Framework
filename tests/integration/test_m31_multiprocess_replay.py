"""True multi-process OS-level single-use replay race tests for M3.1 SQLiteRevocationStore."""

from __future__ import annotations

import json
import multiprocessing
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import pytest

from aegis.authority_service.client import RemoteContextVerifier, RemoteIssuerClient
from aegis.authority_service.storage.revocation_store import SQLiteRevocationStore
from aegis.core.enums import OperationType
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.engines.enforcement.trusted_authority import AuthorizationGrantDecision


def _store_race_worker(
    db_path: str,
    context_id: str,
    goal_id: str,
    barrier: multiprocessing.synchronize.Barrier,
    result_queue: multiprocessing.Queue,  # type: ignore[type-arg]
) -> None:
    """Independent OS process racing to consume context_id via its own SQLiteRevocationStore."""
    store = SQLiteRevocationStore(db_path)
    barrier.wait(timeout=10.0)
    try:
        store.check_and_consume(context_id=context_id, goal_id=goal_id, single_use=True, consume=True)
        result_queue.put({"pid": os.getpid(), "outcome": "CONSUMED"})
    except AuthorizationDeniedError as exc:
        result_queue.put({"pid": os.getpid(), "outcome": "DENIED", "reason": str(exc)})


def _spawn_authority(
    tmp_path: Path,
    *,
    db_path: Path,
    key_hex: str,
    issuer_ipc: str,
    verifier_ipc: str,
    tag: str,
) -> tuple[subprocess.Popen[str], dict]:
    ready = tmp_path / f"ready_{tag}.json"
    env = dict(os.environ)
    env["AEGIS_AUTHORITY_SIGNING_KEY_HEX"] = key_hex
    env["AEGIS_AUTHORITY_ISSUER_IPC_TOKEN"] = issuer_ipc
    env["AEGIS_AUTHORITY_VERIFIER_IPC_TOKEN"] = verifier_ipc
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "aegis.authority_service",
            "--db-path",
            str(db_path),
            "--ready-file",
            str(ready),
            "--issuer-id",
            "iss-mp",
            "--issuer-ops",
            "send",
            "--issuer-can-revoke-any",
            "--write-issuer-token-to-ready-file",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if ready.exists() and ready.stat().st_size > 0:
            return proc, json.loads(ready.read_text(encoding="utf-8"))
        if proc.poll() is not None:
            raise RuntimeError(f"Authority exited early: {proc.stderr.read() if proc.stderr else ''}")
        time.sleep(0.05)
    proc.terminate()
    raise TimeoutError("Authority did not write ready file")


def test_true_multiprocess_sqlite_single_use_replay_race(tmp_path: Path) -> None:
    """4 independent OS processes race simultaneously against the same SQLite WAL DB."""
    db_path = tmp_path / "mp_replay.db"
    key_hex = secrets.token_hex(32)
    issuer_ipc = secrets.token_hex(24)
    verifier_ipc = secrets.token_hex(24)

    # 1. Start authority subprocess & issue one single-use context
    auth_proc, info = _spawn_authority(
        tmp_path, db_path=db_path, key_hex=key_hex, issuer_ipc=issuer_ipc, verifier_ipc=verifier_ipc, tag="init"
    )
    try:
        issuer = RemoteIssuerClient(
            info["host"], info["port"],
            issuer_ipc_token=issuer_ipc, issuer_id="iss-mp", issuer_token=info["issuer_token"],
        )
        ctx = issuer.issue_from_decision(
            AuthorizationGrantDecision(
                approved=True,
                issuer_id="iss-mp",
                policy_id="p-mp",
                rationale="multi-process race test",
                principal_id="u1",
                session_id="s1",
                goal_description="Send once",
                allowed_operations=(OperationType.SEND,),
                allowed_tools=("email_send",),
                allowed_recipients=("alice@example.test",),
                ttl_seconds=60,
                single_use=True,
            )
        )
    finally:
        auth_proc.terminate()
        auth_proc.wait(timeout=5)

    # 2. Spawn 4 independent OS worker processes synchronized on a Barrier
    mp_ctx = multiprocessing.get_context("spawn")
    barrier = mp_ctx.Barrier(4)
    q = mp_ctx.Queue()
    workers = [
        mp_ctx.Process(target=_store_race_worker, args=(str(db_path), ctx.context_id, ctx.goal_id, barrier, q))
        for _ in range(4)
    ]
    for w in workers:
        w.start()
    for w in workers:
        w.join(timeout=15)
        assert w.exitcode == 0

    results = [q.get(timeout=5) for _ in range(4)]
    pids = {r["pid"] for r in results}
    assert len(pids) == 4  # genuinely 4 distinct OS processes
    consumed = [r for r in results if r["outcome"] == "CONSUMED"]
    denied = [r for r in results if r["outcome"] == "DENIED"]
    assert len(consumed) == 1
    assert len(denied) == 3

    # 3. Restart authority service against same DB and confirm replay remains rejected
    auth_proc2, info2 = _spawn_authority(
        tmp_path, db_path=db_path, key_hex=key_hex, issuer_ipc=issuer_ipc, verifier_ipc=verifier_ipc, tag="restart"
    )
    try:
        verifier = RemoteContextVerifier(info2["host"], info2["port"], verifier_ipc_token=verifier_ipc)
        with pytest.raises(AuthorizationDeniedError, match="replay"):
            verifier.verify_context(ctx, principal_id="u1", session_id="s1")
    finally:
        auth_proc2.terminate()
        auth_proc2.wait(timeout=5)


def test_corrupt_sqlite_db_fails_closed_after_creation(tmp_path: Path) -> None:
    db_path = tmp_path / "bad_after.db"
    SQLiteRevocationStore(db_path)
    db_path.write_bytes(b"corrupted-bytes" * 32)
    store = SQLiteRevocationStore.__new__(SQLiteRevocationStore)
    store._db_path = db_path
    import threading
    store._lock = threading.Lock()
    with pytest.raises(AuthorizationDeniedError):
        store.check_and_consume(context_id="c1", goal_id="g1", single_use=True)
