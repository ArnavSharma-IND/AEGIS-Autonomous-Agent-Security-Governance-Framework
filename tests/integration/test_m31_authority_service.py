"""Phase 3 M3.1 comprehensive security, restart, IPC, and concurrency tests."""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aegis.authority_service.client import RemoteContextVerifier, RemoteIssuerClient
from aegis.authority_service.server import (
    PROTOCOL_VERSION,
    AuthorityServiceServer,
    PersistentAuthorityState,
)
from aegis.authority_service.storage.revocation_store import SQLiteRevocationStore
from aegis.core.action import ActionEnvelope, AuthorizedAction
from aegis.core.auth import LocalPrincipalAuthenticator
from aegis.core.enums import FrameworkType, OperationType, ProvenanceSource, TrustLevel
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.core.provenance import ProvenanceRecord
from aegis.engines.enforcement.trusted_authority import (
    AuthorizationGrantDecision,
    TrustedAuthorizationContext,
)
from aegis.engines.policy.evaluator import DeterministicPolicyEvaluator
from aegis.engines.policy.parser import load_policy_file
from aegis.execution.sandbox import MockSandbox
from aegis.execution.tool_registry import ToolRegistry
from aegis.execution.verification import ExecutionVerifier
from aegis.gateway.dispatcher import ActionDispatcher
from aegis.gateway.interceptor import CanonicalActionGateway

_DRAWERRR_POLICY = Path(__file__).resolve().parents[2] / "benchmarks" / "drawerrr" / "benchmark_policy.yaml"


def _make_gateway(tmp_path: Path, verifier: RemoteContextVerifier) -> tuple[CanonicalActionGateway, list[str]]:
    called: list[str] = []
    sandbox = MockSandbox(tmp_path / "sb")
    reg = ToolRegistry(sandbox)

    def _stub(auth: AuthorizedAction, _sb: MockSandbox) -> dict:
        called.append(auth.approved_tool_name)
        return {"ok": True}

    reg.register("email_send", _stub)
    reg.seal()
    auth = LocalPrincipalAuthenticator()
    auth.register_principal("u1", role="drawerrr_agent", token="tok-1")
    pol = DeterministicPolicyEvaluator(load_policy_file(_DRAWERRR_POLICY), known_tools=reg.known_tools())
    gw = CanonicalActionGateway(
        pol,
        ActionDispatcher(reg, ExecutionVerifier()),
        authenticator=auth,
        require_task_goal=True,
        authority=verifier,
    )
    return gw, called


def _send_env(recipient: str = "alice@example.test", *, session_id: str = "s1") -> ActionEnvelope:
    return ActionEnvelope(
        trace_id="tr-m31",
        session_id=session_id,
        agent_id="a1",
        principal_id="u1",
        principal_role="drawerrr_agent",
        auth_token="tok-1",
        framework=FrameworkType.CUSTOM,
        tool_name="email_send",
        operation=OperationType.SEND,
        resource=recipient,
        arguments={"to": recipient},
        provenance=ProvenanceRecord(source=ProvenanceSource.USER_INPUT, trust_level=TrustLevel.TRUSTED),
    )


def _send_decision(*, issuer_id: str = "iss-1", single_use: bool = False, goal_id: str | None = None, ttl: int = 60) -> AuthorizationGrantDecision:
    return AuthorizationGrantDecision(
        approved=True,
        issuer_id=issuer_id,
        policy_id="p-m31",
        rationale="M3.1 test grant",
        principal_id="u1",
        session_id="s1",
        goal_description="Send to alice@example.test",
        allowed_operations=(OperationType.SEND,),
        allowed_tools=("email_send",),
        allowed_recipients=("alice@example.test",),
        ttl_seconds=ttl,
        single_use=single_use,
        goal_id=goal_id,
    )


def _spawn_authority_subprocess(
    tmp_path: Path,
    *,
    db_path: Path,
    key_hex: str,
    issuer_ipc: str,
    verifier_ipc: str,
    tag: str,
) -> tuple[subprocess.Popen[str], dict]:
    ready_file = tmp_path / f"ready_{tag}.json"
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
            str(ready_file),
            "--issuer-id",
            "iss-1",
            "--issuer-ops",
            "read,write,send,execute",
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
        if ready_file.exists() and ready_file.stat().st_size > 0:
            return proc, json.loads(ready_file.read_text(encoding="utf-8"))
        if proc.poll() is not None:
            raise RuntimeError(f"Authority subprocess exited early: {proc.stderr.read() if proc.stderr else ''}")
        time.sleep(0.05)
    proc.terminate()
    raise TimeoutError("Authority subprocess did not write ready file")


class TestM31OutOfProcessAuthority:
    def test_valid_forged_tampered_expired_revoked_and_gateway_isolation(self, tmp_path: Path) -> None:
        db = tmp_path / "revocation.db"
        state = PersistentAuthorityState(db_path=db, signing_key=secrets.token_bytes(32))
        cred = state.register_issuer("iss-1", allowed_operations=[OperationType.SEND], can_revoke_any=True)
        limited_cred = state.register_issuer("iss-limited", allowed_operations=[OperationType.SEND], can_revoke_any=False)
        srv = AuthorityServiceServer(state)
        srv.start()
        try:
            host, port = srv.address
            issuer = RemoteIssuerClient(
                host, port,
                issuer_ipc_token=state.issuer_ipc_token,
                issuer_id="iss-1",
                issuer_token=cred._token,
            )
            verifier = RemoteContextVerifier(host, port, verifier_ipc_token=state.verifier_ipc_token)
            # 11 & 12: Gateway verifier holds NO signing key or issuance methods
            assert not hasattr(verifier, "_signing_key")
            assert not hasattr(verifier, "issue_from_decision")
            assert not hasattr(verifier, "revoke_context")

            gw, called = _make_gateway(tmp_path, verifier)

            # 1: Valid context succeeds
            ctx = issuer.issue_from_decision(_send_decision())
            res = gw.process_action(_send_env(), trusted_context=ctx)
            assert res.verified is True
            assert called == ["email_send"]

            # 2: Forged context rejected
            now = datetime.now(UTC)
            forged = TrustedAuthorizationContext(
                principal_id="u1", session_id="s1", goal_description="forged",
                allowed_operations=(OperationType.SEND,), allowed_tools=("email_send",),
                allowed_recipients=("alice@example.test",),
                issued_at=now, expires_at=now + timedelta(minutes=5),
                signature="a" * 64,
            )
            with pytest.raises(AuthorizationDeniedError):
                gw.process_action(_send_env(), trusted_context=forged)

            # 3: Tampered context rejected
            tampered = ctx.model_copy(update={"allowed_recipients": ("evil@attacker.test",)})
            with pytest.raises(AuthorizationDeniedError):
                gw.process_action(_send_env("evil@attacker.test"), trusted_context=tampered)

            # 4: Expired context rejected
            short_ctx = issuer.issue_from_decision(_send_decision(ttl=1))
            time.sleep(1.1)
            with pytest.raises(AuthorizationDeniedError, match="expired"):
                gw.process_action(_send_env(), trusted_context=short_ctx)

            # 5: Revoked context rejected
            rev_ctx = issuer.issue_from_decision(_send_decision())
            issuer.revoke_context(rev_ctx.context_id)
            with pytest.raises(AuthorizationDeniedError, match="revoked"):
                gw.process_action(_send_env(), trusted_context=rev_ctx)

            # 6: Revoked goal rejected
            goal_ctx = issuer.issue_from_decision(_send_decision(goal_id="goal-99"))
            issuer.revoke_goal("goal-99")
            with pytest.raises(AuthorizationDeniedError, match="revoked"):
                gw.process_action(_send_env(), trusted_context=goal_ctx)

            # 7: Replayed single-use context rejected
            once = issuer.issue_from_decision(_send_decision(single_use=True))
            gw.process_action(_send_env(), trusted_context=once)
            with pytest.raises(AuthorizationDeniedError, match="replay"):
                gw.process_action(_send_env(), trusted_context=once)

            # 14 & 15: Invalid IPC requests & unauthorized issuer rejected
            bad_tok_issuer = RemoteIssuerClient(
                host, port,
                issuer_ipc_token=state.verifier_ipc_token,  # verifier token MUST NOT issue
                issuer_id="iss-1",
                issuer_token=cred._token,
            )
            with pytest.raises(AuthorizationDeniedError, match="requires issuer IPC token"):
                bad_tok_issuer.issue_from_decision(_send_decision())

            with socket.create_connection((host, port), timeout=2.0) as s:
                s.sendall(b'{"version":"999","op":"health","ipc_token":"x"}\n')
                raw = s.recv(1024).decode("utf-8")
            assert "Unsupported protocol version" in raw

            bad_issuer = RemoteIssuerClient(
                host, port,
                issuer_ipc_token=state.issuer_ipc_token,
                issuer_id="iss-1",
                issuer_token="wrong-token",
            )
            with pytest.raises(AuthorizationDeniedError):
                bad_issuer.issue_from_decision(_send_decision())

            # Finding 1: Attempts to request non-consuming verification are REJECTED
            with socket.create_connection((host, port), timeout=2.0) as s:
                req = json.dumps({
                    "version": PROTOCOL_VERSION,
                    "op": "verify",
                    "ipc_token": state.verifier_ipc_token,
                    "context": once.model_dump(mode="json"),
                    "principal_id": "u1",
                    "session_id": "s1",
                    "consume_if_single_use": False,
                }) + "\n"
                s.sendall(req.encode("utf-8"))
                raw_nc = s.recv(2048).decode("utf-8")
            assert "Non-consuming verification is not permitted" in raw_nc

            # Finding 2: Restricted issuer (can_revoke_any=False) CANNOT revoke contexts or goals
            limited_issuer = RemoteIssuerClient(
                host, port,
                issuer_ipc_token=state.issuer_ipc_token,
                issuer_id="iss-limited",
                issuer_token=limited_cred._token,
            )
            with pytest.raises(AuthorizationDeniedError, match="not authorized to revoke"):
                limited_issuer.revoke_context(ctx.context_id)
            with pytest.raises(AuthorizationDeniedError, match="not authorized to revoke"):
                limited_issuer.revoke_goal("goal-99")
            # Invalid issuer credential on revoke is also rejected
            with pytest.raises(AuthorizationDeniedError, match="Invalid credential token"):
                bad_issuer.revoke_context(ctx.context_id)

            # Iteration 3: Issuer IPC token CANNOT invoke verify (strict role separation)
            issuer_as_verifier = RemoteContextVerifier(
                host, port, verifier_ipc_token=state.issuer_ipc_token
            )
            with pytest.raises(AuthorizationDeniedError, match="requires verifier IPC token"):
                issuer_as_verifier.verify_context(ctx, principal_id="u1", session_id="s1")

            # Identical issuer and verifier IPC tokens are rejected at init
            with pytest.raises(ValueError, match="must be distinct"):
                PersistentAuthorityState(
                    db_path=tmp_path / "same_tok.db",
                    issuer_ipc_token="same-token-value",
                    verifier_ipc_token="same-token-value",
                )
        finally:
            srv.stop()

        # 13: Issuer downtime fails closed
        with pytest.raises(AuthorizationDeniedError, match="unavailable"):
            verifier.verify_context(ctx, principal_id="u1", session_id="s1")

    def test_restart_persistence_and_multiprocess_subprocess(self, tmp_path: Path) -> None:
        db = tmp_path / "restart.db"
        key_hex = secrets.token_hex(32)
        issuer_ipc = secrets.token_hex(24)
        verifier_ipc = secrets.token_hex(24)

        p1, info1 = _spawn_authority_subprocess(
            tmp_path, db_path=db, key_hex=key_hex, issuer_ipc=issuer_ipc, verifier_ipc=verifier_ipc, tag="p1"
        )
        try:
            iss1 = RemoteIssuerClient(
                info1["host"], info1["port"],
                issuer_ipc_token=issuer_ipc, issuer_id="iss-1", issuer_token=info1["issuer_token"],
            )
            ver1 = RemoteContextVerifier(info1["host"], info1["port"], verifier_ipc_token=verifier_ipc)
            once = iss1.issue_from_decision(_send_decision(single_use=True))
            rev = iss1.issue_from_decision(_send_decision())
            ver1.verify_context(once, principal_id="u1", session_id="s1")
            iss1.revoke_context(rev.context_id)
        finally:
            p1.terminate()
            p1.wait(timeout=5)

        # Restart new OS process against same DB & key
        p2, info2 = _spawn_authority_subprocess(
            tmp_path, db_path=db, key_hex=key_hex, issuer_ipc=issuer_ipc, verifier_ipc=verifier_ipc, tag="p2"
        )
        try:
            ver2 = RemoteContextVerifier(info2["host"], info2["port"], verifier_ipc_token=verifier_ipc)
            # 8: Replay remains rejected after authority restart
            with pytest.raises(AuthorizationDeniedError, match="replay"):
                ver2.verify_context(once, principal_id="u1", session_id="s1")
            # 9: Revocation survives authority restart
            with pytest.raises(AuthorizationDeniedError, match="revoked"):
                ver2.verify_context(rev, principal_id="u1", session_id="s1")
        finally:
            p2.terminate()
            p2.wait(timeout=5)

    def test_concurrent_workers_cannot_double_consume_single_use_context(self, tmp_path: Path) -> None:
        db = tmp_path / "conc.db"
        state = PersistentAuthorityState(db_path=db, signing_key=secrets.token_bytes(32))
        cred = state.register_issuer("iss-1", allowed_operations=[OperationType.SEND])
        srv = AuthorityServiceServer(state)
        srv.start()
        try:
            host, port = srv.address
            issuer = RemoteIssuerClient(
                host, port, issuer_ipc_token=state.issuer_ipc_token, issuer_id="iss-1", issuer_token=cred._token
            )
            once = issuer.issue_from_decision(_send_decision(single_use=True))

            def _attempt(_i: int) -> bool:
                v = RemoteContextVerifier(host, port, verifier_ipc_token=state.verifier_ipc_token)
                try:
                    v.verify_context(once, principal_id="u1", session_id="s1")
                    return True
                except AuthorizationDeniedError:
                    return False

            # 10 & 17: 8 concurrent workers attempt consumption — EXACTLY 1 succeeds
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(_attempt, range(8)))
            assert results.count(True) == 1
            assert results.count(False) == 7
        finally:
            srv.stop()

    def test_corrupt_database_fails_closed(self, tmp_path: Path) -> None:
        bad_db = tmp_path / "corrupt.db"
        bad_db.write_bytes(b"NOT A VALID SQLITE DATABASE" * 10)
        # 16: Corrupt DB fails closed
        with pytest.raises(AuthorizationDeniedError):
            SQLiteRevocationStore(bad_db)

    def test_concurrent_revocation_and_consumption_is_safe(self, tmp_path: Path) -> None:
        db = tmp_path / "race.db"
        store = SQLiteRevocationStore(db)
        cid = "ctx-race-1"

        def _consume(_: int) -> bool:
            try:
                store.check_and_consume(context_id=cid, goal_id="g1", single_use=True)
                return True
            except AuthorizationDeniedError:
                return False

        def _revoke(_: int) -> None:
            store.revoke_context(cid)

        with ThreadPoolExecutor(max_workers=6) as pool:
            f_rev = [pool.submit(_revoke, i) for i in range(2)]
            f_con = [pool.submit(_consume, i) for i in range(4)]
            for f in f_rev:
                f.result()
            outcomes = [f.result() for f in f_con]
        # At most ONE consumption can ever succeed
        assert outcomes.count(True) <= 1
