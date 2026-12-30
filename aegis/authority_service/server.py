"""Out-of-process authenticated loopback IPC server for AEGIS TrustedAuthorizationAuthority."""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import socketserver
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.authority_service.storage.revocation_store import SQLiteRevocationStore
from aegis.core.enums import OperationType
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.engines.enforcement.trusted_authority import (
    AuthorizationGrantDecision,
    TrustedAuthorizationAuthority,
    TrustedAuthorizationContext,
    TrustedIssuerCredential,
)

PROTOCOL_VERSION = "1"
MAX_REQUEST_BYTES = 65536


class PersistentAuthorityState:
    """Wraps TrustedAuthorizationAuthority with persistent SQLite revocation/replay state."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        signing_key: bytes | None = None,
        issuer_ipc_token: str | None = None,
        verifier_ipc_token: str | None = None,
    ) -> None:
        self._store = SQLiteRevocationStore(db_path)
        self._authority = TrustedAuthorizationAuthority(signing_key=signing_key)
        self._issuer_ipc_token = issuer_ipc_token or secrets.token_hex(32)
        self._verifier_ipc_token = verifier_ipc_token or secrets.token_hex(32)
        if hmac.compare_digest(self._issuer_ipc_token, self._verifier_ipc_token):
            raise ValueError("issuer_ipc_token and verifier_ipc_token must be distinct")
        self._issuer_creds: dict[str, tuple[TrustedIssuerCredential, bool]] = {}
        self._lock = threading.Lock()

    @property
    def store(self) -> SQLiteRevocationStore:
        return self._store

    @property
    def issuer_ipc_token(self) -> str:
        return self._issuer_ipc_token

    @property
    def verifier_ipc_token(self) -> str:
        return self._verifier_ipc_token

    def register_issuer(
        self,
        issuer_id: str,
        *,
        allowed_operations: list[OperationType] | tuple[OperationType, ...] | frozenset[OperationType],
        can_revoke_any: bool = False,
    ) -> TrustedIssuerCredential:
        cred = self._authority.register_issuer(issuer_id, allowed_operations=allowed_operations)
        with self._lock:
            self._issuer_creds[issuer_id] = (cred, bool(can_revoke_any))
        return cred

    def _authenticate_issuer(self, req: dict[str, Any]) -> tuple[TrustedIssuerCredential, bool]:
        issuer_id = req.get("issuer_id")
        issuer_tok = req.get("issuer_token")
        if not isinstance(issuer_id, str) or not isinstance(issuer_tok, str) or not issuer_tok:
            raise AuthorizationDeniedError(
                "Missing issuer credentials",
                policy_id="system:trusted_issuer",
                reason="issuer_id and issuer_token are required",
            )
        with self._lock:
            entry = self._issuer_creds.get(issuer_id)
        if entry is None:
            raise AuthorizationDeniedError(
                f"Unknown issuer '{issuer_id}'",
                policy_id="system:trusted_issuer",
                reason="Issuer not registered",
            )
        cred, can_revoke_any = entry
        if not hmac.compare_digest(issuer_tok, cred._token):
            raise AuthorizationDeniedError(
                f"Invalid credential token for issuer '{issuer_id}'",
                policy_id="system:trusted_issuer",
                reason="Issuer credential verification failed",
            )
        return cred, can_revoke_any

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(req, dict):
            return {"ok": False, "error": "Request must be a JSON object"}
        if str(req.get("version", "")) != PROTOCOL_VERSION:
            return {"ok": False, "error": f"Unsupported protocol version: {req.get('version')!r}"}

        op = req.get("op")
        ipc_tok = req.get("ipc_token")
        if not isinstance(ipc_tok, str) or not ipc_tok:
            return {"ok": False, "error": "Missing IPC authentication token"}

        is_issuer_tok = hmac.compare_digest(ipc_tok, self._issuer_ipc_token)
        is_verifier_tok = hmac.compare_digest(ipc_tok, self._verifier_ipc_token)
        if not (is_issuer_tok or is_verifier_tok):
            return {"ok": False, "error": "Invalid IPC authentication token"}

        try:
            if op == "verify":
                # Iteration 3: Strict IPC role separation — verify requires verifier IPC token.
                if not is_verifier_tok:
                    return {
                        "ok": False,
                        "error": "Operation 'verify' requires verifier IPC token",
                        "policy_id": "system:authority_ipc",
                        "denied": True,
                    }
                # Finding 1: Mandatory single-use consumption on normal verification.
                if "consume_if_single_use" in req and req.get("consume_if_single_use") is not True:
                    return {
                        "ok": False,
                        "error": "Non-consuming verification is not permitted on 'verify'",
                        "policy_id": "system:trusted_authority",
                        "denied": True,
                    }
                ctx_raw = req.get("context")
                principal_id = req.get("principal_id")
                session_id = req.get("session_id")
                if not isinstance(ctx_raw, dict) or not isinstance(principal_id, str) or not isinstance(session_id, str):
                    return {"ok": False, "error": "Malformed verify request"}
                ctx = TrustedAuthorizationContext.model_validate(ctx_raw)
                # Verify signature, principal, session, expiry WITHOUT mutating in-memory replay set
                self._authority.verify_context(
                    ctx,
                    principal_id=principal_id,
                    session_id=session_id,
                    consume_if_single_use=False,
                )
                # Atomically enforce persistent revocation & mandatory single-use consumption in SQLite WAL
                self._store.check_and_consume(
                    context_id=ctx.context_id,
                    goal_id=ctx.goal_id,
                    single_use=ctx.single_use,
                    consume=True,
                )
                return {"ok": True, "context": ctx.model_dump(mode="json")}

            if op in ("issue", "revoke", "revoke_goal"):
                if not is_issuer_tok:
                    return {"ok": False, "error": f"Operation '{op}' requires issuer IPC token"}

            if op == "issue":
                cred, _can_revoke = self._authenticate_issuer(req)
                decision_raw = req.get("decision")
                if not isinstance(decision_raw, dict):
                    return {"ok": False, "error": "Malformed issue request"}
                decision = AuthorizationGrantDecision.model_validate(decision_raw)
                signed = self._authority.issue_from_decision(cred, decision)
                return {"ok": True, "context": signed.model_dump(mode="json")}

            if op == "revoke":
                # Finding 2: Require authenticated issuer credential with explicit revocation privilege.
                cred, can_revoke_any = self._authenticate_issuer(req)
                if not can_revoke_any:
                    raise AuthorizationDeniedError(
                        f"Issuer '{cred.issuer_id}' is not authorized to revoke contexts",
                        policy_id="system:trusted_issuer",
                        reason="Missing revocation privilege (can_revoke_any=False)",
                    )
                context_id = req.get("context_id")
                if not isinstance(context_id, str) or not context_id.strip():
                    return {"ok": False, "error": "Missing context_id"}
                self._store.revoke_context(context_id)
                self._authority.revoke(context_id)
                return {"ok": True}

            if op == "revoke_goal":
                cred, can_revoke_any = self._authenticate_issuer(req)
                if not can_revoke_any:
                    raise AuthorizationDeniedError(
                        f"Issuer '{cred.issuer_id}' is not authorized to revoke goals",
                        policy_id="system:trusted_issuer",
                        reason="Missing revocation privilege (can_revoke_any=False)",
                    )
                goal_id = req.get("goal_id")
                if not isinstance(goal_id, str) or not goal_id.strip():
                    return {"ok": False, "error": "Missing goal_id"}
                self._store.revoke_goal(goal_id)
                self._authority.revoke_goal(goal_id)
                return {"ok": True}

            if op == "health":
                return {"ok": True, "protocol": PROTOCOL_VERSION, "time": datetime.now(UTC).isoformat()}

            return {"ok": False, "error": f"Unknown IPC operation: {op!r}"}
        except AuthorizationDeniedError as exc:
            return {"ok": False, "error": str(exc), "policy_id": exc.policy_id, "denied": True}
        except Exception as exc:
            return {"ok": False, "error": f"Invalid request or authority error: {exc}"}


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], state: PersistentAuthorityState) -> None:
        self.state = state
        super().__init__(server_address, _RequestHandler)


class _RequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        line = self.rfile.readline(MAX_REQUEST_BYTES + 1)
        if not line:
            return
        if len(line) > MAX_REQUEST_BYTES:
            resp = {"ok": False, "error": "Request exceeds MAX_REQUEST_BYTES"}
        else:
            try:
                req = json.loads(line.decode("utf-8"))
                resp = self.server.state.handle_request(req)  # type: ignore[attr-defined]
            except Exception as exc:
                resp = {"ok": False, "error": f"Malformed JSON request: {exc}"}
        self.wfile.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
        self.wfile.flush()


class AuthorityServiceServer:
    """Loopback-only threaded TCP IPC server running PersistentAuthorityState."""

    def __init__(
        self,
        state: PersistentAuthorityState,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("AuthorityServiceServer must bind to loopback only")
        self._server = _ThreadedTCPServer((host, port), state)
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def serve_forever(self) -> None:
        self._server.serve_forever()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


def main() -> int:
    parser = argparse.ArgumentParser(description="AEGIS Out-of-Process Authority Service")
    parser.add_argument("--db-path", required=True, help="SQLite revocation store path")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--ready-file", default=None, help="Optional JSON file to write bound host/port")
    parser.add_argument("--issuer-id", default=None, help="Optional issuer ID to register at startup")
    parser.add_argument("--issuer-ops", default="read,write,send,execute", help="Comma-separated ops for --issuer-id")
    parser.add_argument("--issuer-can-revoke-any", action="store_true", help="Grant explicit admin revocation privilege to --issuer-id")
    parser.add_argument(
        "--write-issuer-token-to-ready-file",
        action="store_true",
        help="Explicitly include issuer_token in --ready-file (avoid in production; Windows NTFS ACLs required)",
    )
    args = parser.parse_args()

    key_hex = os.environ.get("AEGIS_AUTHORITY_SIGNING_KEY_HEX", "").strip()
    signing_key = bytes.fromhex(key_hex) if key_hex else None
    issuer_ipc = os.environ.get("AEGIS_AUTHORITY_ISSUER_IPC_TOKEN", "").strip() or None
    verifier_ipc = os.environ.get("AEGIS_AUTHORITY_VERIFIER_IPC_TOKEN", "").strip() or None

    state = PersistentAuthorityState(
        db_path=args.db_path,
        signing_key=signing_key,
        issuer_ipc_token=issuer_ipc,
        verifier_ipc_token=verifier_ipc,
    )
    if args.issuer_id:
        ops = [OperationType(o.strip()) for o in args.issuer_ops.split(",") if o.strip()]
        cred = state.register_issuer(
            args.issuer_id,
            allowed_operations=ops,
            can_revoke_any=bool(args.issuer_can_revoke_any),
        )
        issuer_token_out = cred._token if args.write_issuer_token_to_ready_file else None
    else:
        issuer_token_out = None

    srv = AuthorityServiceServer(state, host=args.host, port=args.port)
    host, port = srv.address
    if args.ready_file:
        ready_path = Path(args.ready_file)
        ready_payload: dict[str, Any] = {
            "host": host,
            "port": port,
            "issuer_id": args.issuer_id,
        }
        if issuer_token_out is not None:
            ready_payload["issuer_token"] = issuer_token_out
        ready_path.write_text(json.dumps(ready_payload), encoding="utf-8")
        try:
            # Effective on POSIX; Windows requires explicit NTFS ACL configuration.
            os.chmod(ready_path, 0o600)
        except OSError:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
