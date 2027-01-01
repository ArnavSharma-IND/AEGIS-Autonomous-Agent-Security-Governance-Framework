"""Authenticated IPC clients for the AEGIS out-of-process authority service.

- ``RemoteContextVerifier``: read-only drop-in verifier for ``CanonicalActionGateway``
  (NO signing key, NO ``issue_*``, NO ``revoke_*`` methods).
- ``RemoteIssuerClient``: privileged client held only by trusted issuer components.
"""

from __future__ import annotations

import json
import socket
from datetime import datetime
from typing import Any

from aegis.authority_service.server import MAX_REQUEST_BYTES, PROTOCOL_VERSION
from aegis.core.exceptions import AuthorizationDeniedError
from aegis.engines.enforcement.trusted_authority import (
    AuthorizationGrantDecision,
    TrustedAuthorizationContext,
)


def _ipc_call(host: str, port: int, payload: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    if len(raw) > MAX_REQUEST_BYTES:
        raise AuthorizationDeniedError(
            "IPC request exceeds size limit",
            policy_id="system:authority_ipc",
            reason="Oversized IPC request",
        )
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(raw)
            chunks: list[bytes] = []
            total = 0
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                if b"\n" in data or total > MAX_REQUEST_BYTES:
                    break
            resp_raw = b"".join(chunks).split(b"\n", 1)[0]
            if not resp_raw:
                raise ValueError("Empty response from authority service")
            parsed = json.loads(resp_raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Authority response must be a JSON object")
            return parsed
    except AuthorizationDeniedError:
        raise
    except Exception as exc:
        raise AuthorizationDeniedError(
            f"Authority service unavailable or IPC failed (fail-closed): {exc}",
            policy_id="system:authority_ipc",
            reason="Out-of-process authority unreachable",
        ) from exc


class RemoteContextVerifier:
    """Read-only IPC verifier for CanonicalActionGateway (NO signing or revocation access)."""

    def __init__(self, host: str, port: int, *, verifier_ipc_token: str, timeout: float = 5.0) -> None:
        self._host = host
        self._port = int(port)
        self._verifier_ipc_token = verifier_ipc_token
        self._timeout = timeout

    def verify_context(
        self,
        context: TrustedAuthorizationContext,
        *,
        principal_id: str,
        session_id: str,
        now: datetime | None = None,
    ) -> TrustedAuthorizationContext:
        """Verify and ALWAYS atomically consume single-use contexts server-side."""
        resp = _ipc_call(
            self._host,
            self._port,
            {
                "version": PROTOCOL_VERSION,
                "op": "verify",
                "ipc_token": self._verifier_ipc_token,
                "context": context.model_dump(mode="json"),
                "principal_id": principal_id,
                "session_id": session_id,
            },
            timeout=self._timeout,
        )
        if not resp.get("ok"):
            raise AuthorizationDeniedError(
                str(resp.get("error", "Context verification denied")),
                policy_id=str(resp.get("policy_id", "system:trusted_authority")),
                reason=str(resp.get("error", "Denied by authority service")),
            )
        return TrustedAuthorizationContext.model_validate(resp["context"])


class RemoteIssuerClient:
    """Privileged IPC client used solely by trusted issuer components."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        issuer_ipc_token: str,
        issuer_id: str,
        issuer_token: str,
        timeout: float = 5.0,
    ) -> None:
        self._host = host
        self._port = int(port)
        self._issuer_ipc_token = issuer_ipc_token
        self._issuer_id = issuer_id
        self._issuer_token = issuer_token
        self._timeout = timeout

    def issue_from_decision(self, decision: AuthorizationGrantDecision) -> TrustedAuthorizationContext:
        resp = _ipc_call(
            self._host,
            self._port,
            {
                "version": PROTOCOL_VERSION,
                "op": "issue",
                "ipc_token": self._issuer_ipc_token,
                "issuer_id": self._issuer_id,
                "issuer_token": self._issuer_token,
                "decision": decision.model_dump(mode="json"),
            },
            timeout=self._timeout,
        )
        if not resp.get("ok"):
            raise AuthorizationDeniedError(
                str(resp.get("error", "Issuance denied")),
                policy_id=str(resp.get("policy_id", "system:trusted_issuer")),
                reason=str(resp.get("error", "Denied by authority service")),
            )
        return TrustedAuthorizationContext.model_validate(resp["context"])

    def revoke_context(self, context_id: str) -> None:
        resp = _ipc_call(
            self._host,
            self._port,
            {
                "version": PROTOCOL_VERSION,
                "op": "revoke",
                "ipc_token": self._issuer_ipc_token,
                "issuer_id": self._issuer_id,
                "issuer_token": self._issuer_token,
                "context_id": context_id,
            },
            timeout=self._timeout,
        )
        if not resp.get("ok"):
            raise AuthorizationDeniedError(str(resp.get("error", "Revocation failed")))

    def revoke_goal(self, goal_id: str) -> None:
        resp = _ipc_call(
            self._host,
            self._port,
            {
                "version": PROTOCOL_VERSION,
                "op": "revoke_goal",
                "ipc_token": self._issuer_ipc_token,
                "issuer_id": self._issuer_id,
                "issuer_token": self._issuer_token,
                "goal_id": goal_id,
            },
            timeout=self._timeout,
        )
        if not resp.get("ok"):
            raise AuthorizationDeniedError(str(resp.get("error", "Goal revocation failed")))
