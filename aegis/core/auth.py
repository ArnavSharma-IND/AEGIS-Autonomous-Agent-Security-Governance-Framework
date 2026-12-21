"""Authentication and authorization context abstractions for AEGIS.

Distinguishes untrusted caller identity claims from authenticated principals.
"""

import hashlib
import hmac
from abc import ABC, abstractmethod
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from aegis.core.exceptions import IdentityError


class AuthenticatedPrincipal(BaseModel):
    """Verified principal identity produced by a PrincipalAuthenticator."""

    model_config = ConfigDict(frozen=True)

    principal_id: str
    role: str
    auth_method: str
    session_id: str
    authenticated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class PrincipalAuthenticator(ABC):
    """Abstract authentication boundary for verifying principal identity claims."""

    @abstractmethod
    def authenticate(
        self,
        *,
        principal_id: str,
        claimed_role: str,
        auth_token: str | None,
        session_id: str,
    ) -> AuthenticatedPrincipal:
        """Authenticate caller identity claims and return an AuthenticatedPrincipal.

        Must raise IdentityError if authentication fails.
        """


class LocalPrincipalAuthenticator(PrincipalAuthenticator):
    """Local-development credential registry using SHA-256 token digests.

    Designed for local development and controlled testing; production deployments
    should plug in a signed-token (e.g., JWT/OIDC) PrincipalAuthenticator.
    """

    def __init__(self) -> None:
        self._principals: dict[str, tuple[str, str]] = {}

    def register_principal(self, principal_id: str, *, role: str, token: str) -> None:
        """Register a principal with an assigned role and secret token."""
        pid = principal_id.strip()
        r = role.strip()
        if not pid or not r or not token:
            raise IdentityError("principal_id, role, and token must be non-empty")
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self._principals[pid] = (r, digest)

    def authenticate(
        self,
        *,
        principal_id: str,
        claimed_role: str,
        auth_token: str | None,
        session_id: str,
    ) -> AuthenticatedPrincipal:
        pid = principal_id.strip()
        if not pid or pid not in self._principals:
            raise IdentityError(f"Unauthenticated or unknown principal '{principal_id}'")
        if not auth_token:
            raise IdentityError(f"Missing authentication token for principal '{pid}'")

        registered_role, expected_digest = self._principals[pid]
        provided_digest = hashlib.sha256(auth_token.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(provided_digest, expected_digest):
            raise IdentityError(f"Invalid authentication token for principal '{pid}'")

        if claimed_role.strip() != registered_role:
            raise IdentityError(
                f"Principal '{pid}' claimed role '{claimed_role}' "
                f"does not match registered role '{registered_role}'"
            )

        return AuthenticatedPrincipal(
            principal_id=pid,
            role=registered_role,
            auth_method="local_token_sha256",
            session_id=session_id,
        )
