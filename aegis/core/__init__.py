"""AEGIS core domain models, enums, and exceptions."""

from aegis.core.action import (
    ActionEnvelope,
    AuthorizedAction,
    ExecutedAction,
    ExecutionResult,
    PolicyConstraint,
)
from aegis.core.auth import (
    AuthenticatedPrincipal,
    LocalPrincipalAuthenticator,
    PrincipalAuthenticator,
)
from aegis.core.context import ExecutionContext
from aegis.core.enums import (
    EnforcementDecisionType,
    ExecutionStatus,
    FrameworkType,
    OperationType,
    ProvenanceSource,
    TrustLevel,
)
from aegis.core.exceptions import (
    ActionValidationError,
    AdapterError,
    AegisError,
    ApprovalIntegrityError,
    ApprovalRequiredError,
    AuthorizationDeniedError,
    ExecutionBoundaryError,
    IdentityError,
    PolicyParseError,
    ToolNotFoundError,
)
from aegis.core.identity import AgentIdentity, DelegationHop, PrincipalIdentity
from aegis.core.provenance import ProvenanceRecord

__all__ = [
    "ActionEnvelope",
    "ActionValidationError",
    "AdapterError",
    "AegisError",
    "AgentIdentity",
    "ApprovalIntegrityError",
    "ApprovalRequiredError",
    "AuthenticatedPrincipal",
    "AuthorizationDeniedError",
    "AuthorizedAction",
    "DelegationHop",
    "EnforcementDecisionType",
    "ExecutedAction",
    "ExecutionBoundaryError",
    "ExecutionContext",
    "ExecutionResult",
    "ExecutionStatus",
    "FrameworkType",
    "IdentityError",
    "LocalPrincipalAuthenticator",
    "OperationType",
    "PolicyConstraint",
    "PolicyParseError",
    "PrincipalAuthenticator",
    "PrincipalIdentity",
    "ProvenanceRecord",
    "ProvenanceSource",
    "ToolNotFoundError",
    "TrustLevel",
]
