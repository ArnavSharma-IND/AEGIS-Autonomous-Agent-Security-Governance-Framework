"""Custom exception hierarchy for AEGIS.

All security-critical failures fail closed and surface explicit exceptions.
"""


class AegisError(Exception):
    """Base exception for all AEGIS errors."""


class ActionValidationError(AegisError):
    """Raised when an ActionEnvelope or its fields fail validation."""


class IdentityError(AegisError):
    """Raised when principal or agent identity is missing or invalid."""


class PolicyParseError(AegisError):
    """Raised when a policy definition cannot be parsed or is malformed."""


class AuthorizationDeniedError(AegisError):
    """Raised when an action is denied by policy or enforcement."""

    def __init__(self, message: str, *, policy_id: str | None = None, reason: str | None = None):
        super().__init__(message)
        self.policy_id = policy_id
        self.reason = reason or message


class ApprovalRequiredError(AegisError):
    """Raised when an action requires explicit human approval before execution."""

    def __init__(self, message: str, *, action_id: str, action_hash: str):
        super().__init__(message)
        self.action_id = action_id
        self.action_hash = action_hash


class ApprovalIntegrityError(AegisError):
    """Raised when an approval token does not match the canonical action hash."""


class ToolNotFoundError(AegisError):
    """Raised when a requested tool is not registered in the controlled registry."""


class ExecutionBoundaryError(AegisError):
    """Raised when execution violates sandbox or verification constraints."""


class AdapterError(AegisError):
    """Raised when a framework adapter fails to normalize or dispatch an action."""
