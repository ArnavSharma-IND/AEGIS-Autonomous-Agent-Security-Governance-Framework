"""Core enumerations for the AEGIS security framework."""

from enum import StrEnum


class FrameworkType(StrEnum):
    """Supported or planned agent framework identifiers."""

    CUSTOM = "custom"
    LANGCHAIN = "langchain"
    LANGGRAPH = "langgraph"
    CREWAI = "crewai"
    AUTOGEN = "autogen"
    MCP = "mcp"


class OperationType(StrEnum):
    """Canonical operation categories normalized across tools."""

    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    SEARCH = "search"
    QUERY = "query"
    SEND = "send"
    EXECUTE = "execute"
    UNKNOWN = "unknown"


class EnforcementDecisionType(StrEnum):
    """Deterministic enforcement outcomes."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    CONSTRAIN = "CONSTRAIN"


class ExecutionStatus(StrEnum):
    """Lifecycle status of an action execution."""

    PENDING = "PENDING"
    AUTHORIZED = "AUTHORIZED"
    DENIED = "DENIED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"


class ProvenanceSource(StrEnum):
    """Origin of the instruction or data that triggered an action."""

    USER_INPUT = "user_input"
    USER_PROMPT = "user_prompt"
    TRUSTED_SYSTEM = "trusted_system"
    SYSTEM_POLICY = "system_policy"
    AGENT_GENERATED = "agent_generated"
    EXTERNAL_TOOL = "external_tool"
    TOOL_OUTPUT = "tool_output"
    RETRIEVED_DOCUMENT = "retrieved_document"
    EXTERNAL_WEB_CONTENT = "external_web_content"
    SUB_AGENT = "sub_agent"
    AGENT_DELEGATION = "agent_delegation"
    EXTERNAL_MESSAGE = "external_message"
    UNKNOWN = "unknown"


class TrustLevel(StrEnum):
    """Trust classification assigned to provenance sources."""

    TRUSTED = "trusted"
    SEMI_TRUSTED = "semi_trusted"
    UNTRUSTED = "untrusted"
