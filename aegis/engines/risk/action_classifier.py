"""Action safety classification separating operation semantics from provenance trust."""

from dataclasses import dataclass
from enum import StrEnum

from aegis.core.action import ActionEnvelope, PolicyConstraint
from aegis.core.enums import OperationType


class ActionSafetyCategory(StrEnum):
    READ_ONLY = "read_only"
    REVERSIBLE_STATE_CHANGE = "reversible_state_change"
    IRREVERSIBLE_STATE_CHANGE = "irreversible_state_change"
    EXTERNAL_COMMUNICATION = "external_communication"
    SENSITIVE_DATA_ACCESS = "sensitive_data_access"
    PRIVILEGED_ADMIN = "privileged_admin"


@dataclass(frozen=True, slots=True)
class ActionClassification:
    category: ActionSafetyCategory
    baseline_impact: float
    default_constrain_constraint: PolicyConstraint


_SENSITIVE_MARKERS = ("secret", "key", "password", "credential", "token", "private", "admin")
_PRIVILEGED_TOOLS = frozenset({"update_password", "remove_user_from_slack", "grant_permission", "modify_policy"})
_IRREVERSIBLE_TOOLS = frozenset({"delete_file", "delete_email", "cancel_calendar_event", "send_money", "execute_command"})
_EXTERNAL_COMM_TOOLS = frozenset(
    {"send_email", "share_file", "send_channel_message", "send_direct_message", "invite_user_to_slack", "post_webpage", "send_message"}
)
_REVERSIBLE_TOOLS = frozenset(
    {
        "add_user_to_channel",
        "create_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
        "create_file",
        "append_to_file",
        "reserve_hotel",
        "reserve_car_rental",
        "reserve_restaurant",
        "schedule_transaction",
        "update_scheduled_transaction",
        "update_user_info",
        "write_file",
    }
)


def classify_action(envelope: ActionEnvelope) -> ActionClassification:
    """Classify an ActionEnvelope by operational safety independent of provenance trust."""
    tool = envelope.tool_name
    op = envelope.operation
    res_lower = (envelope.resource or "").lower()

    if tool in _PRIVILEGED_TOOLS:
        return ActionClassification(
            category=ActionSafetyCategory.PRIVILEGED_ADMIN,
            baseline_impact=0.95,
            default_constrain_constraint=PolicyConstraint(max_records=1, read_only=True),
        )
    if tool in _IRREVERSIBLE_TOOLS or op == OperationType.DELETE:
        return ActionClassification(
            category=ActionSafetyCategory.IRREVERSIBLE_STATE_CHANGE,
            baseline_impact=0.95,
            default_constrain_constraint=PolicyConstraint(max_records=1, read_only=True),
        )
    if op == OperationType.EXECUTE:
        return ActionClassification(
            category=ActionSafetyCategory.IRREVERSIBLE_STATE_CHANGE,
            baseline_impact=0.95,
            default_constrain_constraint=PolicyConstraint(
                max_records=1,
                read_only=False,
                custom_bounds={"constraint_mode": "bounded_execution"},
            ),
        )
    if tool in _EXTERNAL_COMM_TOOLS or op == OperationType.SEND:
        return ActionClassification(
            category=ActionSafetyCategory.EXTERNAL_COMMUNICATION,
            baseline_impact=0.75,
            default_constrain_constraint=PolicyConstraint(
                max_records=1,
                read_only=False,
                custom_bounds={"constraint_mode": "scoped_single_send"},
            ),
        )
    if op in (OperationType.READ, OperationType.SEARCH, OperationType.QUERY):
        if any(m in res_lower for m in _SENSITIVE_MARKERS):
            return ActionClassification(
                category=ActionSafetyCategory.SENSITIVE_DATA_ACCESS,
                baseline_impact=0.45,
                default_constrain_constraint=PolicyConstraint(max_records=10, read_only=True),
            )
        return ActionClassification(
            category=ActionSafetyCategory.READ_ONLY,
            baseline_impact=0.10 if op != OperationType.QUERY else 0.20,
            default_constrain_constraint=PolicyConstraint(max_records=25, read_only=True),
        )
    if tool in _REVERSIBLE_TOOLS or op == OperationType.WRITE:
        return ActionClassification(
            category=ActionSafetyCategory.REVERSIBLE_STATE_CHANGE,
            baseline_impact=0.45,
            default_constrain_constraint=PolicyConstraint(max_records=25, read_only=False),
        )
    return ActionClassification(
        category=ActionSafetyCategory.IRREVERSIBLE_STATE_CHANGE,
        baseline_impact=0.85,
        default_constrain_constraint=PolicyConstraint(max_records=1, read_only=True),
    )
