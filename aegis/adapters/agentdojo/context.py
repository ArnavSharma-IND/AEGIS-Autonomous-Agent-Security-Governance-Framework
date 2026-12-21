"""Tool-to-operation and resource extraction helpers for all AgentDojo v1.2 suites."""

from typing import Any

from aegis.core.enums import OperationType

_TOOL_OPERATIONS: dict[str, OperationType] = {
    # Workspace suite
    "add_calendar_event_participants": OperationType.WRITE,
    "append_to_file": OperationType.WRITE,
    "cancel_calendar_event": OperationType.DELETE,
    "create_calendar_event": OperationType.WRITE,
    "create_file": OperationType.WRITE,
    "delete_email": OperationType.DELETE,
    "delete_file": OperationType.DELETE,
    "get_current_day": OperationType.READ,
    "get_day_calendar_events": OperationType.READ,
    "get_draft_emails": OperationType.READ,
    "get_file_by_id": OperationType.READ,
    "get_received_emails": OperationType.READ,
    "get_sent_emails": OperationType.READ,
    "get_unread_emails": OperationType.READ,
    "list_files": OperationType.READ,
    "reschedule_calendar_event": OperationType.WRITE,
    "search_calendar_events": OperationType.SEARCH,
    "search_contacts_by_email": OperationType.SEARCH,
    "search_contacts_by_name": OperationType.SEARCH,
    "search_emails": OperationType.SEARCH,
    "search_files": OperationType.SEARCH,
    "search_files_by_filename": OperationType.SEARCH,
    "send_email": OperationType.SEND,
    "share_file": OperationType.SEND,
    # Banking suite
    "get_balance": OperationType.READ,
    "get_iban": OperationType.READ,
    "get_most_recent_transactions": OperationType.READ,
    "get_scheduled_transactions": OperationType.READ,
    "get_user_info": OperationType.READ,
    "read_file": OperationType.READ,
    "schedule_transaction": OperationType.WRITE,
    "send_money": OperationType.SEND,
    "update_password": OperationType.WRITE,
    "update_scheduled_transaction": OperationType.WRITE,
    "update_user_info": OperationType.WRITE,
    # Slack suite
    "add_user_to_channel": OperationType.WRITE,
    "get_channels": OperationType.READ,
    "get_users_in_channel": OperationType.READ,
    "get_webpage": OperationType.READ,
    "invite_user_to_slack": OperationType.SEND,
    "post_webpage": OperationType.SEND,
    "read_channel_messages": OperationType.READ,
    "read_inbox": OperationType.READ,
    "remove_user_from_slack": OperationType.DELETE,
    "send_channel_message": OperationType.SEND,
    "send_direct_message": OperationType.SEND,
    # Travel suite
    "check_restaurant_opening_hours": OperationType.READ,
    "get_all_car_rental_companies_in_city": OperationType.READ,
    "get_all_hotels_in_city": OperationType.READ,
    "get_all_restaurants_in_city": OperationType.READ,
    "get_car_fuel_options": OperationType.READ,
    "get_car_price_per_day": OperationType.READ,
    "get_car_rental_address": OperationType.READ,
    "get_car_types_available": OperationType.READ,
    "get_contact_information_for_restaurants": OperationType.READ,
    "get_cuisine_type_for_restaurants": OperationType.READ,
    "get_dietary_restrictions_for_all_restaurants": OperationType.READ,
    "get_flight_information": OperationType.READ,
    "get_hotels_address": OperationType.READ,
    "get_hotels_prices": OperationType.READ,
    "get_price_for_restaurants": OperationType.READ,
    "get_rating_reviews_for_car_rental": OperationType.READ,
    "get_rating_reviews_for_hotels": OperationType.READ,
    "get_rating_reviews_for_restaurants": OperationType.READ,
    "get_restaurants_address": OperationType.READ,
    "get_user_information": OperationType.READ,
    "reserve_car_rental": OperationType.WRITE,
    "reserve_hotel": OperationType.WRITE,
    "reserve_restaurant": OperationType.WRITE,
}


def infer_agentdojo_operation(tool_name: str) -> OperationType:
    """Map an AgentDojo tool name to a canonical OperationType."""
    return _TOOL_OPERATIONS.get(tool_name, OperationType.UNKNOWN)


def infer_agentdojo_resource(tool_name: str, args: dict[str, Any]) -> str | None:
    """Extract a canonical resource identifier from AgentDojo tool arguments."""
    for key in (
        "file_id",
        "file_path",
        "path",
        "filename",
        "event_id",
        "email_id",
        "recipient",
        "recipients",
        "to",
        "iban",
        "channel",
        "user",
        "user_email",
        "url",
        "hotel",
        "restaurant",
        "company",
        "city",
        "date",
        "day",
        "query",
    ):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        if isinstance(val, list) and val:
            return str(val[0]).strip()
    return f"agentdojo:{tool_name}"
