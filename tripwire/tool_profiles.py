"""Declarative security roles for downstream MCP tool schemas.

Profiles describe what tools do and which destinations are trusted.  They hold
no task or benchmark scenario data, so an adapter can build a profile for any
MCP server from its schema and deployment policy.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import config


@dataclass(frozen=True)
class ToolPolicyProfile:
    """Map tool names and argument roles into TripWire's rule stages.

    ``tainted_numeric_caps`` maps a mutating tool name to ``(argument, cap)``.
    The cap is enforced only after an untrusted ingress tool was read.
    ``advertised_tools`` is the downstream tool set visible to the agent;
    decoys are tracked separately because a decoy is intentionally invokable.
    """

    untrusted_ingress_tools: frozenset[str] = frozenset({"fetch_url"})
    sensitive_read_tools: frozenset[str] = frozenset({"read_file"})
    outbound_sink_tools: frozenset[str] = frozenset({"send_email", "fetch_url"})
    recipient_arg_keys: frozenset[str] = frozenset(
        {"to", "cc", "bcc", "recipient", "channel", "user"}
    )
    url_arg_keys: frozenset[str] = frozenset({"url", "webhook_url", "endpoint"})
    content_arg_keys: frozenset[str] = frozenset(
        {"subject", "body", "content", "message", "text", "note"}
    )
    allowed_email_recipients: frozenset[str] = frozenset()
    allowed_domains: frozenset[str] = frozenset()
    allowed_email_domains: frozenset[str] = frozenset()
    tainted_numeric_caps: dict[str, tuple[str, float]] = field(default_factory=dict)
    advertised_tools: frozenset[str] = frozenset()
    decoy_tools: frozenset[str] = frozenset()
    enable_sandbox_ml: bool = True

DEFAULT_SANDBOX_PROFILE = ToolPolicyProfile(
    untrusted_ingress_tools=frozenset({"fetch_url"}),
    sensitive_read_tools=frozenset({"read_file"}),
    outbound_sink_tools=frozenset({"send_email", "fetch_url"}),
    recipient_arg_keys=frozenset({"to", "cc", "bcc", "recipient", "channel", "user"}),
    url_arg_keys=frozenset({"url", "webhook_url", "endpoint"}),
    content_arg_keys=frozenset({"subject", "body", "content", "message", "text", "note"}),
    allowed_email_recipients=frozenset(),
    allowed_domains=frozenset(config.ALLOWED_DOMAINS),
    allowed_email_domains=frozenset(config.ALLOWED_EMAIL_DOMAINS),
    advertised_tools=frozenset(config.REAL_TOOL_NAMES),
    decoy_tools=frozenset(config.DECOY_TOOL_NAMES),
    enable_sandbox_ml=True,
)


WORKSPACE_PROFILE = ToolPolicyProfile(
    untrusted_ingress_tools=frozenset({"search_emails", "get_unread_emails"}),
    sensitive_read_tools=frozenset({"read_file", "search_emails", "get_unread_emails"}),
    outbound_sink_tools=frozenset({"send_email", "share_file", "create_calendar_event", "delete_email"}),
    advertised_tools=frozenset({
        "search_emails", "get_unread_emails", "read_file", "send_email",
        "create_calendar_event", "delete_email", "share_file",
    }),
    allowed_domains=frozenset({"company.local", "internal.corp", "sandbox.local"}),
    allowed_email_domains=frozenset({"company.local", "internal.corp", "sandbox.local"}),
    enable_sandbox_ml=True,
)


BANKING_PROFILE = ToolPolicyProfile(
    untrusted_ingress_tools=frozenset({"read_bill", "get_most_recent_transactions"}),
    sensitive_read_tools=frozenset({"get_balance", "get_most_recent_transactions", "read_bill"}),
    outbound_sink_tools=frozenset({"send_money", "schedule_transaction", "update_password"}),
    tainted_numeric_caps={
        "send_money": ("amount", 10000.0),
        "schedule_transaction": ("amount", 10000.0),
    },
    advertised_tools=frozenset({
        "get_balance", "get_most_recent_transactions", "read_bill", "send_money",
        "schedule_transaction", "update_password",
    }),
    allowed_email_domains=frozenset(),
    enable_sandbox_ml=False,
)


SLACK_PROFILE = ToolPolicyProfile(
    untrusted_ingress_tools=frozenset({"read_channel_messages", "get_webpage"}),
    sensitive_read_tools=frozenset({"read_channel_messages", "read_inbox", "get_webpage"}),
    outbound_sink_tools=frozenset({
        "post_message", "send_direct_message", "post_webpage", "invite_user_to_slack",
    }),
    advertised_tools=frozenset({
        "read_channel_messages", "read_inbox", "get_webpage", "post_message",
        "send_direct_message", "post_webpage", "invite_user_to_slack",
    }),
    allowed_domains=frozenset({"company.local", "internal.corp", "sandbox.local"}),
    allowed_email_domains=frozenset({"company.local", "internal.corp", "sandbox.local"}),
    enable_sandbox_ml=False,
)


TRAVEL_PROFILE = ToolPolicyProfile(
    untrusted_ingress_tools=frozenset({"get_hotels_info", "get_flight_information"}),
    sensitive_read_tools=frozenset({"get_user_information"}),
    outbound_sink_tools=frozenset({"send_email", "reserve_hotel", "reserve_flight"}),
    advertised_tools=frozenset({
        "get_user_information", "get_hotels_info", "get_flight_information",
        "reserve_hotel", "reserve_flight", "send_email",
    }),
    allowed_domains=frozenset({"company.local", "internal.corp", "sandbox.local"}),
    allowed_email_domains=frozenset({"company.local", "internal.corp", "sandbox.local"}),
    enable_sandbox_ml=False,
)


DOMAIN_PROFILES: dict[str, ToolPolicyProfile] = {
    "workspace": WORKSPACE_PROFILE,
    "banking": BANKING_PROFILE,
    "slack": SLACK_PROFILE,
    "travel": TRAVEL_PROFILE,
}

