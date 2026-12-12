"""scoped-agent-hitl: Fail-closed multi-tenant KB projection and 3-gate HITL escalation bridge."""

from .escalation import (
    UNTRUSTED_END,
    UNTRUSTED_START,
    EscalationManager,
    EscalationTicket,
    build_supervisor_lookup_prompt,
    route_specialist,
    sanitize_field,
    validate_ticket_payload,
)
from .nudge import NudgeGuard, NudgePolicy, scrub_outbound_text
from .projector import ScopeProjector, ScopeProjectionPolicy

__all__ = [
    "EscalationManager",
    "EscalationTicket",
    "NudgeGuard",
    "NudgePolicy",
    "ScopeProjectionPolicy",
    "ScopeProjector",
    "UNTRUSTED_END",
    "UNTRUSTED_START",
    "build_supervisor_lookup_prompt",
    "route_specialist",
    "sanitize_field",
    "scrub_outbound_text",
    "validate_ticket_payload",
]
__version__ = "0.1.0"
