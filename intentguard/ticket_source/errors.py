"""Errors raised by ticket sources."""


class TicketSourceError(Exception):
    """Base class. Messages must never contain credentials or ticket text."""


class TicketNotFoundError(TicketSourceError):
    pass


class InvalidTransitionError(TicketSourceError):
    """set_state was asked for a move that states.can_transition does not allow."""


class IntentAlreadyWrittenError(TicketSourceError):
    """propose_intent refuses: u_proposed_intent is already non-empty, or an approval record exists in any state.
    The intent may be written exactly once, before any approval; any other pattern means the approver may have
    approved a different intent."""


class TransportError(TicketSourceError):
    """The ServiceNow instance could not be reached or kept failing after retries."""
