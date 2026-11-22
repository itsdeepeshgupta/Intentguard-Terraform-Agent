"""Errors raised by ticket sources."""


class TicketSourceError(Exception):
    """Base class. Messages must never contain credentials or ticket text."""


class TicketNotFoundError(TicketSourceError):
    pass


class InvalidTransitionError(TicketSourceError):
    """set_state was asked for a move that states.can_transition does not allow."""


class ApprovalAlreadyDecidedError(TicketSourceError):
    """The intent cannot be (re)written: the ticket already has an approved or rejected approval record, and
    changing the intent now would invalidate it."""


class TransportError(TicketSourceError):
    """The ServiceNow instance could not be reached or kept failing after retries."""
