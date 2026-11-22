"""Builds the verifier's ApprovalEvidence from a TicketSource and the binding store.

This is the impure edge (it calls the source, which may use the network). The verifier package itself stays pure
and never sees a Ticket: only the identity, the stored intent text and the metadata are passed on, and the
ticket's free text is neither read nor passed.
"""

from __future__ import annotations

from intentguard.ticket_source import ApprovalState, TicketRef, TicketSource
from intentguard.verifier.approval import ApprovalEvidence
from intentguard.verifier.bindings import BindingStore


def collect_evidence(source: TicketSource, store: BindingStore, ref: TicketRef, *, agent_user_name: str) -> ApprovalEvidence:
    ticket = source.get_ticket(ref)
    approval = source.get_approval(ref)
    binding = store.get(ref.sys_id)
    # Changes count from the earliest known decision, current or bound; before any decision they do not matter.
    times = [r.decided_at for r in approval.approvals if r.state is ApprovalState.APPROVED and r.decided_at is not None]
    if binding is not None:
        times.append(binding.decided_at)
    since = min(times) if times else ticket.created_at
    history = tuple(source.get_changes_since(ref, ticket.created_at))  # the whole history, from creation, metadata only
    cut = since.replace(microsecond=0)  # one-second resolution: the same second as the decision counts as after
    events = tuple(e for e in history if e.at.replace(microsecond=0) >= cut)
    return ApprovalEvidence(
        ticket=ref,
        requested_for=approval.requested_for,
        opened_by=approval.requester,
        requested_for_manager=approval.requested_for_manager,
        approvals=tuple(approval.approvals),
        events=events,
        history=history,
        intent_text=ticket.proposed_intent,
        binding=binding,
        agent_user_name=agent_user_name,
    )
