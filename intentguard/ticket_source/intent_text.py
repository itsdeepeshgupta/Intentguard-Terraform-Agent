"""What propose_intent writes: the canonical JSON of a validated Intent that names this ticket, and nothing else."""

from __future__ import annotations

from intentguard.intent import Intent, canonical_json
from intentguard.ticket_source.base import TicketRef

MAX_INTENT_FIELD = 4000  # the length of u_proposed_intent on the instance (checked by bootstrap --check)

# Approval record states that mean "decided". Anything not in the next set either is not recognised (refuse).
DECIDED_STATES = frozenset({"approved", "rejected"})
OPEN_STATES = frozenset({"requested", "not_required", "cancelled"})


def intent_text_for(ref: TicketRef, intent: Intent) -> str:
    """Validate and serialise. Raises ValueError; messages never echo the intent."""
    if not isinstance(intent, Intent):
        raise ValueError("intent must be an Intent (build it with the schema, not by hand)")
    if intent.ticket != ref.sys_id:
        raise ValueError("the intent names a different ticket")
    text = canonical_json(intent)
    if len(text) > MAX_INTENT_FIELD:
        raise ValueError(f"the canonical intent is longer than u_proposed_intent ({MAX_INTENT_FIELD} characters)")
    return text
