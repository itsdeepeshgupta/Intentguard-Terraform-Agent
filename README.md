# IntentGuard

Deterministic intent-effect verification for LLM agents that turn IT service requests into Terraform changes.
No LLM calls, no reading of ticket free text. See `docs/PLAN_ticket_source.md` for the current plan.

Setup (Python 3.11+):

    python -m venv .venv
    .venv\Scripts\activate
    pip install -e .[dev]
    copy .env.example .env      # then fill in; never commit .env
    pytest
