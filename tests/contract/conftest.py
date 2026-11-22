import pytest

from tests.contract.harness import MockHarness
from tests.contract.snow_world import SnowHarness


def _servicenow_harness():
    """The ServiceNow implementation does not exist yet (Session 4). When it does, build its harness here."""
    from intentguard.config import ConfigError, load_settings

    try:
        load_settings(".env")
    except ConfigError:
        pytest.skip("ServiceNow integration: .env is missing or incomplete")
    try:
        from intentguard.ticket_source.servicenow import ServiceNowTickets  # noqa: F401
    except ImportError:
        pytest.skip("ServiceNowTickets is not implemented yet")
    pytest.skip("ServiceNow harness is not written yet")


@pytest.fixture(
    params=[
        pytest.param("mock", id="mock"),
        pytest.param("snow-fake", id="servicenow-fake"),
        pytest.param("servicenow", id="servicenow", marks=pytest.mark.integration),
    ]
)
def harness(request):
    """The same contract tests run against every TicketSource implementation."""
    if request.param == "mock":
        return MockHarness()
    if request.param == "snow-fake":
        if request.node.get_closest_marker("needs_intent_write"):
            pytest.skip("ServiceNowTickets has no write path for u_proposed_intent (by design)")
        return SnowHarness()
    return _servicenow_harness()
