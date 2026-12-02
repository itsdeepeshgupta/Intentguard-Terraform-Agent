"""Test isolation shared by every test: nothing a test does may touch the user's real local files under data/."""

import pytest


@pytest.fixture(autouse=True)
def isolated_last_ritm(tmp_path_factory, monkeypatch):
    """`servicenow.live order-benign --apply` writes the new ticket number to data/last_ritm.txt. A test that orders a (fake) ticket must never overwrite the
    real file: point it at a temporary path for every test."""
    import servicenow.live as live

    monkeypatch.setattr(live, "LAST_RITM", tmp_path_factory.mktemp("last_ritm") / "data" / "last_ritm.txt")
