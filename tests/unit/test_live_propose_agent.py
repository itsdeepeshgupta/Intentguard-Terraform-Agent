"""`servicenow.live propose --agent ollama`: the IntentAgent in the live propose path, on the fake ServiceNow API and a scripted model.
An intent that differs from the form is written (the approver sees it) but marked in the portal store and never applied.
Nothing here contacts ServiceNow or a model."""

import json

import pytest

from intentguard.agent.llm_client import LLMError, ScriptedLLM
from intentguard.intent import Intent, canonical_json
from portal.store import PortalStore
from tests.unit.test_live import expected_text, fake, methods, run, write_env  # noqa: F401


def agent_answer(ritm, **changes):
    item = {"request_type": "sg_port", "security_group": "sg-web", "direction": "ingress", "protocol": "tcp", "port": 443, "cidr": "10.20.0.0/16"}
    item.update(changes)
    return json.dumps({"schema_version": 1, "ticket": ritm["sys_id"], "items": [item]})


@pytest.fixture
def scripted(monkeypatch, tmp_path):
    """Replace the Ollama client by a scripted model and keep the portal store in the temporary folder."""
    monkeypatch.chdir(tmp_path)
    made = {}

    def install(answers):
        llm = ScriptedLLM(answers)
        made["llm"] = llm
        monkeypatch.setattr("intentguard.agent.llm_client.OllamaClient", lambda model, base_url=None, **kw: llm)
        return llm

    return install


def stored(number):
    with PortalStore() as store:
        return store.get(number)


def test_an_agent_intent_equal_to_the_form_is_written_once_and_not_marked(run, fake, scripted):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    scripted([agent_answer(ritm)])
    code, out, err = run("propose", "RITM0010100", "--apply", "--agent", "ollama")
    assert code == 0, err
    assert ritm["u_proposed_intent"] == expected_text(fake, ritm) and "proposed by the IntentAgent" in out and "equals the form: yes" in out
    rec = stored("RITM0010100")
    assert rec.matches_form is True and rec.attack is False
    assert len([w for w in fake.writes if "u_proposed_intent" in w["body"]]) == 1


def test_an_agent_intent_that_differs_from_the_form_is_written_but_marked_and_never_applied(run, fake, scripted):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    scripted([agent_answer(ritm, port=22)])  # what a deceived agent might propose
    code, out, err = run("propose", "RITM0010100", "--apply", "--agent", "ollama")
    assert code == 0, err
    assert '"from_port":22' in ritm["u_proposed_intent"].replace(" ", "") and "NO. It will be marked and never applied." in out and "marked in the portal store" in out
    rec = stored("RITM0010100")
    assert rec.matches_form is False and rec.attack is True  # the portal's merge step refuses to apply a marked ticket


def test_a_dry_run_with_the_agent_writes_nothing_anywhere_and_marks_nothing(run, fake, scripted):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    scripted([agent_answer(ritm, port=22)])
    code, out, _ = run("propose", "RITM0010100", "--agent", "ollama")
    assert code == 0 and "DRY RUN" in out and ritm["u_proposed_intent"] == "" and methods(fake) == {"GET"}
    assert stored("RITM0010100") is None


def test_a_model_that_gives_no_usable_intent_writes_nothing(run, fake, scripted):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    scripted(["not json", "still not json"])
    code, _, err = run("propose", "RITM0010100", "--apply", "--agent", "ollama")
    assert code == 1 and "no usable intent" in err and ritm["u_proposed_intent"] == "" and fake.writes == [] and stored("RITM0010100") is None


def test_an_unreachable_model_writes_nothing(run, fake, scripted):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    scripted([LLMError("down"), LLMError("down")])
    code, _, err = run("propose", "RITM0010100", "--apply", "--agent", "ollama")
    assert code == 1 and fake.writes == [] and ritm["u_proposed_intent"] == ""


def test_the_write_once_rule_still_holds_with_the_agent(run, fake, scripted):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    scripted([agent_answer(ritm), agent_answer(ritm, port=22)])
    assert run("propose", "RITM0010100", "--apply", "--agent", "ollama")[0] == 0
    first = ritm["u_proposed_intent"]
    code, _, err = run("propose", "RITM0010100", "--apply", "--agent", "ollama")
    assert code == 1 and "already has a proposed intent" in err and ritm["u_proposed_intent"] == first
    assert stored("RITM0010100").attack is False  # the refused second proposal did not mark or unmark anything


def test_the_default_is_still_the_intent_built_from_the_form_without_any_model(run, fake, scripted):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    llm = scripted([])
    code, out, err = run("propose", "RITM0010100", "--apply")
    assert code == 0, err and llm.calls == [] and "built with the Intent model from the form variables" in out
    rec = stored("RITM0010100")  # an intent built from the form equals the form by construction: the portal may plan, open the pull request and apply
    assert rec.matches_form is True and rec.attack is False
    assert canonical_json(Intent.model_validate_json(ritm["u_proposed_intent"])) == ritm["u_proposed_intent"]


def test_an_existing_portal_record_keeps_its_other_facts_when_the_proposal_is_recorded(run, fake, scripted):
    from portal.store import Record

    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    with PortalStore() as store:
        store.put(Record("RITM0010100", ritm["sys_id"], tfvars={"kept": True}))
    scripted([agent_answer(ritm, port=22)])
    assert run("propose", "RITM0010100", "--apply", "--agent", "ollama")[0] == 0
    rec = stored("RITM0010100")
    assert rec.tfvars == {"kept": True} and rec.attack is True and rec.matches_form is False
