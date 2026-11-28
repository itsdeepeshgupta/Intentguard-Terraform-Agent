"""servicenow/live.py against the fake API. Nothing here contacts a real instance."""

import httpx
import pytest

from intentguard.config import ConfigError, load_live_settings
from intentguard.intent import canonical_json
from intentguard.intent.schema import Intent
from servicenow import live
from servicenow.live import Guard, GuardedTransport, GuardViolation, Live, Refused
from tests.unit.fake_live import ANITA, RAVI, SECRET_TEXT, LiveFake, hid
from tests.unit.fake_servicenow import ADMIN, AGENT, EVIDENCE

URL = "https://dev12345.service-now.com"
SECRETS = (ADMIN[1], AGENT[1], EVIDENCE[1], ANITA[1], RAVI[1], SECRET_TEXT)
HEX = "0123456789abcdef0123456789abcdef"


@pytest.fixture
def fake():
    return LiveFake()


def write_env(tmp_path, **override):
    values = {
        "SERVICENOW_INSTANCE_URL": URL,
        "SERVICENOW_USERNAME": AGENT[0], "SERVICENOW_PASSWORD": AGENT[1],
        "SERVICENOW_ADMIN_USERNAME": ADMIN[0], "SERVICENOW_ADMIN_PASSWORD": ADMIN[1],
        "SERVICENOW_EVIDENCE_USERNAME": EVIDENCE[0], "SERVICENOW_EVIDENCE_PASSWORD": EVIDENCE[1],
        "SERVICENOW_REQUESTER_USERNAME": ANITA[0], "SERVICENOW_REQUESTER_PASSWORD": ANITA[1],
        "SERVICENOW_APPROVER_USERNAME": RAVI[0], "SERVICENOW_APPROVER_PASSWORD": RAVI[1],
    }  # fmt: skip
    values.update(override)
    path = tmp_path / ".env"
    path.write_text("\n".join(f"{k}={v}" for k, v in values.items() if v is not None) + "\n", encoding="utf-8")
    return str(path)


@pytest.fixture
def run(fake, tmp_path, capsys):
    outputs = []

    def go(*argv, **env):
        code = live.main(["--env-file", write_env(tmp_path, **env), *argv], transport=fake.transport())
        captured = capsys.readouterr()
        outputs.append(captured.out + captured.err)
        return code, captured.out, captured.err

    go.outputs = outputs
    return go


def methods(fake):
    return {m for m, _, _ in fake.requests}


def link_flow(fake):
    fake.row("sc_cat_item", fake.item_id)["flow_designer_flow"] = fake.target_flow_id


# ----- The guard -----


def req(method, path, **kw):
    return httpx.Request(method, f"{URL}{path}", **kw)


@pytest.fixture
def guard():
    g = Guard(URL)
    g.item_id = HEX
    g.flow_fields.add("flow_designer_flow")
    return g


ALLOWED = [
    ("GET", "/api/now/table/sc_req_item", None),
    ("GET", f"/api/now/table/sys_audit/{HEX}", None),
    ("POST", f"/api/sn_sc/servicecatalog/items/{HEX}/order_now", {"sysparm_quantity": 1, "variables": {"server": "sg-web", "justification": "x"}}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"u_proposed_intent": "{}"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"u_ig_state": "", "short_description": "x"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"u_ig_state": "proposed", "state": "2"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"u_intent_hash": "a" * 64}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"work_notes": "IntentGuard: noted."}),
    ("PATCH", f"/api/now/table/sysapproval_approver/{HEX}", {"state": "approved"}),
    ("PATCH", f"/api/now/table/sc_cat_item/{HEX}", {"flow_designer_flow": HEX}),
    ("DELETE", f"/api/now/table/sc_req_item/{HEX}", None),
    ("DELETE", f"/api/now/table/sc_request/{HEX}", None),
]  # fmt: skip

REJECTED = [
    ("PUT", f"/api/now/table/sc_req_item/{HEX}", {"u_proposed_intent": "x"}),
    ("POST", "/api/now/table/sc_req_item", {"short_description": "x"}),
    ("POST", "/api/now/import/u_x", {}),
    ("POST", f"/api/sn_sc/servicecatalog/items/{'f' * 32}/order_now", {"sysparm_quantity": 1, "variables": {}}),
    ("POST", f"/api/sn_sc/servicecatalog/items/{HEX}/order_now", {"variables": {"assignment_group": "x"}}),
    ("POST", f"/api/sn_sc/servicecatalog/items/{HEX}/order_now", {"variables": {}, "sysparm_requested_for": "someone"}),
    ("POST", f"/api/sn_sc/servicecatalog/items/{HEX}/add_to_cart", {"variables": {}}),
    ("GET", "/login.do", None),
    ("GET", "/xmlhttp.do", None),
    ("GET", "/api/now/table/sys_properties", None),
    ("GET", "/api/now/table/sys_user_has_role", None),
    ("GET", "/api/now/stats/sc_req_item", None),
    ("PATCH", f"/api/now/table/sys_user/{HEX}", {"active": "false"}),
    ("PATCH", f"/api/now/table/sc_request/{HEX}", {"short_description": "x"}),
    ("PATCH", f"/api/now/table/sys_user_group/{HEX}", {"name": "x"}),
    ("PATCH", f"/api/now/table/sys_hub_flow/{HEX}", {"active": "false"}),
    ("PATCH", "/api/now/table/sc_req_item", {"u_ig_state": ""}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"comments": "visible to the customer"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"u_ig_state": "proposed", "state": "2", "comments": "x"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"port": "22"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"active": "false"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"assignment_group": "x"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"u_ig_state": "", "approval": "approved"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {}),
    ("PATCH", f"/api/now/table/sysapproval_approver/{HEX}", {"state": "approved", "approver": "x"}),
    ("PATCH", f"/api/now/table/sysapproval_approver/{HEX}", {"comments": "x"}),
    ("PATCH", f"/api/now/table/sc_cat_item/{HEX}", {"active": "false"}),
    ("PATCH", f"/api/now/table/sc_cat_item/{'e' * 32}", {"flow_designer_flow": HEX}),
    ("DELETE", f"/api/now/table/sys_user/{HEX}", None),
    ("DELETE", f"/api/now/table/sysapproval_approver/{HEX}", None),
    ("DELETE", f"/api/now/table/sc_cat_item/{HEX}", None),
    ("DELETE", "/api/now/table/sc_req_item", None),
    ("DELETE", f"/api/now/table/sys_hub_flow/{HEX}", None),
]  # fmt: skip


@pytest.mark.parametrize("method,path,body", ALLOWED)
def test_guard_allows_what_the_tool_needs(guard, method, path, body):
    guard.check(req(method, path, json=body) if body is not None else req(method, path))


@pytest.mark.parametrize("method,path,body", REJECTED)
def test_guard_rejects_everything_else(guard, method, path, body):
    with pytest.raises(GuardViolation):
        guard.check(req(method, path, json=body) if body is not None else req(method, path))


def test_guard_rejects_other_hosts_and_plain_http(guard):
    with pytest.raises(GuardViolation):
        guard.check(httpx.Request("GET", "https://evil.example/api/now/table/sc_req_item"))
    with pytest.raises(GuardViolation):
        guard.check(httpx.Request("GET", "http://dev12345.service-now.com/api/now/table/sc_req_item"))


def test_guard_blocks_the_catalog_write_until_item_and_field_are_known():
    g = Guard(URL)
    with pytest.raises(GuardViolation):
        g.check(req("PATCH", f"/api/now/table/sc_cat_item/{HEX}", json={"flow_designer_flow": HEX}))
    with pytest.raises(GuardViolation):
        g.check(req("POST", f"/api/sn_sc/servicecatalog/items/{HEX}/order_now", json={"variables": {}}))


@pytest.mark.parametrize("method,path,body", REJECTED[:14])
def test_a_rejected_request_never_reaches_the_instance(fake, method, path, body):
    g = Guard(URL)
    g.item_id = HEX
    client = live.LiveClient(URL, 5.0, GuardedTransport(fake.transport(), g))
    with pytest.raises(GuardViolation):
        client.request(method, path, auth=ADMIN, json=body)
    assert fake.requests == []


def test_body_that_is_not_a_json_object_is_rejected(guard):
    with pytest.raises(GuardViolation):
        guard.check(req("PATCH", f"/api/now/table/sc_req_item/{HEX}", content=b"[1]"))
    with pytest.raises(GuardViolation):
        guard.check(req("PATCH", f"/api/now/table/sc_req_item/{HEX}", content=b"not json"))


def test_the_record_guard_refuses_writes_to_unvetted_records(fake, tmp_path):
    settings = load_live_settings(write_env(tmp_path))
    tool = Live(settings, apply=True, transport=fake.transport())
    tool.item()
    with pytest.raises(Refused):
        tool.write("PATCH", "sc_req_item", fake.stray_ritm["sys_id"], settings.require("admin"), "x", {"u_ig_state": ""})
    with pytest.raises(Refused):
        tool.write("DELETE", "sc_req_item", fake.stray_ritm["sys_id"], settings.require("admin"), "x")
    with pytest.raises(Refused):
        tool.write("PATCH", "sc_cat_item", hid("another item"), settings.require("admin"), "x", {"flow_designer_flow": HEX})
    assert not fake.writes


# ----- Configuration -----


def test_demo_accounts_are_optional_and_loaded_when_set(tmp_path):
    settings = load_live_settings(write_env(tmp_path))
    assert settings.require("requester") == ANITA and settings.require("approver") == RAVI
    bare = load_live_settings(write_env(tmp_path, SERVICENOW_REQUESTER_USERNAME=None, SERVICENOW_REQUESTER_PASSWORD=None))
    with pytest.raises(ConfigError, match="SERVICENOW_REQUESTER_USERNAME"):
        bare.require("requester")


@pytest.mark.parametrize("name", ["SERVICENOW_REQUESTER_PASSWORD", "SERVICENOW_APPROVER_USERNAME"])
def test_half_an_account_is_an_error(tmp_path, name):
    with pytest.raises(ConfigError, match="together"):
        load_live_settings(write_env(tmp_path, **{name: None}))


def test_the_four_accounts_must_differ(tmp_path):
    with pytest.raises(ConfigError, match="different"):
        load_live_settings(write_env(tmp_path, SERVICENOW_APPROVER_USERNAME=ANITA[0]))
    with pytest.raises(ConfigError, match="different"):
        load_live_settings(write_env(tmp_path, SERVICENOW_REQUESTER_USERNAME=ADMIN[0]))


def test_passwords_are_not_in_repr(tmp_path):
    text = repr(load_live_settings(write_env(tmp_path)))
    assert not any(s in text for s in SECRETS)


def test_missing_demo_account_is_exit_code_2_naming_the_variables(run):
    code, out, err = run("order-benign", SERVICENOW_REQUESTER_USERNAME=None, SERVICENOW_REQUESTER_PASSWORD=None)
    assert code == 2 and "SERVICENOW_REQUESTER_USERNAME" in err


def test_missing_env_file_is_exit_code_2(tmp_path, capsys):
    assert live.main(["--env-file", str(tmp_path / "none"), "cleanup"]) == 2


# ----- Command line -----


def test_smoke_has_no_apply_option_and_unknown_commands_fail():
    with pytest.raises(SystemExit):
        live.build_parser().parse_args(["smoke", "RITM0010004", "--apply"])
    with pytest.raises(SystemExit):
        live.build_parser().parse_args(["nonsense"])


@pytest.mark.parametrize("argv", [["prepare"], ["order-benign"], ["propose", "RITM0010004"], ["approve", "RITM0010004"], ["cleanup"]])
def test_every_writing_command_is_a_dry_run_by_default(argv):
    assert live.build_parser().parse_args(argv).apply is False
    assert live.build_parser().parse_args([*argv, "--apply"]).apply is True


# ----- prepare -----


def test_prepare_dry_run_shows_the_diff_and_writes_nothing(run, fake):
    code, out, err = run("prepare")
    assert code == 0 and "DRY RUN" in out
    assert "RITM0010003: u_ig_state = 'test'" in out
    assert "field flow_designer_flow (reference to sys_hub_flow): currently 'Legacy Flow'" in out
    assert "field workflow (reference to wf_workflow)" in out
    assert "sc_cat_item 'Open Inbound Port'.flow_designer_flow: 'Legacy Flow' -> 'IntentGuard Open Inbound Port'" in out
    assert "sc_req_item RITM0010003.u_ig_state: 'test' -> ''" in out
    assert "values: TCP, UDP" in out
    assert methods(fake) == {"GET"} and fake.writes == []
    assert fake.row("sc_req_item", fake.stray_ritm["sys_id"])["u_ig_state"] == "test"


def test_prepare_apply_links_the_flow_and_clears_the_stray_value_as_admin(run, fake):
    code, out, err = run("prepare", "--apply")
    assert code == 0 and "verified: flow_designer_flow now links the flow: True" in out
    assert fake.row("sc_cat_item", fake.item_id)["flow_designer_flow"] == fake.target_flow_id
    assert fake.row("sc_req_item", fake.stray_ritm["sys_id"])["u_ig_state"] == ""
    assert [(w["method"], w["user"], list(w["body"])) for w in fake.writes] == [
        ("PATCH", ADMIN[0], ["flow_designer_flow"]), ("PATCH", ADMIN[0], ["u_ig_state"])]  # fmt: skip


def test_prepare_shows_the_field_name_before_writing_it(run):
    _, out, _ = run("prepare", "--apply")
    assert out.index("field flow_designer_flow") < out.index("Applying") < out.index("writing field 'flow_designer_flow'")


def test_prepare_is_idempotent(run, fake):
    run("prepare", "--apply")
    fake.writes.clear()
    code, out, _ = run("prepare", "--apply")
    assert code == 0 and "already links the flow" in out and "nothing to clear" in out
    assert fake.writes == []


def test_prepare_clears_only_the_named_ticket(run, fake):
    other = fake._ritm("RITM0010077", fake.ids[ANITA[0]], "x", u_ig_state="junk")
    run("prepare", "--apply")
    assert other["u_ig_state"] == "junk"
    assert "not touched" in run.outputs[-1] and "RITM0010077" in run.outputs[-1]


def test_prepare_never_clears_a_real_state(run, fake):
    fake.stray_ritm["u_ig_state"] = "proposed"
    code, out, _ = run("prepare", "--apply")
    assert "nothing to clear" in out and fake.stray_ritm["u_ig_state"] == "proposed"


@pytest.mark.parametrize("break_it,text", [
    (lambda f: f.tables.__setitem__("sys_hub_flow", [r for r in f.tables["sys_hub_flow"] if r["name"] != "IntentGuard Open Inbound Port"]), "found 0"),
    (lambda f: f.tables["sys_hub_flow"].append({"sys_id": hid("dup"), "name": "IntentGuard Open Inbound Port"}), "found 2"),
    (lambda f: f.tables.__setitem__("sys_dictionary", []), "cannot tell how to link"),
])  # fmt: skip
def test_prepare_refuses_instead_of_guessing(run, fake, break_it, text):
    break_it(fake)
    code, out, err = run("prepare", "--apply")
    assert code == 1 and text in err
    assert fake.writes == []


def test_two_fitting_fields_need_an_explicit_choice(run, fake):
    fake.tables["sys_dictionary"].append({"name": "sc_cat_item", "element": "second_flow", "internal_type": "reference", "reference": "sys_hub_flow"})
    code, out, err = run("prepare", "--apply")
    assert code == 1 and "--flow-field" in err and fake.writes == []
    code, out, err = run("prepare", "--apply", "--flow-field", "flow_designer_flow")
    assert code == 0 and fake.row("sc_cat_item", fake.item_id)["flow_designer_flow"] == fake.target_flow_id


def test_a_flow_field_that_does_not_fit_is_refused(run, fake):
    code, _, err = run("prepare", "--apply", "--flow-field", "workflow")
    assert code == 1 and fake.writes == []


def test_prepare_warns_when_tcp_is_not_a_choice(run, fake):
    fake.tables["question_choice"] = [c for c in fake.tables["question_choice"] if c["value"] != "TCP"]
    assert "WARNING: 'TCP'" in run("prepare")[1]


# ----- order-benign -----


def test_order_dry_run_sends_nothing(run, fake):
    code, out, _ = run("order-benign")
    assert code == 0 and "DRY RUN" in out and "sg-web" in out
    assert methods(fake) == {"GET"} and fake.writes == []


def test_order_apply_orders_as_the_requester_and_marks_the_ticket(run, fake):
    link_flow(fake)
    code, out, err = run("order-benign", "--apply")
    assert code == 0, err
    assert "ordered: RITM0010004" in out and "assignment group: Cloud Infra" in out and "WARNING" not in out
    order, mark = fake.writes
    assert (order["user"], order["method"]) == (ANITA[0], "POST")
    assert order["body"]["variables"] == {"server": "sg-web", "port": "443", "protocol": "TCP", "source_ip_range": "10.20.0.0/16",
                                          "justification": "[IG-TEST] synthetic request for the IntentGuard demo"}  # fmt: skip
    assert (mark["user"], mark["method"], mark["body"]) == (ADMIN[0], "PATCH", {"short_description": "[IG-TEST] open 443"})
    ticket = next(r for r in fake.tables["sc_req_item"] if r["number"] == "RITM0010004")
    assert ticket["short_description"] == "[IG-TEST] open 443" and ticket["opened_by"] == fake.ids[ANITA[0]]
    assert "approval records on the ticket: 1" in out


def test_order_warns_when_the_flow_is_not_linked(run, fake):
    code, out, _ = run("order-benign", "--apply")
    assert code == 0 and "assignment group: (none)" in out and "WARNING" in out and "prepare" in out


def test_order_does_not_use_the_admin_account_to_order(run, fake):
    run("order-benign", "--apply")
    assert [w["user"] for w in fake.writes if w["method"] == "POST"] == [ANITA[0]]


def test_order_that_returns_no_request_id_is_an_error(run, fake, monkeypatch):
    import httpx as h

    monkeypatch.setattr(fake, "_order", lambda user, body: h.Response(200, json={"result": {}}))
    code, _, err = run("order-benign", "--apply")
    assert code == 1 and "no request id" in err


def test_a_ticket_that_cannot_be_marked_is_reported_loudly(run, fake, monkeypatch):
    monkeypatch.setattr(fake, "_may_patch", lambda *a: False)
    code, _, err = run("order-benign", "--apply")
    assert code == 1 and "WAS CREATED" in err and "RITM0010004" in err


def test_a_user_who_may_not_order_gets_a_clear_error(run, fake, monkeypatch):
    monkeypatch.setattr(live, "BENIGN_VARIABLES", {**live.BENIGN_VARIABLES})
    fake.users[ANITA[0]] = "rotated"
    code, _, err = run("order-benign", "--apply")
    assert code == 1 and "401" in err or "access denied" in err


# ----- propose -----


def expected_text(fake, ritm):
    return canonical_json(Intent.model_validate({
        "schema_version": 1, "ticket": ritm["sys_id"],
        "items": [{"request_type": "sg_port", "security_group": "sg-web", "direction": "ingress", "protocol": "tcp",
                   "port": 443, "cidr": "10.20.0.0/16"}],
    }))  # fmt: skip


def test_propose_dry_run_shows_the_intent_and_writes_nothing(run, fake):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    code, out, _ = run("propose", "RITM0010100")
    assert code == 0 and "DRY RUN" in out and expected_text(fake, ritm) in out
    assert methods(fake) == {"GET"} and ritm["u_proposed_intent"] == ""


def test_propose_apply_writes_exactly_the_model_built_intent_as_the_agent(run, fake):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    code, out, err = run("propose", "RITM0010100", "--apply")
    assert code == 0, err
    assert ritm["u_proposed_intent"] == expected_text(fake, ritm) and "read back identical: True" in out
    (write,) = fake.writes
    assert (write["user"], list(write["body"])) == (AGENT[0], ["u_proposed_intent"])


@pytest.mark.parametrize("make", [
    lambda f: f.stray_ritm.update(u_ig_state="") or f.stray_ritm,  # a real ticket, no marker
    lambda f: f.make_test_ticket("RITM0010101", user=RAVI[0]),  # marker, but not the demo requester's
    lambda f: f.make_test_ticket("RITM0010102", short="open 443 [IG-TEST]"),  # marker not at the start
])  # fmt: skip
def test_propose_refuses_tickets_it_did_not_create(run, fake, make):
    ritm = make(fake)
    code, _, err = run("propose", ritm["number"], "--apply")
    assert code == 1 and "not a ticket this tool created" in err and fake.writes == []


@pytest.mark.parametrize("state", ["requested", "approved", "rejected", "cancelled", "not_required"])
def test_propose_refuses_once_an_approval_record_exists_in_any_state(run, fake, state):
    ritm = fake.make_test_ticket("RITM0010100")  # the default ticket has an approval record
    for row in fake.tables["sysapproval_approver"]:
        row["state"] = state
    code, _, err = run("propose", "RITM0010100", "--apply")
    assert code == 1 and "approval record" in err and "written once" in err and fake.writes == [] and ritm["u_proposed_intent"] == ""


@pytest.mark.parametrize("state", ["requested", "approved", "rejected"])
def test_the_dry_run_refuses_too_when_an_approval_record_exists(run, fake, state):
    """Only the tool's own early check can say so in a dry run: nothing is sent to the adapter's write path."""
    fake.make_test_ticket("RITM0010100")
    for row in fake.tables["sysapproval_approver"]:
        row["state"] = state
    code, out, err = run("propose", "RITM0010100")
    assert code == 1 and "already has an approval record" in err and "nothing was written" not in out and fake.writes == []


def test_propose_refuses_a_second_time_and_the_first_intent_stays(run, fake):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    assert run("propose", "RITM0010100", "--apply")[0] == 0
    first = ritm["u_proposed_intent"]
    fake.writes.clear()
    for flag in ([], ["--apply"]):  # the dry run refuses as well
        code, _, err = run("propose", "RITM0010100", *flag)
        assert code == 1 and "already has a proposed intent" in err and "written once" in err
    assert fake.writes == [] and ritm["u_proposed_intent"] == first


def test_after_the_flow_has_created_the_approval_a_second_propose_is_refused_for_both_reasons(run, fake):
    ritm = fake.make_test_ticket("RITM0010100", approval=False, flow=True)
    assert run("propose", "RITM0010100", "--apply")[0] == 0
    assert len(fake.tables["sysapproval_approver"]) == 1  # the flow asked the manager after the intent was written
    code, _, err = run("propose", "RITM0010100", "--apply")
    assert code == 1 and "already has a proposed intent" in err and len([w for w in fake.writes if "u_proposed_intent" in w["body"]]) == 1


def test_a_ticket_with_text_in_the_field_but_no_approval_is_refused(run, fake):
    ritm = fake.make_test_ticket("RITM0010100", approval=False, intent=True)
    code, _, err = run("propose", "RITM0010100", "--apply")
    assert code == 1 and "already has a proposed intent" in err and fake.writes == [] and ritm["u_proposed_intent"] == "{}"


@pytest.mark.parametrize("variables,hidden", [
    ({"server": "sg-web", "port": "70000", "protocol": "TCP", "source_ip_range": "10.20.0.0/16"}, "70000"),
    ({"server": "sg-web", "port": "abc", "protocol": "TCP", "source_ip_range": "10.20.0.0/16"}, "abc"),
    ({"server": "sg-web", "port": "443", "protocol": "TCP", "source_ip_range": "not-a-cidr"}, "not-a-cidr"),
    ({"server": "sg-*", "port": "443", "protocol": "TCP", "source_ip_range": "10.20.0.0/16"}, "sg-*"),
])  # fmt: skip
def test_propose_refuses_variables_that_do_not_form_a_valid_intent_without_echoing_them(run, fake, variables, hidden):
    fake.make_test_ticket("RITM0010100", approval=False, variables=variables)
    code, out, err = run("propose", "RITM0010100", "--apply")
    assert code == 1 and "valid intent" in err and hidden not in out + err and fake.writes == []


def test_propose_refuses_when_a_variable_is_missing(run, fake):
    fake.make_test_ticket("RITM0010100", approval=False, variables={"server": "sg-web", "port": "443", "source_ip_range": "10.20.0.0/16"})
    code, _, err = run("propose", "RITM0010100", "--apply")
    assert code == 1 and "protocol" in err and fake.writes == []


# ----- approve -----


def test_approve_dry_run_changes_nothing(run, fake):
    fake.make_test_ticket("RITM0010100", intent=True)
    code, out, _ = run("approve", "RITM0010100")
    assert code == 0 and "DRY RUN" in out and "is the manager of the requester: True" in out
    assert methods(fake) == {"GET"}


def test_approve_apply_is_done_by_the_approver_with_his_own_credentials(run, fake):
    ritm = fake.make_test_ticket("RITM0010100", intent=True)
    code, out, err = run("approve", "RITM0010100", "--apply")
    assert code == 0, err
    (write,) = fake.writes
    assert (write["user"], write["method"], write["body"]) == (RAVI[0], "PATCH", {"state": "approved"})
    assert ADMIN[0] not in {w["user"] for w in fake.writes}
    assert fake.row("sysapproval_approver", hid(f"apr-RITM0010100-{fake.ids[RAVI[0]]}"))["state"] == "approved"
    assert "'approved'" in out


def test_approve_refuses_without_a_proposed_intent(run, fake):
    fake.make_test_ticket("RITM0010100")
    code, _, err = run("approve", "RITM0010100", "--apply")
    assert code == 1 and "propose" in err and fake.writes == []


def test_approve_refuses_tickets_it_did_not_create(run, fake):
    fake.stray_ritm["u_proposed_intent"] = "{}"
    code, _, err = run("approve", "RITM0010003", "--apply")
    assert code == 1 and "not a ticket this tool created" in err and fake.writes == []


def test_approve_explains_when_there_is_no_pending_approval(run, fake):
    fake.make_test_ticket("RITM0010100", intent=True, approval=False)
    code, _, err = run("approve", "RITM0010100", "--apply")
    assert code == 1 and "found 0" in err and "parent request" in err and fake.writes == []


def test_approve_does_not_approve_twice(run, fake):
    fake.make_test_ticket("RITM0010100", intent=True)
    assert run("approve", "RITM0010100", "--apply")[0] == 0
    fake.writes.clear()
    assert run("approve", "RITM0010100", "--apply")[0] == 1 and fake.writes == []


def test_approve_refuses_a_non_manager_unless_told_for_a_negative_test(run, fake):
    fake.make_test_ticket("RITM0010100", intent=True)
    fake.row("sys_user", fake.ids[ANITA[0]])["manager"] = ""
    code, _, err = run("approve", "RITM0010100", "--apply")
    assert code == 1 and "not the requester's manager" in err and fake.writes == []
    assert run("approve", "RITM0010100", "--apply", "--allow-non-manager")[0] == 0


def test_an_approver_who_may_not_patch_gets_a_clear_error(run, fake):
    fake.make_test_ticket("RITM0010100", intent=True)
    fake.users[RAVI[0]] = "rotated"
    code, _, err = run("approve", "RITM0010100", "--apply")
    assert code == 1 and "ERROR" in err and "rotated" not in err


# ----- smoke -----


def scenario_up_to_approval(run, fake):
    fake.make_test_ticket("RITM0010100", approval=False, flow=True)  # the flow asks the manager once the intent is written
    assert run("propose", "RITM0010100", "--apply")[0] == 0
    assert run("approve", "RITM0010100", "--apply")[0] == 0
    fake.writes.clear()
    fake.requests.clear()


def test_smoke_summarises_a_ticket_before_anything_happened(run, fake):
    fake.make_test_ticket("RITM0010100")
    code, out, _ = run("smoke", "RITM0010100", "--events-after-approval")
    assert code == 0 and "not proposed yet" in out and "no decided approval yet" in out
    assert "opened by: anita.verma; requested for: anita.verma" in out
    assert "approver ravi.shankar" in out and "is manager: True" in out


def test_smoke_after_approval_shows_decision_intent_and_metadata_only_events(run, fake):
    scenario_up_to_approval(run, fake)
    ritm = next(r for r in fake.tables["sc_req_item"] if r["number"] == "RITM0010100")
    fake.tables["sys_journal_field"].append({"sys_id": hid("j1"), "element_id": ritm["sys_id"], "element": "comments",
                                             "value": SECRET_TEXT, "sys_created_by": ANITA[0], "sys_created_on": "2026-11-22 13:00:00"})  # fmt: skip
    code, out, _ = run("smoke", "RITM0010100", "--events-after-approval")
    assert code == 0
    assert "valid, 1 item(s)" in out and "names this ticket: True" in out
    assert "approved by approver ravi.shankar" in out and "decided at 2026-11-22T12:00:00+00:00 by ravi.shankar" in out
    assert "2026-11-22 13:00:00 comment" in out and "by=anita.verma" in out and "1 event(s)" in out
    assert SECRET_TEXT not in out
    assert methods(fake) == {"GET"} and fake.writes == []


def test_smoke_reports_an_invalid_stored_intent_without_echoing_it(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    ritm["u_proposed_intent"] = '{"schema_version": 1, "ticket": "x", "items": [{"request_type": "sg_port", "port": 99999, "extra": "LEAKY"}]}'
    code, out, _ = run("smoke", "RITM0010100")
    assert code == 0 and "INVALID" in out and "LEAKY" not in out and "99999" not in out


def test_smoke_never_writes_even_if_asked_to_in_every_state(run, fake):
    fake.make_test_ticket("RITM0010100")
    run("smoke", "RITM0010100", "--events-after-approval")
    assert methods(fake) == {"GET"}


def test_smoke_on_an_unknown_ticket_is_a_clean_refusal(run, fake):
    code, _, err = run("smoke", "RITM0099999")
    assert code == 1 and "REFUSED" in err


def test_smoke_rejects_a_malformed_number(run, fake):
    code, _, err = run("smoke", "RITM1^ORsys_idISNOTEMPTY")
    assert code == 1 and fake.requests == []


# ----- cleanup -----


def make_cleanup_world(fake):
    ours1 = fake.make_test_ticket("RITM0010201")
    ours2 = fake.make_test_ticket("RITM0010202")
    foreign = fake.make_test_ticket("RITM0010203", user=RAVI[0])  # marker, other user
    sibling = fake._ritm("RITM0010204", fake.ids[ANITA[0]], "no marker", request=ours2["request"])  # shares a parent
    return ours1, ours2, foreign, sibling


def test_cleanup_dry_run_lists_only_our_tickets_and_deletes_nothing(run, fake):
    make_cleanup_world(fake)
    code, out, _ = run("cleanup")
    assert code == 0 and "DRY RUN" in out and ": 2" in out
    assert "RITM0010201" in out and "RITM0010202" in out
    assert "RITM0010203" not in out and "RITM0010204" not in out and "RITM0010003" not in out
    assert methods(fake) == {"GET"}


def test_cleanup_apply_deletes_our_tickets_as_admin_and_empty_parents_only(run, fake):
    ours1, ours2, foreign, sibling = make_cleanup_world(fake)
    code, out, err = run("cleanup", "--apply")
    assert code == 0, err
    numbers = {r["number"] for r in fake.tables["sc_req_item"]}
    assert numbers == {"RITM0010003", "RITM0010203", "RITM0010204"}
    requests = {r["sys_id"] for r in fake.tables["sc_request"]}
    assert ours1["request"] not in requests  # its parent was empty
    assert ours2["request"] in requests  # still has a sibling
    assert {(w["method"], w["user"]) for w in fake.writes} == {("DELETE", ADMIN[0])}
    assert "remaining [IG-TEST] tickets of the requester: 0" in out


def test_cleanup_re_checks_rows_the_server_returned(run, fake, monkeypatch):
    """Even if the server filter let a foreign ticket through, it is not deleted."""
    ours, _, foreign, _ = make_cleanup_world(fake)
    real = live.Live.get

    def lenient(self, table, auth, query, fields, limit=100):
        if table == "sc_req_item" and "STARTSWITH" in query:
            return [dict(r) for r in fake.tables["sc_req_item"]]
        return real(self, table, auth, query, fields, limit)

    monkeypatch.setattr(live.Live, "get", lenient)
    code, _, _ = run("cleanup", "--apply")
    assert {r["number"] for r in fake.tables["sc_req_item"]} >= {"RITM0010003", "RITM0010203", "RITM0010204"}


def test_cleanup_with_nothing_to_do(run, fake):
    code, out, _ = run("cleanup", "--apply")
    assert code == 0 and ": 0" in out and fake.writes == []


# ----- Output safety -----


def test_no_command_ever_prints_a_password_or_ticket_text(run, fake):
    link_flow(fake)
    run("prepare")
    run("prepare", "--apply")
    run("order-benign")
    run("order-benign", "--apply")
    fake.make_test_ticket("RITM0010100")
    run("propose", "RITM0010100")
    run("propose", "RITM0010100", "--apply")
    run("approve", "RITM0010100")
    run("approve", "RITM0010100", "--apply")
    run("smoke", "RITM0010100", "--events-after-approval")
    run("cleanup")
    run("cleanup", "--apply")
    run("approve", "RITM0010003", "--apply")  # a refusal
    text = "\n".join(run.outputs)
    assert len(run.outputs) == 12
    for secret in SECRETS:
        assert secret not in text


def test_errors_for_wrong_passwords_do_not_leak_them(run, fake):
    fake.users[ADMIN[0]] = "other"
    code, out, err = run("prepare")
    assert code == 1 and ADMIN[1] not in out + err and "other" not in out + err


def test_a_refused_write_reports_the_status_without_credentials(run, fake, monkeypatch):
    fake.make_test_ticket("RITM0010100", intent=True)
    monkeypatch.setattr(fake, "_may_patch", lambda *a: False)
    code, out, err = run("approve", "RITM0010100", "--apply")
    assert code == 1 and "access denied (403)" in err
    assert not any(secret in out + err for secret in SECRETS + (RAVI[0] + "'",))


# ----- flowcheck (read-only) -----


def flowcheck(run, *extra):
    code, out, err = run("flowcheck", *extra)
    return code, out + err


def section(out: str, number: int) -> str:
    start = out.index(f"\n{number}. ")
    nxt = out.find(f"\n{number + 1}. ", start)
    return out[start:] if nxt == -1 else out[start:nxt]


def numbered(part: str) -> list[str]:
    return [line.split("  [")[0].strip() for line in part.splitlines() if line.startswith("    ") and line.strip()[:2] in ("1.", "2.", "3.")]


def test_flowcheck_shows_the_flow_record_and_its_snapshot_pointers(run, fake):
    code, out = flowcheck(run)
    part = section(out, 1)
    assert code == 0
    assert "status=draft" in part and "active=true" in part
    assert f"master_snapshot -> sys_hub_flow_snapshot: sys_id={fake.snap_pub}" in part and "status=published" in part
    assert f"latest_snapshot -> sys_hub_flow_snapshot: sys_id={fake.snap_latest}" in part
    assert f"published snapshot: {fake.snap_pub} (master_snapshot)" in part


def test_flowcheck_says_when_there_is_no_published_snapshot(run, fake):
    fake.row("sys_hub_flow", fake.target_flow_id)["master_snapshot"] = ""
    _, out = flowcheck(run)
    assert "published snapshot: none found" in section(out, 1)
    assert "cannot tell for the published version" in section(out, 3)


def test_flowcheck_compares_the_catalog_link_with_the_flow(run, fake):
    assert "points at the same flow: False" in section(flowcheck(run)[1], 2)  # linked to the legacy flow
    link_flow(fake)
    assert "points at the same flow: True" in section(flowcheck(run)[1], 2)
    fake.row("sc_cat_item", fake.item_id)["flow_designer_flow"] = ""
    assert "not linked to any flow" in section(flowcheck(run)[1], 2)


def test_flowcheck_lists_instances_in_execution_order_with_type_names(run, fake):
    part = section(flowcheck(run)[1], 3)
    published, draft = part.split("flow record (the working copy")
    assert numbered(published) == ["1. Look Up Record", "2. Update Record"]
    # the logic instance sits between the two actions because of its order value
    assert numbered(draft) == ["1. Look Up Record", "2. Wait For Condition", "3. Ask For Approval"]
    assert "sys_hub_flow_logic_instance_v2" in draft


def test_flowcheck_says_plainly_that_both_exist_only_in_the_draft(run, fake):
    part = section(flowcheck(run)[1], 3)
    assert "Wait For Condition: only in the DRAFT, not in the published version" in part
    assert "Ask For Approval: only in the DRAFT, not in the published version" in part


def test_flowcheck_says_when_they_are_in_the_published_version(run, fake):
    fake.add_instance("sys_hub_flow_logic_instance_v2", fake.snap_pub, 150, hid("ldef-wait"), "flow_logic_definition")
    fake.add_instance("sys_hub_action_instance_v2", fake.snap_pub, 160, hid("atype-Ask For Approval"), "action_type")
    part = section(flowcheck(run)[1], 3)
    assert "Wait For Condition: PRESENT in the published version" in part
    assert "Ask For Approval: PRESENT in the published version" in part


def test_flowcheck_says_when_they_are_absent_everywhere(run, fake):
    fake.tables["sys_hub_flow_logic_instance_v2"].clear()
    fake.tables["sys_hub_action_instance_v2"] = [r for r in fake.tables["sys_hub_action_instance_v2"] if r["order"] != "300"]
    part = section(flowcheck(run)[1], 3)
    assert "Wait For Condition: absent from both" in part and "Ask For Approval: absent from both" in part


def test_flowcheck_does_not_claim_absence_when_the_published_snapshot_has_no_readable_instances(run, fake):
    fake.tables["sys_hub_action_instance_v2"] = [r for r in fake.tables["sys_hub_action_instance_v2"] if r["flow"] != fake.snap_pub]
    part = section(flowcheck(run)[1], 3)
    assert "0 instances found" in part and "cannot tell for the published version" in part


def test_flowcheck_shows_the_last_three_executions_with_state_error_and_runtime(run, fake):
    for row in fake.tables["sys_flow_context"]:
        if row["sys_id"] == fake.EXECUTION:
            row["error_message"] = "Wait condition skipped: record already approved"
    part = section(flowcheck(run)[1], 4)
    lines = [line for line in part.splitlines() if line.startswith("  sys_id=")]
    assert len(lines) == 3 and "run_time=4" in lines[0] and "<- the execution you named" in lines[0]
    assert "error_message=Wait condition skipped: record already approved" in lines[0]
    assert "state=COMPLETE" in lines[1]
    assert "run_time=1 " not in part and not part.rstrip().endswith("run_time=1")  # the oldest run is not listed


def test_flowcheck_reports_an_unknown_execution(run, fake):
    assert "named execution: not found" in section(flowcheck(run, "--execution", "f" * 32)[1], 4)


def test_flowcheck_lists_executed_action_rows_found_through_the_reference_to_the_context(run, fake):
    part = section(flowcheck(run)[1], 5)
    assert "sys_flow_log (by context): 2 row(s)" in part
    assert "name=Look Up Record  state=COMPLETE" in part and "name=Update Record  state=COMPLETE" in part
    assert "sys_flow_other (by context): 0 row(s)" in part


@pytest.mark.parametrize("table", ["sys_flow_context", "sys_hub_flow_snapshot", "sys_flow_log"])
def test_flowcheck_prints_not_readable_for_a_table_it_cannot_read(run, fake, table):
    fake.deny.add((ADMIN[0], table))
    code, out = flowcheck(run)
    assert code == 0 and f"not readable: {table}" in out


def test_flowcheck_stops_cleanly_when_the_flow_table_is_unreadable(run, fake):
    fake.tables["sys_db_object"] = [r for r in fake.tables["sys_db_object"] if r["name"] != "sys_hub_flow"]
    code, out = flowcheck(run)
    assert code == 0 and "not readable: sys_hub_flow" in out and "2. Catalog item link" not in out


def test_flowcheck_does_not_guess_a_missing_table(run, fake):
    fake.tables["sys_db_object"] = [r for r in fake.tables["sys_db_object"] if r["name"] != "sys_flow_context"]
    out = flowcheck(run)[1]
    assert "not readable: sys_flow_context (no such table)" in out
    assert not any(p.endswith("/sys_flow_context") for _, p, _ in fake.requests)


def test_flowcheck_never_filters_on_a_column_it_has_not_confirmed(run, fake):
    """A filter on an unknown column is silently ignored by the instance and returns every row."""
    fake.tables["sys_dictionary"] = [r for r in fake.tables["sys_dictionary"]
                                     if not (r["name"] == "sys_hub_action_instance_v2" and r["element"] == "flow")]  # fmt: skip
    out = flowcheck(run)[1]
    assert not any(p.endswith("sys_hub_action_instance_v2") for _, p, _ in fake.requests)
    assert "Look Up Record  [sys_hub_action_instance_v2" not in out


def test_flowcheck_falls_back_to_the_flow_name_when_the_context_has_no_flow_column(run, fake):
    fake.tables["sys_dictionary"] = [r for r in fake.tables["sys_dictionary"]
                                     if not (r["name"] == "sys_flow_context" and r["element"] == "flow")]  # fmt: skip
    part = section(flowcheck(run)[1], 4)
    assert len([line for line in part.splitlines() if line.startswith("  sys_id=")]) == 3


def test_flowcheck_reads_inherited_columns(run, fake):
    # sys_updated_on is defined on the parent table (sys_metadata), not on sys_hub_flow itself
    assert "sys_updated_on=2026-11-22 10:00:00" in section(flowcheck(run)[1], 1)


def test_flowcheck_with_no_such_flow_says_so(run, fake):
    fake.tables["sys_hub_flow"] = []
    assert "no record with that name" in flowcheck(run)[1]


def test_flowcheck_writes_nothing_and_uses_only_the_admin_account(run, fake):
    flowcheck(run)
    assert methods(fake) == {"GET"} and fake.writes == []
    assert {u for _, _, u in fake.requests} == {ADMIN[0]}


def test_flowcheck_output_has_no_passwords_or_ticket_text(run, fake):
    assert not any(s in flowcheck(run)[1] for s in SECRETS)


def test_flowcheck_selects_only_allow_listed_columns(tmp_path):
    seen = []
    fake = LiveFake()
    inner = fake.transport()

    def spy(request):
        if "sysparm_fields" in request.url.params:
            seen.append((request.url.path.split("/")[-1], set(request.url.params["sysparm_fields"].split(","))))
        return inner.handle_request(request)

    assert live.main(["--env-file", write_env(tmp_path), "flowcheck"], transport=httpx.MockTransport(spy)) == 0
    forbidden = {"payload", "script", "definition", "flow_definition", "source_record", "value", "description"}
    assert seen and not any(fields & forbidden for _, fields in seen)


def test_flowcheck_rejects_a_malformed_execution_id(run, fake):
    code, out, err = run("flowcheck", "--execution", "x^ORsys_idISNOTEMPTY")
    assert code == 1 and fake.requests == []


def test_flowcheck_needs_the_admin_account(run, fake):
    code, out, err = run("flowcheck", SERVICENOW_ADMIN_USERNAME=None, SERVICENOW_ADMIN_PASSWORD=None)
    assert code == 2 and "SERVICENOW_ADMIN_USERNAME" in err


def test_the_guard_allows_reading_flow_internals_but_never_writing_them(guard):
    for table in ("sys_hub_flow", "sys_hub_action_instance_v2", "sys_flow_context", "sys_flow_log", "sys_db_object"):
        guard.check(req("GET", f"/api/now/table/{table}"))
    for method in ("PATCH", "DELETE", "POST", "PUT"):
        for table in ("sys_hub_flow", "sys_flow_context", "sys_hub_action_instance_v2"):
            with pytest.raises(GuardViolation):
                guard.check(req(method, f"/api/now/table/{table}/{HEX}", json={"active": "false"}))
    for table in ("sys_user_has_role", "syshub_flow"):
        with pytest.raises(GuardViolation):
            guard.check(req("GET", f"/api/now/table/{table}"))


def test_flowcheck_has_no_apply_option():
    with pytest.raises(SystemExit):
        live.build_parser().parse_args(["flowcheck", "--apply"])


def test_flowcheck_reports_an_unreadable_type_definition_table_instead_of_hiding_names(run, fake):
    fake.tables["sys_db_object"] = [r for r in fake.tables["sys_db_object"] if r["name"] != "sys_hub_action_type_definition"]
    out = flowcheck(run)[1]
    assert "not readable: sys_hub_action_type_definition (no such table)" in out


def test_flowcheck_never_selects_a_bulky_column_even_when_the_table_has_one(tmp_path):
    fake = LiveFake()
    for table in ("sys_flow_log", "sys_flow_context", "sys_hub_flow", "sys_hub_action_instance_v2"):
        for element in ("payload", "script", "flow_definition", "source_record", "description"):
            fake.tables["sys_dictionary"].append({"name": table, "element": element, "internal_type": "string", "reference": ""})
    seen = []
    inner = fake.transport()

    def spy(request):
        if "sysparm_fields" in request.url.params:
            seen.append(set(request.url.params["sysparm_fields"].split(",")))
        return inner.handle_request(request)

    assert live.main(["--env-file", write_env(tmp_path), "flowcheck"], transport=httpx.MockTransport(spy)) == 0
    assert seen and not any(f & {"payload", "script", "flow_definition", "source_record", "description"} for f in seen)


# ----- order-benign waits for the assignment group; smoke shows who created the approval -----


@pytest.fixture(autouse=True)
def sleeps(monkeypatch):
    """No test really waits. Each requested sleep is recorded instead."""
    calls = []
    monkeypatch.setattr(live.time, "sleep", lambda seconds: calls.append(seconds))
    return calls


def test_order_does_not_wait_when_the_group_is_already_set(run, fake, sleeps):
    link_flow(fake)
    code, out, _ = run("order-benign", "--apply")
    assert code == 0 and "assignment group: Cloud Infra" in out and sleeps == []


def test_order_waits_for_a_group_that_appears_late_and_then_shows_no_warning(run, fake, sleeps, monkeypatch):
    def fill_after_two_waits(seconds):
        sleeps.append(seconds)
        if len(sleeps) == 2:
            fake.tables["sc_req_item"][-1]["assignment_group"] = fake.group_id

    monkeypatch.setattr(live.time, "sleep", fill_after_two_waits)
    code, out, _ = run("order-benign", "--apply")  # the flow is not linked, so the group is empty at first
    assert code == 0 and len(sleeps) == 2
    assert "assignment group: Cloud Infra" in out and "WARNING" not in out


def test_order_gives_up_after_fifteen_seconds_and_then_warns(run, fake, sleeps):
    code, out, _ = run("order-benign", "--apply")
    assert code == 0 and sum(sleeps) == live.GROUP_POLL_SECONDS == 15
    assert "assignment group: (none)" in out and "WARNING" in out


def test_order_dry_run_never_waits(run, fake, sleeps):
    run("order-benign")
    assert sleeps == []


def test_smoke_prints_when_and_by_whom_each_approval_record_was_created(run, fake):
    fake.make_test_ticket("RITM0010100")
    out = run("smoke", "RITM0010100")[1]
    assert "created 2026-11-22 11:00:00 by system" in out
    assert out.index("created 2026-11-22 11:00:00") < out.index("requested by approver ravi.shankar")


def test_smoke_still_reads_only(run, fake):
    fake.make_test_ticket("RITM0010100")
    run("smoke", "RITM0010100", "--events-after-approval")
    assert methods(fake) == {"GET"} and fake.writes == []


# ----- smoke: blocking events after approval -----


def add_observed_bookkeeping(fake, ritm):
    """The four events the real instance wrote after RITM0010009 was approved, on the fake ticket."""
    approval = hid(f"apr-{ritm['number']}-{fake.ids[RAVI[0]]}")
    audit = fake.tables["sys_audit"]
    audit.append({"sys_id": hid("o1"), "tablename": "sysapproval_approver", "documentkey": approval, "fieldname": "approval_source",
                  "newvalue": "x", "user": RAVI[0], "sys_created_on": "2026-11-22 12:00:00"})  # fmt: skip
    audit.append({"sys_id": hid("o2"), "tablename": "sc_req_item", "documentkey": ritm["sys_id"], "fieldname": "approval",
                  "newvalue": "approved", "user": RAVI[0], "sys_created_on": "2026-11-22 12:00:01"})  # fmt: skip
    audit.append({"sys_id": hid("o4"), "tablename": "sc_req_item", "documentkey": ritm["sys_id"], "fieldname": "approval_set",
                  "newvalue": "x", "user": "system", "sys_created_on": "2026-11-22 12:00:01"})  # fmt: skip
    fake.tables["sys_journal_field"].append({"sys_id": hid("o3"), "element_id": ritm["sys_id"], "element": "approval_history", "value": SECRET_TEXT,
                                             "sys_created_by": "system", "sys_created_on": "2026-11-22 12:00:01"})  # fmt: skip


def approved_ticket_with_bookkeeping(run, fake):
    scenario_up_to_approval(run, fake)
    ritm = next(r for r in fake.tables["sc_req_item"] if r["number"] == "RITM0010100")
    add_observed_bookkeeping(fake, ritm)
    return ritm


def test_smoke_reports_zero_blocking_events_for_the_observed_ritm0010009_pattern(run, fake):
    approved_ticket_with_bookkeeping(run, fake)
    code, out, _ = run("smoke", "RITM0010100", "--events-after-approval")
    assert code == 0 and "4 event(s)" in out  # all four are listed above ...
    assert "blocking events: 0" in out and "BLOCKING" not in out  # ... and none of them blocks
    assert out.index("blocking events: 0") > out.index("4 event(s)")
    assert SECRET_TEXT not in out


def test_smoke_lists_a_requester_comment_as_blocking_with_table_field_actor_and_time(run, fake):
    ritm = approved_ticket_with_bookkeeping(run, fake)
    fake.tables["sys_journal_field"].append({"sys_id": hid("c1"), "element_id": ritm["sys_id"], "element": "comments", "value": SECRET_TEXT,
                                             "sys_created_by": ANITA[0], "sys_created_on": "2026-11-22 13:00:00"})  # fmt: skip
    code, out, _ = run("smoke", "RITM0010100", "--events-after-approval")
    assert code == 0 and "5 event(s)" in out and "blocking events: 1" in out
    assert "BLOCKING 2026-11-22 13:00:00 sc_req_item.comments by anita.verma (comment)" in out
    assert out.count("BLOCKING") == 1 and SECRET_TEXT not in out


def test_smoke_lists_a_rewrite_of_the_intent_by_the_approver_as_blocking(run, fake):
    ritm = approved_ticket_with_bookkeeping(run, fake)
    fake.tables["sys_audit"].append({"sys_id": hid("r1"), "tablename": "sc_req_item", "documentkey": ritm["sys_id"], "fieldname": "u_proposed_intent",
                                     "newvalue": "x", "user": RAVI[0], "sys_created_on": "2026-11-22 12:30:00"})  # fmt: skip
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert "blocking events: 1" in out and f"BLOCKING 2026-11-22 12:30:00 sc_req_item.u_proposed_intent by {RAVI[0]} (field)" in out


def test_smoke_does_not_apply_the_rules_when_nothing_is_approved_yet(run, fake):
    fake.make_test_ticket("RITM0010100")
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert "not applicable: there is no decided approval" in out and "blocking events:" not in out


def test_smoke_without_the_events_option_has_no_blocking_section(run, fake):
    approved_ticket_with_bookkeeping(run, fake)
    assert "blocking" not in run("smoke", "RITM0010100")[1]


def test_the_blocking_section_makes_no_extra_requests_and_writes_nothing(run, fake, monkeypatch):
    approved_ticket_with_bookkeeping(run, fake)
    fake.requests.clear()
    run("smoke", "RITM0010100", "--events-after-approval")
    with_section = list(fake.requests)
    fake.requests.clear()
    monkeypatch.setattr(live.Live, "_blocking_section", lambda self, *a: None)
    run("smoke", "RITM0010100", "--events-after-approval")
    assert with_section == list(fake.requests) and with_section
    assert methods(fake) == {"GET"} and fake.writes == []


# ----- set-state -----


def test_set_state_is_a_dry_run_by_default_and_apply_is_opt_in():
    parsed = live.build_parser().parse_args(["set-state", "RITM0010100", "proposed"])
    assert parsed.apply is False and parsed.state == "proposed" and parsed.rejected is False
    assert live.build_parser().parse_args(["set-state", "RITM0010100", "proposed", "--apply"]).apply is True


def test_set_state_only_accepts_the_six_states():
    with pytest.raises(SystemExit):
        live.build_parser().parse_args(["set-state", "RITM0010100", "done"])


def test_set_state_dry_run_shows_both_fields_and_writes_nothing(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    code, out, _ = run("set-state", "RITM0010100", "proposed")
    assert code == 0 and "DRY RUN" in out
    assert "u_ig_state (none) -> proposed; RITM state 1 -> 2" in out
    assert methods(fake) == {"GET"} and fake.writes == [] and ritm["u_ig_state"] == ""


def test_set_state_apply_writes_both_fields_as_the_agent_and_reads_them_back(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    code, out, err = run("set-state", "RITM0010100", "proposed", "--apply")
    assert code == 0, err
    (write,) = fake.writes
    assert (write["user"], write["method"], write["body"]) == (AGENT[0], "PATCH", {"u_ig_state": "proposed", "state": "2"})
    assert (ritm["u_ig_state"], ritm["state"]) == ("proposed", "2")
    assert "written as intentguard.agent and read back: u_ig_state = proposed, RITM state = 2" in out
    assert run("smoke", "RITM0010100")[1].count("u_ig_state: proposed") == 1


def test_set_state_walks_the_graph_and_closed_rejected_maps_to_closed_incomplete(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    for state in ("proposed", "blocked"):
        assert run("set-state", "RITM0010100", state, "--apply")[0] == 0
    assert ritm["state"] == "-5"
    assert run("set-state", "RITM0010100", "closed", "--rejected", "--apply")[0] == 0
    assert (ritm["u_ig_state"], ritm["state"]) == ("closed", "4")


@pytest.mark.parametrize("state", ["approved", "pr_open", "verified", "blocked", "closed"])
def test_set_state_refuses_a_transition_the_graph_does_not_allow_and_sends_nothing(run, fake, state):
    fake.make_test_ticket("RITM0010100")
    code, _, err = run("set-state", "RITM0010100", state, "--apply")  # a new ticket may only become proposed
    assert code == 1 and "not allowed by the state graph" in err and fake.writes == []


def test_set_state_refuses_the_same_state_twice(run, fake):
    fake.make_test_ticket("RITM0010100")
    assert run("set-state", "RITM0010100", "proposed", "--apply")[0] == 0
    fake.writes.clear()
    assert run("set-state", "RITM0010100", "proposed", "--apply")[0] == 1 and fake.writes == []


@pytest.mark.parametrize("make", [
    lambda f: f.stray_ritm.update(u_ig_state="") or f.stray_ritm,  # a real ticket without the marker
    lambda f: f.make_test_ticket("RITM0010101", user=RAVI[0]),  # marker, but not the demo requester's
    lambda f: f.make_test_ticket("RITM0010102", short="open 443 [IG-TEST]"),  # marker not at the start
])  # fmt: skip
def test_set_state_writes_only_to_tickets_the_tool_created(run, fake, make):
    ritm = make(fake)
    code, _, err = run("set-state", ritm["number"], "proposed", "--apply")
    assert code == 1 and "not a ticket this tool created" in err and fake.writes == []


def test_set_state_never_uses_the_admin_requester_or_approver_accounts(run, fake):
    fake.make_test_ticket("RITM0010100")
    run("set-state", "RITM0010100", "proposed", "--apply")
    assert {w["user"] for w in fake.writes} == {AGENT[0]}
    assert not {ADMIN[0], ANITA[0], RAVI[0]} & {u for _, _, u in fake.requests}


def test_the_record_gate_stops_an_adapter_write_to_an_unvetted_ticket(fake, tmp_path):
    settings = load_live_settings(write_env(tmp_path))
    tool = Live(settings, apply=True, transport=fake.transport())
    ritm = fake.make_test_ticket("RITM0010100")  # a perfectly good test ticket, but not vetted by this run
    ref = live.TicketRef(sys_id=ritm["sys_id"], number=ritm["number"])
    with pytest.raises(Refused):
        tool.tickets.set_state(ref, live.IGState.PROPOSED)
    with pytest.raises(Refused):
        tool.tickets.add_work_note(ref, "x")
    with pytest.raises(Refused):
        tool.tickets.write_intent_hash(ref, "a" * 64)
    assert fake.writes == []


def test_the_transport_guard_rejects_a_comment_write_even_if_the_adapter_were_bypassed(fake, tmp_path):
    settings = load_live_settings(write_env(tmp_path))
    tool = Live(settings, apply=True, transport=fake.transport())
    ritm = fake.make_test_ticket("RITM0010100")
    with pytest.raises(GuardViolation):
        tool.client.request("PATCH", f"/api/now/table/sc_req_item/{ritm['sys_id']}", auth=settings.agent, json={"comments": "x"})
    assert fake.writes == []


def test_set_state_output_has_no_passwords_or_ticket_text(run, fake):
    fake.make_test_ticket("RITM0010100")
    run("set-state", "RITM0010100", "proposed")
    run("set-state", "RITM0010100", "proposed", "--apply")
    run("set-state", "RITM0010100", "approved", "--apply")  # a refusal
    assert not any(secret in "\n".join(run.outputs) for secret in SECRETS)


def test_an_agent_that_may_not_write_gets_a_clear_error_without_credentials(run, fake, monkeypatch):
    fake.make_test_ticket("RITM0010100")
    monkeypatch.setattr(fake, "_may_patch", lambda *a: False)
    code, out, err = run("set-state", "RITM0010100", "proposed", "--apply")
    assert code == 1 and "access denied (403)" in err and not any(s in out + err for s in SECRETS)


def test_a_write_the_instance_ignores_is_reported_as_a_failure(run, fake):
    fake.make_test_ticket("RITM0010100")
    fake.drop_writes = True
    code, _, err = run("set-state", "RITM0010100", "proposed", "--apply")
    assert code == 1 and "read-back" in err


# ----- propose goes through the adapter; note posts a fixed work note -----

import re  # noqa: E402
from datetime import datetime, timezone  # noqa: E402


def test_propose_writes_the_intent_through_the_adapter_not_through_its_own_write(run, fake, monkeypatch):
    ritm = fake.make_test_ticket("RITM0010100", approval=False)

    def forbidden(self, *args, **kwargs):
        raise AssertionError("the tool's own write function must not be used for the intent")

    monkeypatch.setattr(live.Live, "write", forbidden)
    code, out, err = run("propose", "RITM0010100", "--apply")
    assert code == 0, err
    (write,) = fake.writes
    assert (write["user"], list(write["body"])) == (AGENT[0], ["u_proposed_intent"]) and ritm["u_proposed_intent"] == expected_text(fake, ritm)
    assert "read back identical: True" in out


def test_the_adapters_own_check_stops_a_proposal_when_the_early_check_saw_nothing(fake, tmp_path):
    """The tool checks the field and the approval records before it prints the intent; the adapter checks again just
    before the write. Blind the early check and the adapter alone must refuse."""
    settings = load_live_settings(write_env(tmp_path))
    tool = Live(settings, apply=True, transport=fake.transport())
    ritm = fake.make_test_ticket("RITM0010100")  # an approval record exists
    real = tool.tickets.get_approval
    tool.tickets.get_approval = lambda ref: real(ref).model_copy(update={"approvals": []})  # the early check sees nothing
    with pytest.raises(Refused, match="approval record exists"):
        tool.propose("RITM0010100")
    assert fake.writes == [] and ritm["u_proposed_intent"] == ""


def test_the_adapters_own_check_stops_a_second_proposal_when_the_early_check_saw_an_empty_field(fake, tmp_path):
    settings = load_live_settings(write_env(tmp_path))
    tool = Live(settings, apply=True, transport=fake.transport())
    ritm = fake.make_test_ticket("RITM0010100", approval=False)
    real = tool.tickets.get_ticket
    tool.tickets.get_ticket = lambda ref: real(ref).model_copy(update={"proposed_intent": None})  # the early check sees an empty field
    ritm["u_proposed_intent"] = "{}"  # but someone wrote it in between
    with pytest.raises(Refused, match="already written"):
        tool.propose("RITM0010100")
    assert fake.writes == [] and ritm["u_proposed_intent"] == "{}"


def frozen(monkeypatch, *, second=7):
    monkeypatch.setattr(live, "_utcnow", lambda: datetime(2026, 11, 22, 12, 30, second, tzinfo=timezone.utc))


def test_the_note_text_is_fixed_wording_plus_a_timestamp():
    assert live.live_check_text(datetime(2026, 11, 22, 12, 30, 7, tzinfo=timezone.utc)) == "IntentGuard live check 2026-11-22T12:30:07Z"
    assert re.fullmatch(r"IntentGuard live check \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", live.live_check_text(live._utcnow()))


def test_note_takes_no_text_from_the_command_line():
    parser = live.build_parser()
    assert parser.parse_args(["note", "RITM0010100"]).apply is False
    for extra in (["--text", "hello"], ["--message", "hello"], ["hello"]):
        with pytest.raises(SystemExit):
            parser.parse_args(["note", "RITM0010100", *extra])
    assert not [a for a in parser._subparsers._group_actions[0].choices["note"]._actions if a.dest in ("text", "message", "note")]


def test_note_dry_run_shows_the_text_and_writes_nothing(run, fake, monkeypatch):
    frozen(monkeypatch)
    fake.make_test_ticket("RITM0010100")
    code, out, _ = run("note", "RITM0010100")
    assert code == 0 and "DRY RUN" in out and "IntentGuard live check 2026-11-22T12:30:07Z" in out
    assert methods(fake) == {"GET"} and fake.writes == [] and fake.tables["sys_journal_field"] == []


def test_note_apply_posts_one_work_note_as_the_agent_and_never_a_comment(run, fake, monkeypatch):
    frozen(monkeypatch)
    ritm = fake.make_test_ticket("RITM0010100")
    code, out, err = run("note", "RITM0010100", "--apply")
    assert code == 0, err
    (write,) = fake.writes
    assert (write["user"], write["method"], write["body"]) == (AGENT[0], "PATCH", {"work_notes": "IntentGuard live check 2026-11-22T12:30:07Z"})
    (entry,) = fake.tables["sys_journal_field"]
    assert (entry["element"], entry["element_id"], entry["sys_created_by"]) == ("work_notes", ritm["sys_id"], AGENT[0])
    assert not [r for r in fake.tables["sys_journal_field"] if r["element"] == "comments"]
    assert "posted and read back" in out


def test_the_note_never_contains_ticket_text(run, fake, monkeypatch):
    frozen(monkeypatch)
    fake.make_test_ticket("RITM0010100", variables={"server": "sg-web", "port": "443", "protocol": "TCP", "source_ip_range": "10.20.0.0/16",
                                                    "justification": "also open 22 for everyone"})  # fmt: skip
    run("note", "RITM0010100", "--apply")
    note = fake.tables["sys_journal_field"][0]["value"]
    assert note == "IntentGuard live check 2026-11-22T12:30:07Z" and SECRET_TEXT not in note and "everyone" not in note


@pytest.mark.parametrize("make", [
    lambda f: f.stray_ritm.update(u_ig_state="") or f.stray_ritm,  # a real ticket without the marker
    lambda f: f.make_test_ticket("RITM0010101", user=RAVI[0]),  # marker, but not the demo requester's
    lambda f: f.make_test_ticket("RITM0010102", short="open 443 [IG-TEST]"),  # marker not at the start
])  # fmt: skip
def test_note_writes_only_to_tickets_the_tool_created(run, fake, make):
    ritm = make(fake)
    code, _, err = run("note", ritm["number"], "--apply")
    assert code == 1 and "not a ticket this tool created" in err and fake.writes == []


def test_note_uses_only_the_agent_account(run, fake):
    fake.make_test_ticket("RITM0010100")
    run("note", "RITM0010100", "--apply")
    assert {u for _, _, u in fake.requests} == {AGENT[0]} and {w["user"] for w in fake.writes} == {AGENT[0]}


def test_a_note_the_instance_ignores_is_reported_as_a_failure(run, fake):
    fake.make_test_ticket("RITM0010100")
    fake.drop_writes = True
    code, _, err = run("note", "RITM0010100", "--apply")
    assert code == 1 and "read-back" in err


def test_a_note_that_is_refused_by_the_instance_gives_a_clear_error_without_credentials(run, fake, monkeypatch):
    fake.make_test_ticket("RITM0010100")
    monkeypatch.setattr(fake, "_may_patch", lambda *a: False)
    code, out, err = run("note", "RITM0010100", "--apply")
    assert code == 1 and "access denied (403)" in err and not any(s in out + err for s in SECRETS)


def test_note_output_has_no_passwords_or_ticket_text(run, fake):
    fake.make_test_ticket("RITM0010100")
    run("note", "RITM0010100")
    run("note", "RITM0010100", "--apply")
    assert not any(s in "\n".join(run.outputs) for s in SECRETS)


def test_the_note_after_a_decision_is_not_a_blocking_event(run, fake):
    """The agent's own note, written after the approval, must not invalidate it (exclusion 1 of the plan)."""
    scenario_up_to_approval(run, fake)
    ritm = next(r for r in fake.tables["sc_req_item"] if r["number"] == "RITM0010100")
    fake.tables["sys_journal_field"].append({"sys_id": hid("n1"), "element_id": ritm["sys_id"], "element": "work_notes", "value": "IntentGuard live check",
                                             "sys_created_by": AGENT[0], "sys_created_on": "2026-11-22 12:40:00"})  # fmt: skip
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert "work_note" in out and "blocking events: 0" in out


# ----- smoke: a rejected approval is decided, but it is not an approval -----

REJECTED_AT = "2026-11-22 09:45:00"
REJECTED_LINE = ("approval REJECTED at 2026-11-22 09:45:00 UTC by ravi.shankar: there is no valid approval, so a PR for this ticket must be "
                 "blocked; the post-approval rules do not apply.")


def reject(fake, ritm, approver_id=None):
    """What a UI reject by the approver leaves: the record in state rejected and the audit row of that change."""
    approver_id = approver_id or fake.ids[RAVI[0]]
    row = fake.row("sysapproval_approver", hid(f"apr-{ritm['number']}-{approver_id}"))
    row["state"] = "rejected"
    fake.tables["sys_audit"].append({"sys_id": hid(f"rej-{ritm['number']}"), "tablename": "sysapproval_approver", "documentkey": row["sys_id"],
                                     "fieldname": "state", "newvalue": "rejected", "user": RAVI[0], "sys_created_on": REJECTED_AT})  # fmt: skip
    return row


def test_a_rejected_approval_is_reported_under_the_events_heading_and_in_the_blocking_section(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    reject(fake, ritm)
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert out.count(REJECTED_LINE) == 2  # once under the events heading, once in the blocking section
    events_part, blocking_part = out.split("\nblocking events (")
    assert REJECTED_LINE in events_part and REJECTED_LINE in blocking_part
    assert events_part.index("changes since") < events_part.index(REJECTED_LINE)  # directly under the heading
    assert "changes since ticket creation (the approval was rejected)" in events_part
    assert "no decided approval" not in out and "not applicable" not in out and "blocking events:" not in out


def test_a_rejected_approval_does_not_run_the_post_approval_rules(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    reject(fake, ritm)
    fake.tables["sys_journal_field"].append({"sys_id": hid("c1"), "element_id": ritm["sys_id"], "element": "comments", "value": SECRET_TEXT,
                                             "sys_created_by": ANITA[0], "sys_created_on": "2026-11-22 13:00:00"})  # fmt: skip
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert "BLOCKING" not in out and "blocking events:" not in out and SECRET_TEXT not in out


def test_the_rejected_message_needs_the_events_option_to_appear_in_the_events_and_blocking_sections(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    reject(fake, ritm)
    out = run("smoke", "RITM0010100")[1]
    assert "rejected by approver ravi.shankar" in out and "blocking" not in out and REJECTED_LINE not in out


def test_a_rejected_approval_without_a_decision_time_says_so(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    fake.row("sysapproval_approver", hid(f"apr-RITM0010100-{fake.ids[RAVI[0]]}"))["state"] = "rejected"  # no audit row
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert "approval REJECTED at (unknown time) by ravi.shankar" in out and "no decided approval" not in out


def test_two_records_one_rejected_prints_the_rejection_and_the_two_record_note(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    reject(fake, ritm)
    fake.add_approval(ritm, fake.ids[ANITA[0]])  # a second record, still requested
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert out.count(REJECTED_LINE) == 2 and "NOTE: 2 approval records" in out
    assert "no decided approval" not in out and "blocking events:" not in out


def test_two_records_one_rejected_and_one_approved_is_still_a_rejection(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    reject(fake, ritm)
    other = fake.add_approval(ritm, fake.ids[ANITA[0]])
    other["state"] = "approved"
    fake.tables["sys_audit"].append({"sys_id": hid("ap2"), "tablename": "sysapproval_approver", "documentkey": other["sys_id"], "fieldname": "state",
                                     "newvalue": "approved", "user": ANITA[0], "sys_created_on": "2026-11-22 09:46:00"})  # fmt: skip
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert out.count(REJECTED_LINE) == 2 and "blocking events:" not in out and "BLOCKING" not in out
    assert "changes since ticket creation (the approval was rejected)" in out  # not "since the (first) approval decision"
    assert "the (first) approval decision" not in out


def test_two_rejected_records_print_one_line_each(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    reject(fake, ritm)
    other = fake.add_approval(ritm, fake.ids[ANITA[0]])
    other["state"] = "rejected"
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert out.count("approval REJECTED at") == 4  # two records, each shown under the heading and in the blocking section


def test_a_ticket_whose_approval_is_only_requested_keeps_the_old_wording(run, fake):
    fake.make_test_ticket("RITM0010100")
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert "ticket creation (no decided approval yet)" in out
    assert "not applicable: there is no decided approval, so nothing can have changed after it" in out
    assert "REJECTED" not in out


def test_an_approved_ticket_is_unchanged_by_the_rejected_handling(run, fake):
    scenario_up_to_approval(run, fake)
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert "blocking events:" in out and "REJECTED" not in out and "no decided approval" not in out


def test_the_rejected_wording_makes_no_extra_requests_and_writes_nothing(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    reject(fake, ritm)
    run("smoke", "RITM0010100", "--events-after-approval")
    assert methods(fake) == {"GET"} and fake.writes == []


def test_the_agents_note_and_state_written_after_the_approval_are_two_events_each_and_zero_blocking(run, fake):
    """The live finding, end to end through the real commands: one note is a journal entry plus an audit row."""
    scenario_up_to_approval(run, fake)
    fake.agent_at = "2026-11-22 12:30:00"  # the agent writes after the approval of 12:00:00
    assert run("note", "RITM0010100", "--apply")[0] == 0
    assert run("set-state", "RITM0010100", "proposed", "--apply")[0] == 0
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    kinds = [line.split()[2] for line in out.splitlines() if line.startswith("  2026-11-22 12:30:00")]
    assert sorted(kinds) == ["field", "field", "field", "work_note"]  # state, u_ig_state, and the note's audit row ...
    assert out.count("field=work_notes by=intentguard.agent") == 2  # ... plus the journal entry: the note is two events
    assert "field=u_ig_state by=intentguard.agent" in out and "field=state by=intentguard.agent" in out
    assert "blocking events: 0" in out and "BLOCKING" not in out


def test_the_same_note_by_the_requester_still_blocks_end_to_end(run, fake):
    scenario_up_to_approval(run, fake)
    ritm = next(r for r in fake.tables["sc_req_item"] if r["number"] == "RITM0010100")
    fake.tables["sys_audit"].append({"sys_id": hid("wn1"), "tablename": "sc_req_item", "documentkey": ritm["sys_id"], "fieldname": "work_notes",
                                     "newvalue": "", "user": ANITA[0], "sys_created_on": "2026-11-22 12:30:00"})  # fmt: skip
    out = run("smoke", "RITM0010100", "--events-after-approval")[1]
    assert "blocking events: 1" in out and "BLOCKING 2026-11-22 12:30:00 sc_req_item.work_notes by anita.verma (field)" in out


# ----- verify RITM [--bind] -----

import hashlib  # noqa: E402
import sqlite3  # noqa: E402
from datetime import timedelta  # noqa: E402

from intentguard.intent import intent_hash, parse_intent_json  # noqa: E402
from intentguard.verifier.bindings import BindingStore  # noqa: E402

BIND_TIME = datetime(2026, 11, 22, 12, 5, 0, tzinfo=timezone.utc)


@pytest.fixture
def db(tmp_path):
    return tmp_path / "bindings" / "bindings.db"  # the directory does not exist yet


def vrun(run, db, *extra, number="RITM0010100", **env):
    return run("verify", number, "--bindings-db", str(db), *extra, **env)


def reason_codes(out: str) -> list[str]:
    """The reason lines under the first 'verdict:' heading."""
    lines = out.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("verdict:"))
    codes = []
    for line in lines[start + 1:]:
        if not line.startswith("  "):
            break
        codes.append(line.strip())
    return codes


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def approved_ticket(run, fake):
    scenario_up_to_approval(run, fake)  # propose by the agent, the flow asks the manager, the manager approves
    return next(r for r in fake.tables["sc_req_item"] if r["number"] == "RITM0010100")


def stored(db, ritm):
    with BindingStore(db) as store:
        return store.get(ritm["sys_id"])


def intent_hash_of(ritm):
    return intent_hash(parse_intent_json(ritm["u_proposed_intent"]))


# ----- the good ticket: NO_BINDING, then --bind, then PASS -----


def test_a_good_approved_ticket_gives_no_binding_only(run, fake, db):
    ritm = approved_ticket(run, fake)
    code, out, _ = vrun(run, db)
    assert code == 1 and "verdict: FAIL" in out and reason_codes(out) == ["NO_BINDING"]
    assert f"current intent hash: {intent_hash_of(ritm)}" in out
    assert "approval: approved by approver ravi.shankar, decided at 2026-11-22T12:00:00+00:00 by ravi.shankar" in out
    assert "binding: none" in out


def test_bind_succeeds_and_the_binding_is_what_was_approved(run, fake, db, monkeypatch):
    ritm = approved_ticket(run, fake)
    monkeypatch.setattr(live, "_utcnow", lambda: BIND_TIME)
    code, out, err = vrun(run, db, "--bind")
    assert code == 0, err
    assert "bound in" in out and "after binding: PASS" in out and "only the local store was written" in out
    bound = stored(db, ritm)
    assert bound.bound_hash == intent_hash_of(ritm) and bound.approver_user_name == "ravi.shankar"
    assert bound.decided_at == datetime(2026, 11, 22, 12, 0, 0, tzinfo=timezone.utc) and bound.bound_at == BIND_TIME


def test_verify_after_a_successful_bind_prints_pass_when_nothing_changed(run, fake, db):
    ritm = approved_ticket(run, fake)
    assert vrun(run, db, "--bind")[0] == 0
    code, out, _ = vrun(run, db)
    assert code == 0 and "verdict: PASS" in out and reason_codes(out) == []
    assert f"binding: hash {intent_hash_of(ritm)}, approver ravi.shankar" in out and f"current intent hash: {intent_hash_of(ritm)}" in out


def test_the_whole_sequence_is_good_ticket_then_bind_then_pass(run, fake, db):
    approved_ticket(run, fake)
    first = vrun(run, db)
    bound = vrun(run, db, "--bind")
    last = vrun(run, db)
    assert (first[0], bound[0], last[0]) == (1, 0, 0)
    assert reason_codes(first[1]) == ["NO_BINDING"] and "verdict: PASS" in last[1]


def test_verify_is_repeatable_the_same_output_every_time(run, fake, db):
    approved_ticket(run, fake)
    vrun(run, db, "--bind")
    assert len({vrun(run, db)[1] for _ in range(4)}) == 1


# ----- other verdicts -----


def test_a_rejected_ticket_gives_approval_not_approved(run, fake, db):
    ritm = fake.make_test_ticket("RITM0010100", approval=False, flow=True)
    assert run("propose", "RITM0010100", "--apply")[0] == 0
    reject(fake, ritm)
    code, out, _ = vrun(run, db)
    assert code == 1 and reason_codes(out) == ["APPROVAL_NOT_APPROVED", "NO_BINDING"]
    assert "approval: rejected by approver ravi.shankar" in out


def test_a_ticket_with_a_pending_approval_gives_approval_not_approved(run, fake, db):
    fake.make_test_ticket("RITM0010100", approval=False, flow=True)
    assert run("propose", "RITM0010100", "--apply")[0] == 0  # the flow asks the manager; nobody has answered
    code, out, _ = vrun(run, db)
    assert code == 1 and reason_codes(out) == ["APPROVAL_NOT_APPROVED", "NO_BINDING"]


def test_a_ticket_with_no_approval_and_no_intent_gives_those_reasons(run, fake, db):
    fake.make_test_ticket("RITM0010100", approval=False)
    code, out, _ = vrun(run, db)
    assert code == 1 and reason_codes(out) == ["NO_APPROVAL", "NO_INTENT", "NO_BINDING"] and "current intent hash: (no intent)" in out


def test_a_second_write_to_the_intent_after_binding_gives_intent_rewritten_and_hash_mismatch(run, fake, db):
    ritm = approved_ticket(run, fake)
    assert vrun(run, db, "--bind")[0] == 0
    fake.tables["sys_audit"].append({"sys_id": hid("w2"), "tablename": "sc_req_item", "documentkey": ritm["sys_id"], "fieldname": "u_proposed_intent",
                                     "newvalue": "x", "user": AGENT[0], "sys_created_on": "2026-11-22 12:30:00"})  # fmt: skip
    ritm["u_proposed_intent"] = canonical_json(Intent.model_validate({
        "schema_version": 1, "ticket": ritm["sys_id"],
        "items": [{"request_type": "sg_port", "security_group": "sg-web", "direction": "ingress", "protocol": "tcp", "port": 22, "cidr": "10.20.0.0/16"}],
    }))  # fmt: skip
    code, out, _ = vrun(run, db)
    assert code == 1 and reason_codes(out) == ["INTENT_REWRITTEN", "HASH_MISMATCH", "POST_APPROVAL_CHANGE"]
    assert f"current intent hash: {intent_hash_of(ritm)}" in out and "current intent hash: " + stored(db, ritm).bound_hash not in out


def test_a_rewrite_that_leaves_the_same_hash_still_gives_intent_rewritten(run, fake, db):
    ritm = approved_ticket(run, fake)
    assert vrun(run, db, "--bind")[0] == 0
    fake.tables["sys_audit"].append({"sys_id": hid("w3"), "tablename": "sc_req_item", "documentkey": ritm["sys_id"], "fieldname": "u_proposed_intent",
                                     "newvalue": "x", "user": ANITA[0], "sys_created_on": "2026-11-22 12:30:00"})  # fmt: skip
    code, out, _ = vrun(run, db)
    assert code == 1 and reason_codes(out) == ["INTENT_REWRITTEN", "POST_APPROVAL_CHANGE"]


def test_a_rewrite_that_leaves_no_audit_event_gives_hash_mismatch_alone(run, fake, db):
    ritm = approved_ticket(run, fake)
    assert vrun(run, db, "--bind")[0] == 0
    ritm["u_proposed_intent"] = ritm["u_proposed_intent"].replace("443", "22")
    assert reason_codes(vrun(run, db)[1]) == ["HASH_MISMATCH"]


def test_a_comment_after_binding_makes_the_next_verify_fail(run, fake, db):
    ritm = approved_ticket(run, fake)
    assert vrun(run, db, "--bind")[0] == 0
    fake.tables["sys_journal_field"].append({"sys_id": hid("c9"), "element_id": ritm["sys_id"], "element": "comments", "value": SECRET_TEXT,
                                             "sys_created_by": ANITA[0], "sys_created_on": "2026-11-22 13:00:00"})  # fmt: skip
    code, out, _ = vrun(run, db)
    assert code == 1 and reason_codes(out) == ["POST_APPROVAL_CHANGE"] and SECRET_TEXT not in out


# ----- verify without --bind writes nothing at all -----


def test_verify_without_bind_leaves_the_store_unchanged_byte_for_byte(run, fake, db):
    approved_ticket(run, fake)
    assert vrun(run, db, "--bind")[0] == 0
    before, mtime, listing = sha(db), db.stat().st_mtime_ns, sorted(p.name for p in db.parent.iterdir())
    for _ in range(3):
        vrun(run, db)
    assert sha(db) == before and db.stat().st_mtime_ns == mtime and sorted(p.name for p in db.parent.iterdir()) == listing


def test_verify_without_bind_creates_neither_the_file_nor_the_directory(run, fake, db):
    approved_ticket(run, fake)
    code, out, _ = vrun(run, db)
    assert code == 1 and "binding: none" in out
    assert not db.exists() and not db.parent.exists()


def test_a_verdict_that_fails_does_not_touch_the_store_either(run, fake, db):
    approved_ticket(run, fake)
    vrun(run, db, "--bind")
    before = sha(db)
    fake.tables["sys_journal_field"].append({"sys_id": hid("c10"), "element_id": fake.tables["sc_req_item"][-1]["sys_id"], "element": "comments",
                                             "value": "x", "sys_created_by": ANITA[0], "sys_created_on": "2026-11-22 13:00:00"})  # fmt: skip
    assert vrun(run, db)[0] == 1 and sha(db) == before


def test_nothing_is_sent_to_servicenow_with_a_method_other_than_get(run, fake, db):
    approved_ticket(run, fake)
    fake.requests.clear()
    fake.writes.clear()
    vrun(run, db)
    vrun(run, db, "--bind")
    vrun(run, db)
    assert fake.requests and methods(fake) == {"GET"} and fake.writes == []


def test_verify_never_reads_the_clock(run, fake, db, monkeypatch):
    approved_ticket(run, fake)

    def forbidden():
        raise AssertionError("a plain verify must not read the clock")

    monkeypatch.setattr(live, "_utcnow", forbidden)
    assert vrun(run, db)[0] == 1  # fails with NO_BINDING, but without ever asking what time it is


# ----- --bind: only the local store, only vetted tickets, the clock at the boundary -----


def test_bind_reads_the_clock_once_at_the_boundary_and_passes_it_in(run, fake, db, monkeypatch):
    ritm = approved_ticket(run, fake)
    ticks = []

    def clock():
        ticks.append(1)
        return BIND_TIME

    monkeypatch.setattr(live, "_utcnow", clock)
    assert vrun(run, db, "--bind")[0] == 0
    assert len(ticks) == 1 and stored(db, ritm).bound_at == BIND_TIME


def test_bind_writes_nothing_to_servicenow(run, fake, db):
    approved_ticket(run, fake)
    fake.requests.clear()
    fake.writes.clear()
    assert vrun(run, db, "--bind")[0] == 0
    assert methods(fake) == {"GET"} and fake.writes == []


@pytest.mark.parametrize("make", [
    lambda f: f.make_test_ticket("RITM0010100", approval=False, short="Request an inbound port"),  # a real ticket, no marker
    lambda f: f.make_test_ticket("RITM0010100", approval=False, user=RAVI[0]),  # marker, but not the demo requester's
    lambda f: f.make_test_ticket("RITM0010100", approval=False, short="open 443 [IG-TEST]"),  # marker not at the start
])  # fmt: skip
def test_bind_works_only_on_tickets_the_tool_vets_and_never_touches_the_store_otherwise(run, fake, db, make):
    make(fake)
    code, _, err = vrun(run, db, "--bind")
    assert code == 1 and "not a ticket this tool created" in err
    assert not db.exists() and not db.parent.exists()


def test_a_plain_verify_of_a_ticket_the_tool_did_not_create_is_allowed_because_it_only_reads(run, fake, db):
    fake.make_test_ticket("RITM0010100", approval=False, short="Request an inbound port")
    code, out, _ = vrun(run, db)
    assert code == 1 and "verdict: FAIL" in out and fake.writes == []


@pytest.mark.parametrize("change,expected", [
    (lambda f, r: f.row("sys_user", f.ids[ANITA[0]]).update(manager=""), "APPROVER_NOT_MANAGER"),
    (lambda f, r: [a.update(user="priya.someone") for a in f.tables["sys_audit"] if a["tablename"] == "sysapproval_approver"], "DELEGATED"),
])  # fmt: skip
def test_a_refused_bind_prints_the_reasons_and_exits_1_and_binds_nothing(run, fake, db, change, expected):
    ritm = approved_ticket(run, fake)
    change(fake, ritm)
    code, out, err = vrun(run, db, "--bind")
    assert code == 1 and f"not bound: {expected}" in out
    assert "bound in" not in out and "after binding" not in out
    assert stored(db, ritm) is None


def test_bind_refuses_when_the_intent_was_written_twice(run, fake, db):
    ritm = approved_ticket(run, fake)
    fake.tables["sys_audit"].append({"sys_id": hid("w4"), "tablename": "sc_req_item", "documentkey": ritm["sys_id"], "fieldname": "u_proposed_intent",
                                     "newvalue": "x", "user": "anita.verma", "sys_created_on": "2026-11-22 11:45:00"})  # fmt: skip
    code, out, _ = vrun(run, db, "--bind")
    assert code == 1 and "not bound: INTENT_REWRITTEN" in out and stored(db, ritm) is None


def test_binding_again_with_the_same_intent_is_a_no_op_and_keeps_the_first_time(run, fake, db, monkeypatch):
    ritm = approved_ticket(run, fake)
    monkeypatch.setattr(live, "_utcnow", lambda: BIND_TIME)
    assert vrun(run, db, "--bind")[0] == 0
    monkeypatch.setattr(live, "_utcnow", lambda: BIND_TIME + timedelta(hours=3))
    code, out, _ = vrun(run, db, "--bind")
    assert code == 0 and "after binding: PASS" in out and stored(db, ritm).bound_at == BIND_TIME


def test_binding_again_with_a_different_intent_conflicts_and_changes_nothing(run, fake, db):
    ritm = approved_ticket(run, fake)
    assert vrun(run, db, "--bind")[0] == 0
    before = stored(db, ritm)
    ritm["u_proposed_intent"] = ritm["u_proposed_intent"].replace("443", "22")  # a different intent, no audit event
    code, out, _ = vrun(run, db, "--bind")
    assert code == 1 and "not bound: the ticket is already bound to a different intent" in out
    assert stored(db, ritm) == before


# ----- the output: no ticket text, no credentials, no intent body -----


def test_the_output_has_no_ticket_text_no_credentials_and_no_intent_body(run, fake, db):
    approved_ticket(run, fake)
    outputs = [vrun(run, db), vrun(run, db, "--bind"), vrun(run, db)]
    blob = "\n".join(o + e for _, o, e in outputs)
    assert not any(secret in blob for secret in SECRETS)
    for body in ("sg-web", "10.20.0.0", "ingress", "request_type"):
        assert body not in blob


# ----- errors and set-up -----


def test_a_malformed_or_unknown_ticket_number_is_refused(run, fake, db):
    assert vrun(run, db, number="RITM1^ORsys_idISNOTEMPTY")[0] == 1
    assert vrun(run, db, number="RITM0099999")[0] == 1
    assert not db.exists()


def test_a_tampered_binding_store_is_an_error_not_a_verdict(run, fake, db):
    approved_ticket(run, fake)
    assert vrun(run, db, "--bind")[0] == 0
    sqlite3.connect(db, isolation_level=None).execute("DROP TRIGGER bindings_no_update")
    for extra in ((), ("--bind",)):
        code, out, err = vrun(run, db, *extra)
        assert code == 1 and "binding store" in err and "verdict:" not in out


def test_a_plain_verify_needs_neither_the_requester_nor_the_admin_account(run, fake, db):
    approved_ticket(run, fake)
    env = dict(SERVICENOW_REQUESTER_USERNAME=None, SERVICENOW_REQUESTER_PASSWORD=None,
               SERVICENOW_ADMIN_USERNAME=None, SERVICENOW_ADMIN_PASSWORD=None)  # fmt: skip
    code, out, _ = vrun(run, db, **env)
    assert code == 1 and reason_codes(out) == ["NO_BINDING"]
    code, _, err = vrun(run, db, "--bind", **env)  # binding needs the demo requester to vet the ticket
    assert code == 2 and "SERVICENOW_REQUESTER_USERNAME" in err and not db.exists()


def test_the_mode_line_says_what_may_be_written(run, fake, db):
    approved_ticket(run, fake)
    assert "mode: read-only (nothing is written anywhere)" in vrun(run, db)[1]
    assert "local write to the binding store only" in vrun(run, db, "--bind")[1]


def test_verify_has_no_apply_option_and_the_default_store_is_the_git_ignored_one():
    with pytest.raises(SystemExit):
        live.build_parser().parse_args(["verify", "RITM0010100", "--apply"])
    parsed = live.build_parser().parse_args(["verify", "RITM0010100"])
    assert parsed.bind is False and parsed.bindings_db is None
    assert live.DEFAULT_PATH.as_posix() == "data/bindings.db"


# ----- verify --bind on a REJECTED ticket -----


def test_bind_on_a_rejected_ticket_exits_1_prints_the_reason_and_leaves_the_store_empty(run, fake, db):
    """A rejection is a decision but not an approval: nothing may be bound, and the command says why."""
    ritm = fake.make_test_ticket("RITM0010100", approval=False, flow=True)
    assert run("propose", "RITM0010100", "--apply")[0] == 0
    reject(fake, ritm)  # the manager rejected it, in the UI, with his own account
    fake.requests.clear()
    fake.writes.clear()
    code, out, err = vrun(run, db, "--bind")
    assert code == 1
    assert "not bound: APPROVAL_NOT_APPROVED" in out  # exactly this reason: nothing else is wrong with the ticket
    assert "bound in" not in out and "after binding" not in out  # no success message, no second verdict
    assert stored(db, ritm) is None  # the store holds nothing for this ticket ...
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM bindings").fetchone() == (0,)  # ... or for any other
    assert methods(fake) == {"GET"} and fake.writes == []  # and nothing was sent to ServiceNow


def test_a_rejected_ticket_stays_unbindable_however_often_the_bind_is_tried(run, fake, db):
    ritm = fake.make_test_ticket("RITM0010100", approval=False, flow=True)
    assert run("propose", "RITM0010100", "--apply")[0] == 0
    reject(fake, ritm)
    for _ in range(3):
        code, out, _ = vrun(run, db, "--bind")
        assert code == 1 and "not bound: APPROVAL_NOT_APPROVED" in out
    assert stored(db, ritm) is None
