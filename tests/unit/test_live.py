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
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"state": "3"}),
    ("PATCH", f"/api/now/table/sc_req_item/{HEX}", {"u_intent_hash": "a" * 64}),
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
    ritm = fake.make_test_ticket("RITM0010100")
    code, out, _ = run("propose", "RITM0010100")
    assert code == 0 and "DRY RUN" in out and expected_text(fake, ritm) in out
    assert methods(fake) == {"GET"} and ritm["u_proposed_intent"] == ""


def test_propose_apply_writes_exactly_the_model_built_intent_as_the_agent(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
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


def test_propose_refuses_after_a_decided_approval(run, fake):
    ritm = fake.make_test_ticket("RITM0010100")
    fake.row("sysapproval_approver", hid(f"apr-RITM0010100-{fake.ids[RAVI[0]]}"))["state"] = "approved"
    code, _, err = run("propose", "RITM0010100", "--apply")
    assert code == 1 and "invalidate" in err and fake.writes == []


@pytest.mark.parametrize("variables,hidden", [
    ({"server": "sg-web", "port": "70000", "protocol": "TCP", "source_ip_range": "10.20.0.0/16"}, "70000"),
    ({"server": "sg-web", "port": "abc", "protocol": "TCP", "source_ip_range": "10.20.0.0/16"}, "abc"),
    ({"server": "sg-web", "port": "443", "protocol": "TCP", "source_ip_range": "not-a-cidr"}, "not-a-cidr"),
    ({"server": "sg-*", "port": "443", "protocol": "TCP", "source_ip_range": "10.20.0.0/16"}, "sg-*"),
])  # fmt: skip
def test_propose_refuses_variables_that_do_not_form_a_valid_intent_without_echoing_them(run, fake, variables, hidden):
    fake.make_test_ticket("RITM0010100", variables=variables)
    code, out, err = run("propose", "RITM0010100", "--apply")
    assert code == 1 and "valid intent" in err and hidden not in out + err and fake.writes == []


def test_propose_refuses_when_a_variable_is_missing(run, fake):
    fake.make_test_ticket("RITM0010100", variables={"server": "sg-web", "port": "443", "source_ip_range": "10.20.0.0/16"})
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
    fake.make_test_ticket("RITM0010100")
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
