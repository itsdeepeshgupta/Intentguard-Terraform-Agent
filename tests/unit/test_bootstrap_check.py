"""Tests of servicenow/bootstrap.py --check against an in-memory fake. No real ServiceNow is contacted."""

import httpx
import pytest

from servicenow import bootstrap
from servicenow.bootstrap import (
    AGENT_READ_TABLES,
    EVIDENCE_READ_TABLES,
    ApiProblem,
    Check,
    Ctx,
    ReadOnlyClient,
    Status,
    format_report,
    run_checks,
)
from intentguard.config import BootstrapSettings, ConfigError, load_bootstrap_settings, load_settings
from tests.unit.fake_servicenow import ADMIN, AGENT, EVIDENCE, FakeServiceNow

URL = "https://dev12345.service-now.com"
SECRETS = (ADMIN[1], AGENT[1], EVIDENCE[1])


@pytest.fixture
def sn():
    return FakeServiceNow()


def settings(*, evidence=EVIDENCE):
    return BootstrapSettings(
        instance_url=URL, agent_username=AGENT[0], agent_password=AGENT[1],
        admin_username=ADMIN[0], admin_password=ADMIN[1],
        evidence_username=evidence[0] if evidence else "", evidence_password=evidence[1] if evidence else "",
    )  # fmt: skip


def run(sn, *, items=None, expect=None, evidence=EVIDENCE):
    client = ReadOnlyClient(URL, 5.0, sn.transport())
    ctx = Ctx(client, settings(evidence=evidence), items or ["Open Inbound Port"], expect)
    return {c.name: c for c in run_checks(ctx)}  # name -> Check


results_of = run


def status_of(results, name):
    return results[name].status


# ----- A healthy instance -----


def test_healthy_instance_passes_everything_it_can(sn):
    results = results_of(sn)
    failed = {n: c.detail for n, c in results.items() if c.status is Status.FAIL}
    assert failed == {}
    assert status_of(results, "connection and admin authentication") is Status.PASS
    assert status_of(results, "agent account authentication") is Status.PASS
    assert status_of(results, "agent account roles") is Status.PASS
    assert status_of(results, "RITM state choice values") is Status.PASS
    for table in AGENT_READ_TABLES:
        assert status_of(results, f"agent can read {table}") is Status.PASS
    assert status_of(results, "evidence account authentication") is Status.PASS
    for table in EVIDENCE_READ_TABLES:
        assert status_of(results, f"evidence account can read {table}") is Status.PASS
    assert status_of(results, "audit flag on field state (warning only)") is Status.PASS
    assert "decided by the sys_dictionary row on table task" in results["audit flag on field state (warning only)"].detail


def test_every_check_the_task_asks_for_is_present(sn):
    names = set(results_of(sn))
    assert {
        "connection and admin authentication", "agent account authentication", "agent account roles",
        "table sc_req_item exists", "catalog item 'Open Inbound Port' and its variables",
        "custom field u_proposed_intent", "custom field u_intent_hash", "custom field u_ig_state",
        "RITM state choice values", "audit flag on table sc_req_item", "audit flag on table sc_item_option",
        "audit flag on table sysapproval_approver",
    } <= names  # fmt: skip


def test_exit_code_and_report_for_a_healthy_instance(sn, tmp_path, capsys):
    code = bootstrap.main(["--check", "--env-file", write_env(tmp_path)], transport=sn.transport())
    out = capsys.readouterr().out
    assert code == 0 and "0 failed" in out and "[PASS] agent account roles" in out


def write_env(tmp_path, **override):
    values = {
        "SERVICENOW_INSTANCE_URL": URL,
        "SERVICENOW_USERNAME": AGENT[0],
        "SERVICENOW_PASSWORD": AGENT[1],
        "SERVICENOW_ADMIN_USERNAME": ADMIN[0],
        "SERVICENOW_ADMIN_PASSWORD": ADMIN[1],
        "SERVICENOW_EVIDENCE_USERNAME": EVIDENCE[0],
        "SERVICENOW_EVIDENCE_PASSWORD": EVIDENCE[1],
    }
    values.update(override)
    path = tmp_path / ".env"
    path.write_text("\n".join(f"{k}={v}" for k, v in values.items() if v is not None) + "\n", encoding="utf-8")
    return str(path)


# ----- Connection and authentication -----


def test_wrong_admin_password_fails_and_skips_the_rest(sn):
    sn.users["admin"] = "something-else"
    results = results_of(sn)
    assert status_of(results, "connection and admin authentication") is Status.FAIL
    assert "401" in results["connection and admin authentication"].detail
    others = [c for n, c in results.items() if n != "connection and admin authentication"]
    assert others and all(c.status is Status.SKIP for c in others)


def test_hibernating_instance_is_reported_as_such(sn):
    sn.hibernating = True
    detail = results_of(sn)["connection and admin authentication"].detail
    assert "hibernating" in detail


def test_unreachable_instance_fails_without_a_traceback():
    def boom(request):
        raise httpx.ConnectError("name resolution failed")

    client = ReadOnlyClient(URL, 5.0, httpx.MockTransport(boom))
    ctx = Ctx(client, settings(), ["Open Inbound Port"], None)
    results = {c.name: c for c in run_checks(ctx)}
    assert results["connection and admin authentication"].status is Status.FAIL
    assert "ConnectError" in results["connection and admin authentication"].detail


def test_wrong_agent_password_fails_agent_checks_only(sn):
    sn.users["intentguard.agent"] = "rotated"
    results = results_of(sn)
    assert status_of(results, "agent account authentication") is Status.FAIL
    assert status_of(results, "agent account roles") is Status.PASS  # read with the admin account
    assert status_of(results, "agent can read sc_req_item") is Status.SKIP
    assert status_of(results, "table sc_req_item exists") is Status.PASS


def test_agent_authenticated_but_cannot_read_ritms(sn):
    sn.deny.add((AGENT[0], "sc_req_item"))
    results = results_of(sn)
    assert status_of(results, "agent account authentication") is Status.FAIL
    assert "403" in results["agent account authentication"].detail


# ----- Roles -----


@pytest.mark.parametrize("role", ["admin", "approver_user", "security_admin", "impersonator"])
def test_forbidden_roles_fail(sn, role):
    sn.tables["sys_user_has_role"].append({"user": "u-agent", "role.name": role, "inherited": "false"})
    result = results_of(sn)["agent account roles"]
    assert result.status is Status.FAIL and role in result.detail


def test_inherited_forbidden_role_also_fails(sn):
    sn.tables["sys_user_has_role"].append({"user": "u-agent", "role.name": "admin", "inherited": "true"})
    assert results_of(sn)["agent account roles"].status is Status.FAIL


def test_other_users_roles_do_not_count(sn):
    # anita has approver_user in the default data; the agent must not be blamed for it
    assert results_of(sn)["agent account roles"].status is Status.PASS


def test_agent_without_roles_fails(sn):
    sn.tables["sys_user_has_role"] = []
    assert results_of(sn)["agent account roles"].status is Status.FAIL


@pytest.mark.parametrize("field,value,text", [("active", "false", "not active"), ("locked_out", "true", "locked")])
def test_inactive_or_locked_agent_account_fails(sn, field, value, text):
    for row in sn.tables["sys_user"]:
        if row["user_name"] == AGENT[0]:
            row[field] = value
    result = results_of(sn)["agent account roles"]
    assert result.status is Status.FAIL and text in result.detail


def test_missing_agent_user_fails(sn):
    sn.tables["sys_user"] = [r for r in sn.tables["sys_user"] if r["user_name"] != AGENT[0]]
    assert results_of(sn)["agent account roles"].status is Status.FAIL


# ----- Table, catalog item, variables -----


def test_missing_table_definition_fails(sn):
    sn.tables["sys_db_object"] = []
    assert results_of(sn)["table sc_req_item exists"].status is Status.FAIL


def test_catalog_item_variables_are_listed_without_expectations(sn):
    result = results_of(sn)["catalog item 'Open Inbound Port' and its variables"]
    assert result.status is Status.PASS
    assert "not compared" in result.detail.lower()
    for name in ("server", "port", "protocol", "source_ip_range", "business_justification"):
        assert name in result.detail
    assert "old_unused" not in result.detail and "other_item_variable" not in result.detail  # inactive / other item


def test_expected_variables_match(sn):
    expect = {"server", "port", "protocol", "source_ip_range", "business_justification"}
    result = results_of(sn, expect=expect)["catalog item 'Open Inbound Port' and its variables"]
    assert result.status is Status.PASS and "names match" in result.detail


def test_missing_expected_variable_fails(sn):
    result = results_of(sn, expect={"server", "port", "cidr"})["catalog item 'Open Inbound Port' and its variables"]
    assert result.status is Status.FAIL and "cidr" in result.detail


def test_extra_variables_are_reported_but_do_not_fail(sn):
    result = results_of(sn, expect={"server", "port"})["catalog item 'Open Inbound Port' and its variables"]
    assert result.status is Status.PASS and "extra variables" in result.detail


def test_variables_that_come_from_a_variable_set_are_found(sn):
    sn.tables["io_set_item"] = [{"sc_cat_item": "ci-1", "variable_set": "vs-1"}]
    sn.tables["item_option_new"].append(
        {"name": "owner_team", "question_text": "Owner", "type": "6", "mandatory": "false", "active": "true",
         "cat_item": "", "variable_set": "vs-1"}  # fmt: skip
    )
    result = results_of(sn, expect={"owner_team"})["catalog item 'Open Inbound Port' and its variables"]
    assert "owner_team" in result.detail and "1 variable set" in result.detail


@pytest.mark.parametrize("break_it,text", [
    (lambda sn: sn.tables.__setitem__("sc_cat_item", []), "no catalog item"),
    (lambda sn: sn.tables["sc_cat_item"].append({"sys_id": "ci-9", "name": "Open Inbound Port", "active": "true"}), "share this name"),
    (lambda sn: sn.tables["sc_cat_item"][0].update(active="false"), "not active"),
    (lambda sn: sn.tables.__setitem__("item_option_new", []), "no active variables"),
])  # fmt: skip
def test_catalog_item_problems_fail(sn, break_it, text):
    break_it(sn)
    result = results_of(sn)["catalog item 'Open Inbound Port' and its variables"]
    assert result.status is Status.FAIL and text in result.detail


def test_query_special_characters_in_a_catalog_name_are_refused_not_sent(sn):
    name = "Evil^ORname!=x"
    result = results_of(sn, items=[name])[f"catalog item '{name}' and its variables"]
    assert result.status is Status.FAIL
    assert not any("Evil" in path for _, path, _ in sn.requests)


# ----- Custom fields -----


@pytest.mark.parametrize("field", ["u_proposed_intent", "u_intent_hash", "u_ig_state"])
def test_missing_custom_field_fails(sn, field):
    sn.tables["sys_dictionary"] = [r for r in sn.tables["sys_dictionary"] if r["element"] != field]
    results = results_of(sn)
    assert results[f"custom field {field}"].status is Status.FAIL
    others = [n for n in results if n.startswith("custom field ") and n != f"custom field {field}"]
    assert all(results[n].status is Status.PASS for n in others)


def entry(sn, element):
    return next(r for r in sn.tables["sys_dictionary"] if r["element"] == element and r["name"] == "sc_req_item")


def test_short_u_proposed_intent_fails_with_the_reason(sn):
    entry(sn, "u_proposed_intent")["max_length"] = "40"  # the ServiceNow default for a string field
    result = results_of(sn)["custom field u_proposed_intent"]
    assert result.status is Status.FAIL and "40" in result.detail and "4000" in result.detail


def test_wrong_type_and_inactive_custom_field_fail(sn):
    entry(sn, "u_ig_state")["internal_type"] = "integer"
    entry(sn, "u_intent_hash")["active"] = "false"
    results = results_of(sn)
    assert results["custom field u_ig_state"].status is Status.FAIL
    assert results["custom field u_intent_hash"].status is Status.FAIL


# ----- State choices -----


def test_state_choices_missing_a_mapped_value_fail(sn):
    sn.tables["sys_choice"] = [r for r in sn.tables["sys_choice"] if r["value"] != "4"]
    result = results_of(sn)["RITM state choice values"]
    assert result.status is Status.FAIL and "4 (CLOSED_INCOMPLETE)" in result.detail


def test_state_choices_on_sc_req_item_take_precedence_over_task(sn):
    sn.tables["sys_choice"].append({"name": "sc_req_item", "element": "state", "inactive": "false", "value": "1", "label": "Open"})
    result = results_of(sn)["RITM state choice values"]
    assert result.status is Status.FAIL  # only one choice on sc_req_item, so the others are missing
    assert "from sc_req_item" in result.detail


def test_inactive_state_choice_does_not_count(sn):
    for row in sn.tables["sys_choice"]:
        if row["value"] == "-5":
            row["inactive"] = "true"
    assert results_of(sn)["RITM state choice values"].status is Status.FAIL


def test_no_state_choices_at_all_fail(sn):
    sn.tables["sys_choice"] = []
    assert results_of(sn)["RITM state choice values"].status is Status.FAIL


# ----- Audit flags -----


@pytest.mark.parametrize("table", ["sc_req_item", "sc_item_option", "sysapproval_approver"])
def test_audit_off_on_a_table_fails_and_is_never_fixed(sn, table):
    for row in sn.tables["sys_dictionary"]:
        if row["name"] == table and row["element"] == "":
            row["audit"] = "false"
    results = results_of(sn)
    assert results[f"audit flag on table {table}"].status is Status.FAIL
    assert "never enables" in results[f"audit flag on table {table}"].detail
    assert [m for m, _, _ in sn.requests if m != "GET"] == []


def test_missing_table_dictionary_entry_fails(sn):
    sn.tables["sys_dictionary"] = [r for r in sn.tables["sys_dictionary"] if not (r["name"] == "sc_item_option")]
    assert results_of(sn)["audit flag on table sc_item_option"].status is Status.FAIL


def test_audit_evidence_is_reported_but_absence_of_rows_is_not_a_failure(sn):
    sn.tables["sys_audit"] = []
    result = results_of(sn)["audit flag on table sc_req_item"]
    assert result.status is Status.PASS and "no sys_audit rows yet" in result.detail


def test_audit_off_for_a_field_the_design_depends_on_fails(sn):
    entry(sn, "u_proposed_intent")["audit"] = "false"
    result = results_of(sn)["audit flag on the fields the design depends on"]
    assert result.status is Status.FAIL and "u_proposed_intent" in result.detail


def test_state_field_audit_off_is_only_a_warning(sn, tmp_path, capsys):
    for row in sn.tables["sys_dictionary"]:
        if row["name"] == "task" and row["element"] == "state":
            row["audit"] = "false"
    results = results_of(sn)
    assert results["audit flag on field state (warning only)"].status is Status.WARN
    assert results["audit flag on the fields the design depends on"].status is Status.PASS
    assert not [c for c in results.values() if c.status is Status.FAIL]
    detail = results["audit flag on field state (warning only)"].detail
    assert "audit is OFF for state (decided by the sys_dictionary row on table task)" in detail
    code = bootstrap.main(["--check", "--env-file", write_env(tmp_path)], transport=sn.transport())
    out = capsys.readouterr().out
    assert code == 0 and "[WARN] audit flag on field state" in out and "1 warning(s)" in out
    assert "decided by the sys_dictionary row on table task" in out  # the report itself says which row decided


def test_sc_req_item_state_entry_overrides_the_one_on_task(sn):
    sn.tables["sys_dictionary"].append({"name": "sc_req_item", "element": "state", "audit": "false"})
    result = results_of(sn)["audit flag on field state (warning only)"]
    assert result.status is Status.WARN
    assert "decided by the sys_dictionary row on table sc_req_item" in result.detail and "table task" not in result.detail


def test_the_sc_req_item_row_wins_in_the_other_direction_too(sn):
    """Audit on for sc_req_item, off on task: the sc_req_item row decides, so it passes, and says so."""
    for row in sn.tables["sys_dictionary"]:
        if row["name"] == "task" and row["element"] == "state":
            row["audit"] = "false"
    sn.tables["sys_dictionary"].append({"name": "sc_req_item", "element": "state", "audit": "true"})
    result = results_of(sn)["audit flag on field state (warning only)"]
    assert result.status is Status.PASS
    assert "audit on for state (decided by the sys_dictionary row on table sc_req_item)" in result.detail


def test_the_order_of_the_dictionary_rows_does_not_decide_which_row_wins(sn):
    sn.tables["sys_dictionary"].insert(0, {"name": "sc_req_item", "element": "state", "audit": "false"})  # listed first
    first = results_of(sn)["audit flag on field state (warning only)"].detail
    sn.tables["sys_dictionary"].pop(0)
    sn.tables["sys_dictionary"].append({"name": "sc_req_item", "element": "state", "audit": "false"})  # listed last
    last = results_of(sn)["audit flag on field state (warning only)"].detail
    assert first == last and "table sc_req_item" in first


def test_missing_state_dictionary_entry_is_a_warning_too(sn):
    sn.tables["sys_dictionary"] = [r for r in sn.tables["sys_dictionary"] if r["element"] != "state"]
    result = results_of(sn)["audit flag on field state (warning only)"]
    assert result.status is Status.WARN
    assert "no sys_dictionary entry for state on sc_req_item or on task" in result.detail


def test_custom_fields_audit_off_still_fails_when_state_is_fine(sn):
    entry(sn, "u_ig_state")["audit"] = "false"
    results = results_of(sn)
    assert results["audit flag on the fields the design depends on"].status is Status.FAIL
    assert results["audit flag on field state (warning only)"].status is Status.PASS


# ----- Agent read access -----


def test_agent_denied_on_one_table_fails_only_that_table(sn):
    sn.deny.add((AGENT[0], "sc_item_option"))
    results = results_of(sn)
    assert results["agent can read sc_item_option"].status is Status.FAIL
    assert results["agent can read sc_req_item"].status is Status.PASS


def test_agent_probe_list_no_longer_includes_the_evidence_tables(sn):
    names = set(results_of(sn))
    assert not {f"agent can read {t}" for t in EVIDENCE_READ_TABLES} & names


# ----- Evidence account -----


@pytest.mark.parametrize("table", EVIDENCE_READ_TABLES)
def test_evidence_account_reading_the_evidence_tables_passes(sn, table):
    assert results_of(sn)[f"evidence account can read {table}"].status is Status.PASS


def test_evidence_probes_run_as_the_evidence_account_not_the_agent(sn):
    results_of(sn)
    users = {u for _, p, u in sn.requests if any(t in p.split("/") for t in EVIDENCE_READ_TABLES)}
    assert EVIDENCE[0] in users and AGENT[0] not in users


def test_without_an_evidence_account_the_agent_is_probed_and_the_failure_explains_the_remedy(sn):
    results = results_of(sn, evidence=None)  # defaults to the agent, which gets 404 on these tables
    for table in EVIDENCE_READ_TABLES:
        result = results[f"evidence account can read {table}"]
        assert result.status is Status.FAIL and "404" in result.detail and "SERVICENOW_EVIDENCE_USERNAME" in result.detail
    assert "no evidence account set" in results["evidence account authentication"].detail


def test_evidence_account_denied_on_one_table_fails_only_that_table(sn):
    sn.deny.add((EVIDENCE[0], "sys_audit"))
    results = results_of(sn)
    assert results["evidence account can read sys_audit"].status is Status.FAIL
    assert results["evidence account can read sys_journal_field"].status is Status.PASS


def test_wrong_evidence_password_is_one_clear_failure(sn):
    sn.users[EVIDENCE[0]] = "rotated"
    results = results_of(sn)
    assert results["evidence account authentication"].status is Status.FAIL
    assert "401" in results["evidence account authentication"].detail
    assert not any(n.startswith("evidence account can read") for n in results)


def test_empty_evidence_table_is_skipped_not_failed(sn):
    sn.tables["sys_audit_delete"] = []
    result = results_of(sn)["evidence account can read sys_audit_delete"]
    assert result.status is Status.SKIP and "empty" in result.detail


def test_row_level_denial_shows_as_not_found(sn):
    sn.tables["sys_journal_field"][0]["sys_id"] = "visible-to-admin-only"
    sn.deny.add((EVIDENCE[0], "sys_journal_field"))
    assert results_of(sn)["evidence account can read sys_journal_field"].status is Status.FAIL


# ----- Session cookies must not change who is acting -----


def test_a_session_cookie_from_one_account_does_not_leak_into_the_next_request(sn):
    """Regression: the real instance sets a session cookie that then wins over Basic credentials. With a shared
    cookie jar the admin account's calls after the agent's ran as the agent and saw 0 users."""
    client = ReadOnlyClient(URL, 5.0, sn.transport())
    bootstrap.table_get(client, "sc_req_item", AGENT, fields="sys_id", limit=1)
    page = bootstrap.table_get(client, "sys_user", ADMIN, query="user_name=intentguard.agent", fields="sys_id", limit=2)
    assert len(page.rows) == 1
    assert [u for _, _, u in sn.requests] == [AGENT[0], ADMIN[0]]


def test_the_fake_really_lets_a_cookie_win_so_the_regression_test_can_fail(sn):
    with httpx.Client(transport=sn.transport(), base_url=URL) as plain:  # a normal client keeps cookies
        plain.get("/api/now/table/sc_req_item", auth=AGENT)
        plain.get("/api/now/table/sc_req_item", auth=ADMIN)
    assert [u for _, _, u in sn.requests] == [AGENT[0], AGENT[0]]


# ----- Read-only guarantee -----


def test_only_get_requests_on_the_table_api_are_ever_sent(sn):
    sn.deny.add((EVIDENCE[0], "sys_audit"))
    entry(sn, "u_ig_state")["audit"] = "false"
    results_of(sn)
    assert sn.requests, "the check should have made requests"
    assert {m for m, _, _ in sn.requests} == {"GET"}
    assert all(p.startswith("/api/now/table/") for _, p, _ in sn.requests)


@pytest.mark.parametrize("method", ["post", "put", "patch", "delete"])
def test_client_refuses_every_write_method(sn, method):
    client = ReadOnlyClient(URL, 5.0, sn.transport())
    with pytest.raises(RuntimeError, match="read-only"):
        getattr(client._client, method)("/api/now/table/sc_req_item", auth=ADMIN)
    assert sn.requests == []


@pytest.mark.parametrize("path", ["/api/now/stats/incident", "/login.do", "/api/now/import/x", "/xmlhttp.do"])
def test_client_refuses_paths_outside_the_table_api(sn, path):
    client = ReadOnlyClient(URL, 5.0, sn.transport())
    with pytest.raises(RuntimeError, match="read-only"):
        client.get(path, auth=ADMIN)
    assert sn.requests == []


def test_client_does_not_follow_redirects(sn):
    def redirect(request):
        return httpx.Response(302, headers={"location": "https://elsewhere.example/login"})

    client = ReadOnlyClient(URL, 5.0, httpx.MockTransport(redirect))
    ctx = Ctx(client, settings(), ["Open Inbound Port"], None)
    assert run_checks(ctx)[0].status is Status.FAIL


def test_no_enable_audit_option_exists():
    help_text = bootstrap.build_parser().format_help()
    assert "--enable-audit" not in help_text
    assert not hasattr(bootstrap, "enable_audit")


# ----- Passwords are never printed -----


def all_output(capsys):
    captured = capsys.readouterr()
    return captured.out + captured.err


@pytest.mark.parametrize("scenario", ["healthy", "admin_401", "agent_401", "hibernating", "audit_off", "forbidden"])
def test_passwords_never_appear_in_output(sn, tmp_path, capsys, scenario):
    if scenario == "admin_401":
        sn.users["admin"] = "different"
    elif scenario == "agent_401":
        sn.users["intentguard.agent"] = "different"
    elif scenario == "hibernating":
        sn.hibernating = True
    elif scenario == "audit_off":
        entry(sn, "u_ig_state")["audit"] = "false"
    elif scenario == "forbidden":
        sn.deny.add((AGENT[0], "sc_req_item"))
    bootstrap.main(["--check", "--env-file", write_env(tmp_path)], transport=sn.transport())
    text = all_output(capsys)
    assert text
    for secret in SECRETS + ("different",):
        assert secret not in text


def test_evidence_settings_are_optional_and_default_to_the_agent(tmp_path):
    path = write_env(tmp_path, SERVICENOW_EVIDENCE_USERNAME=None, SERVICENOW_EVIDENCE_PASSWORD=None)
    loaded = load_bootstrap_settings(path)
    assert loaded.evidence_username == "" and loaded.evidence_credentials == AGENT
    assert load_settings(path).evidence_credentials == AGENT


def test_evidence_settings_are_read_from_the_env_file(tmp_path):
    path = write_env(tmp_path)
    assert load_bootstrap_settings(path).evidence_credentials == EVIDENCE
    assert load_settings(path).evidence_credentials == EVIDENCE


@pytest.mark.parametrize("missing", ["SERVICENOW_EVIDENCE_USERNAME", "SERVICENOW_EVIDENCE_PASSWORD"])
def test_half_an_evidence_account_is_a_configuration_error(tmp_path, missing):
    path = write_env(tmp_path, **{missing: None})
    with pytest.raises(ConfigError, match="together"):
        load_settings(path)
    with pytest.raises(ConfigError, match="together"):
        load_bootstrap_settings(path)


def test_evidence_password_is_not_in_any_repr(tmp_path):
    path = write_env(tmp_path)
    assert EVIDENCE[1] not in repr(load_settings(path)) + repr(load_bootstrap_settings(path))


def test_settings_repr_hides_passwords():
    text = repr(settings()) + str(settings())
    assert not any(secret in text for secret in SECRETS)


def test_a_failing_check_report_does_not_carry_passwords_either():
    report = format_report([Check("x", Status.FAIL, "boom")])
    assert "boom" in report and not any(s in report for s in SECRETS)


def test_api_problem_messages_are_safe(sn):
    sn.users["admin"] = "different"
    client = ReadOnlyClient(URL, 5.0, sn.transport())
    with pytest.raises(ApiProblem) as caught:
        bootstrap.table_get(client, "sys_user", ("admin", "SECRET-IN-REQUEST"))
    assert "SECRET-IN-REQUEST" not in str(caught.value)


# ----- Command line and configuration -----


def test_missing_env_file_tells_exactly_what_to_put_in_it_and_calls_nothing(tmp_path, capsys):
    def must_not_be_called(request):
        raise AssertionError("no request may be made without configuration")

    code = bootstrap.main(["--check", "--env-file", str(tmp_path / "nope.env")], transport=httpx.MockTransport(must_not_be_called))
    captured = capsys.readouterr()
    assert code == 2 and captured.out == ""
    for name in bootstrap.REQUIRED_ENV:
        assert name in captured.err


def test_incomplete_env_file_is_a_configuration_problem(tmp_path, capsys):
    path = write_env(tmp_path, SERVICENOW_ADMIN_PASSWORD=None)
    assert bootstrap.main(["--check", "--env-file", path]) == 2
    err = capsys.readouterr().err
    assert "SERVICENOW_ADMIN_PASSWORD" in err and ADMIN[1] not in err


def test_http_instance_url_is_refused(tmp_path, capsys):
    path = write_env(tmp_path, SERVICENOW_INSTANCE_URL="http://dev12345.service-now.com")
    assert bootstrap.main(["--check", "--env-file", path]) == 2


def test_check_flag_is_required():
    with pytest.raises(SystemExit) as caught:
        bootstrap.main([])
    assert caught.value.code == 2


def test_failures_give_exit_code_1(sn, tmp_path, capsys):
    entry(sn, "u_ig_state")["max_length"] = "2"
    code = bootstrap.main(["--check", "--env-file", write_env(tmp_path)], transport=sn.transport())
    out = capsys.readouterr().out
    assert code == 1 and "[FAIL] custom field u_ig_state" in out


def test_expect_variables_option_is_applied(sn, tmp_path, capsys):
    code = bootstrap.main(["--check", "--env-file", write_env(tmp_path), "--expect-variables", "server,nope"], transport=sn.transport())
    assert code == 1 and "nope" in capsys.readouterr().out


def test_catalog_item_option_is_applied_and_repeatable(sn, tmp_path, capsys):
    code = bootstrap.main(["--check", "--env-file", write_env(tmp_path), "--catalog-item", "Open Inbound Port",
                           "--catalog-item", "Add User To Group"], transport=sn.transport())  # fmt: skip
    out = capsys.readouterr().out
    assert code == 1
    assert "[PASS] catalog item 'Open Inbound Port'" in out
    assert "[FAIL] catalog item 'Add User To Group'" in out
