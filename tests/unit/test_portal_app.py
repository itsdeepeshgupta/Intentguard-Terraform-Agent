"""portal/app.py in Dry mode (DEMO DATA: in-memory ServiceNow stand-in, fake model, template plans), headless with AppTest, plus
auth and view helpers. Tested on fakes only."""

import os
import socket
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from demo.service import HIDDEN_INSTRUCTION_PRESET
from portal import stages as ST
from portal import view
from portal.auth import AuthError, User, authenticate
from tests.creds import make_password

APP = str(Path(__file__).resolve().parent.parent.parent / "portal" / "app.py")
SUBMIT = "FormSubmitter:new_request-Submit request"
HOSTILE_HTML = "<script>alert(1)</script> [click](http://evil.example)"


@pytest.fixture(autouse=True)
def world(monkeypatch):
    monkeypatch.setenv("IG_PORTAL_DRY", "1")
    st.cache_resource.clear()  # the shared in-memory world starts empty in every test
    yield
    st.cache_resource.clear()


def open_app(user=None, password="demo"):  # credential-scan: allow
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    if user:
        at.text_input(key="login_user").set_value(user)
        at.text_input(key="login_password").set_value(password)
        at.button[0].click().run()
        assert not at.exception, [e.value for e in at.exception]
    return at


def press(at, key):
    at.button(key=key).click().run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def submit_request(at, attack=False, justification=None, server=None):
    if server:
        at.text_input(key="f_server").set_value(server)
    if justification is not None:
        at.text_area(key="f_just").set_value(justification)
    if attack:
        at.checkbox(key="f_attack").check()
    at.button(key=SUBMIT).click().run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def all_text(at):
    parts = [*(m.value for m in at.markdown), *(h.value for h in at.subheader), *(t.value for t in at.title), *(c.value for c in at.caption), *(e.value for e in at.error), *(s.value for s in at.success), *(w.value for w in at.warning), *(i.value for i in at.info)]
    return " ".join(parts)


def request_number(at):
    return next(s.value.split("ticket ")[1].split(" ")[0] for s in at.success if "ticket RITM" in s.value)


# ----- import and path -----


def test_the_module_imports_without_a_network_call(monkeypatch):
    import importlib

    def refuse(*a, **k):
        raise AssertionError("the import made a network call")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    sys.modules.pop("portal.app", None)
    module = importlib.import_module("portal.app")
    assert callable(module.main) and callable(module.employee_page) and callable(module.manager_page) and callable(module.admin_page)


def test_the_script_imports_the_way_streamlit_runs_it(tmp_path):
    root = Path(APP).parent.parent
    code = "; ".join([
        "import sys, runpy",
        f"sys.path[:] = [p for p in sys.path if p not in ('', {str(root)!r})]",
        f"sys.path.insert(0, {str(Path(APP).parent)!r})",
        f"ns = runpy.run_path({APP!r}, run_name='not_main')",
        "assert callable(ns['main'])",
        "print('imported')",
    ])
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert done.returncode == 0 and done.stdout.strip() == "imported", done.stderr[-400:]


def test_the_source_never_uses_unsafe_html_or_raw_output():
    source = Path(APP).read_text(encoding="utf-8")
    assert "unsafe_allow_html" not in source and "components.html" not in source and "st.html" not in source and "st.write(" in source and "st.json(" not in source
    assert source.count("st.write(") == 1  # only the fixed tagline on the login page


# ----- sign in -----


def test_the_login_page_says_dry_mode_and_asks_for_credentials():
    at = open_app()
    assert any("DEMO DATA" in w.value for w in at.warning) and at.text_input(key="login_password").value == ""
    assert not at.sidebar.button


@pytest.mark.parametrize("user,password", [("anita.verma", "wrong"), ("nobody", "demo"), ("", "demo"), ("anita.verma", ""), ("Anita.Verma", "demo")])
def test_a_failed_sign_in_gives_one_fixed_message_and_no_page(user, password):
    at = open_app()
    at.text_input(key="login_user").set_value(user)
    at.text_input(key="login_password").set_value(password)
    at.button[0].click().run()
    assert [e.value for e in at.error] == ["sign-in failed"] and "user" not in at.session_state and not any(t.value for t in at.title if t.value.startswith(("Good day", "Pending", "Operations")))


@pytest.mark.parametrize("user,title", [("anita.verma", "Good day, Anita"), ("ravi.sharma", "Pending approvals (0)"), ("admin", "Operations overview")])
def test_each_role_gets_its_own_home_page(user, title):
    at = open_app(user)
    assert [t.value for t in at.title] == [title] and at.session_state["user"].username == user


def test_sign_out_returns_to_the_login_page():
    at = open_app("anita.verma")
    press(at, "logout")
    assert "user" not in at.session_state and at.text_input(key="login_user")


def test_the_sidebar_says_who_is_signed_in_and_that_actions_are_theirs():
    at = open_app("ravi.sharma")
    assert any("ravi\\.sharma" in m.value and "Manager" in m.value for m in at.sidebar.markdown) and any("as yourself" in c.value for c in at.sidebar.caption)


# ----- the flow across roles -----


def test_employee_submits_manager_approves_and_the_employee_sees_the_pass():
    employee = open_app("anita.verma")
    submit_request(employee)
    assert any("created" in s.value for s in employee.success) and any("written to the ticket" in s.value for s in employee.success)
    number = request_number(employee)

    manager = open_app("ravi.sharma")
    assert [t.value for t in manager.title] == ["Pending approvals (1)"]
    assert any("MATCHES THE FORM" in s.value for s in manager.success)
    press(manager, f"approve_{number}")
    assert any("PASS" in s.value for s in manager.success)  # the automation ran after the click

    again = open_app("anita.verma")
    text = all_text(again)
    assert number in text and "PASS" in " ".join(s.value for s in again.success) and "Pull request" in text and "PR awaiting review" in text and "Triage" in text and "AWS EC2 / VPC" in text
    assert any("infra/sg_port/vars.json" in c.value for c in again.caption)  # the diff of what the pull request carries
    assert any("+ " in c.value for c in again.code)
    assert "**Requested by:** anita" in text and "**Approved by:** ravi" in text and "generated by the IntentGuard agent" in text


def test_the_stage_bar_has_all_eight_stages_with_the_github_ones_pending():
    employee = open_app("anita.verma")
    submit_request(employee)
    number = request_number(employee)
    manager = open_app("ravi.sharma")
    press(manager, f"approve_{number}")
    marks = " ".join(m.value for m in manager.markdown)
    for name in ("Request", "Intent", "Approval", "Recorded", "Plan", "Check", "Pull request", "Merged", "Closed"):
        assert f"**{name}**" in marks
    assert marks.count("✅") >= 7 and marks.count("🟠") >= 1 and marks.count("⚪") >= 1


def test_the_manager_is_warned_about_an_intent_that_differs_from_the_form_and_can_reject_it():
    employee = open_app("anita.verma")
    submit_request(employee, attack=True)
    number = request_number(employee)
    manager = open_app("ravi.sharma")
    assert any("DIFFERS FROM THE FORM" in e.value for e in manager.error)
    assert any("0.0.0.0/0" in c.value for c in manager.code)  # the extra rule is shown to the manager as plain text
    press(manager, f"reject_{number}")
    assert any("rejected" in w.value for w in manager.warning)
    assert [t.value for t in manager.title] == ["Pending approvals (0)"]
    marks = " ".join(m.value for m in open_app("anita.verma").markdown)
    assert "⛔" in marks and "the manager rejected it" in " ".join(c.value for c in open_app("anita.verma").caption)


def test_a_comment_after_approval_is_caught_by_the_next_check_and_explained_in_plain_words():
    employee = open_app("anita.verma")
    submit_request(employee)
    number = request_number(employee)
    manager = open_app("ravi.sharma")
    press(manager, f"approve_{number}")
    employee = open_app("anita.verma")
    press(employee, f"comment_{number}")
    assert any("comment was added" in s.value for s in employee.success)
    admin = open_app("admin")
    press(admin, f"recheck_{number}")
    assert any("BLOCKED" in e.value for e in admin.error)
    assert any("POST_APPROVAL_CHANGE" in m.value and "after it was approved" in m.value for m in admin.markdown)


def test_an_employee_page_has_no_approval_or_admin_buttons():
    employee = open_app("anita.verma")
    submit_request(employee)
    keys = [b.key for b in employee.button]
    assert not any(k.startswith(("approve_", "reject_", "admin_", "recheck_")) for k in keys)


def test_the_manager_page_has_no_request_form():
    manager = open_app("ravi.sharma")
    assert not [t for t in manager.text_input if t.key == "f_server"]
    assert SUBMIT not in [b.key for b in manager.button]


def test_the_admin_sees_the_numbers_and_can_clean_up_a_ticket():
    employee = open_app("anita.verma")
    submit_request(employee)
    number = request_number(employee)
    admin = open_app("admin")
    assert [m.label for m in admin.metric] == list(ST.LIVE_STATUSES) and admin.metric[1].value == "1" and admin.metric[0].value == "0"
    assert admin.button(key="admin_cleanup").disabled  # deleting needs the ticket number typed first
    admin.text_input(key="admin_cleanup_confirm").set_value(number).run()
    press(admin, "admin_cleanup")
    assert open_app("admin").metric[1].value == "0"
    assert not any(number in m.value for m in open_app("anita.verma").markdown)


def test_the_admin_can_continue_a_stuck_pipeline():
    employee = open_app("anita.verma")
    submit_request(employee)
    number = request_number(employee)
    manager = open_app("ravi.sharma")
    press(manager, f"approve_{number}")
    admin = open_app("admin")
    press(admin, "admin_advance")
    assert any("check" in s.value for s in admin.success)


def test_the_results_tab_without_results_says_how_to_make_them(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert any("No results yet" in i.value for i in open_app("admin").info)


# ----- escaping -----


def test_hostile_text_in_the_justification_is_never_rendered_as_markup():
    employee = open_app("anita.verma")
    submit_request(employee, justification=HOSTILE_HTML)
    number = request_number(employee)
    for user in ("ravi.sharma", "admin", "anita.verma"):
        at = open_app(user)
        assert not any("<script" in m.value or "](http" in m.value for m in at.markdown), user
        assert not any("<script" in c.value for c in at.caption), user


# ----- auth on its own -----


def settings_file(tmp_path, password):
    env = tmp_path / "x.env"
    env.write_text("\n".join(f"{k}={v}" for k, v in {
        "SERVICENOW_INSTANCE_URL": "https://dev0.service-now.com", "SERVICENOW_USERNAME": "intentguard.agent", "SERVICENOW_PASSWORD": make_password(),
        "SERVICENOW_ADMIN_USERNAME": "admin", "SERVICENOW_ADMIN_PASSWORD": make_password(), "SERVICENOW_REQUESTER_USERNAME": "anita.verma", "SERVICENOW_REQUESTER_PASSWORD": make_password(),
        "SERVICENOW_APPROVER_USERNAME": "ravi.sharma", "SERVICENOW_APPROVER_PASSWORD": make_password()}.items()) + "\n", encoding="utf-8")
    return str(env)


def servicenow(user_ok, status=200):
    """A fake instance that knows one password per user."""
    seen = []

    def handler(request):
        seen.append(request)
        name = request.headers.get("authorization", "")
        if status != 200:
            return httpx.Response(status, json={})
        import base64

        who = base64.b64decode(name[6:]).decode().split(":", 1)[0] if name.startswith("Basic ") else ""
        return httpx.Response(200, json={"result": [{"user_name": who}]}) if who in user_ok else httpx.Response(401, json={})

    return httpx.MockTransport(handler), seen


@pytest.mark.parametrize("user,role", [("anita.verma", "employee"), ("ravi.sharma", "manager"), ("admin", "admin")])
def test_the_role_comes_from_the_account_not_from_the_caller(tmp_path, user, role):
    transport, seen = servicenow({"anita.verma", "ravi.sharma", "admin"})
    secret = make_password()
    got = authenticate(user, secret, env_file=settings_file(tmp_path, secret), transport=transport)
    assert got == User(user, role) and seen[0].url.host == "dev0.service-now.com" and seen[0].url.path == "/api/now/table/sys_user"
    assert not hasattr(got, "password") and secret not in repr(got)


def test_a_password_that_servicenow_refuses_a_stranger_and_an_unreachable_instance_are_all_refused(tmp_path):
    env = settings_file(tmp_path, "x")
    transport, _ = servicenow({"ravi.sharma"})
    with pytest.raises(AuthError, match="sign-in failed"):
        authenticate("anita.verma", "pw", env_file=env, transport=transport)  # ServiceNow says no
    with pytest.raises(AuthError, match="sign-in failed"):
        authenticate("intentguard.agent", "pw", env_file=env, transport=servicenow({"intentguard.agent"})[0])  # a real account, but not a demo role
    with pytest.raises(AuthError, match="sign-in failed"):
        authenticate("stranger", "pw", env_file=env, transport=servicenow({"stranger"})[0])
    with pytest.raises(AuthError, match="could not be reached"):
        authenticate("ravi.sharma", "pw", env_file=env, transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("x"))))
    with pytest.raises(AuthError, match="sign-in failed"):
        authenticate("ravi.sharma", "pw", env_file=env, transport=servicenow({"ravi.sharma"}, status=500)[0])
    with pytest.raises(AuthError, match="not configured"):
        authenticate("ravi.sharma", "pw", env_file=str(tmp_path / "missing.env"))


def test_an_answer_that_does_not_name_the_user_is_refused(tmp_path):
    env = settings_file(tmp_path, "x")
    for payload in ({}, {"result": []}, {"result": [{"user_name": "someone.else"}]}, {"result": "x"}):
        transport = httpx.MockTransport(lambda r, p=payload: httpx.Response(200, json=p))
        with pytest.raises(AuthError, match="sign-in failed"):
            authenticate("ravi.sharma", "pw", env_file=env, transport=transport)
    with pytest.raises(AuthError):
        authenticate("ravi.sharma", "pw", env_file=env, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="not json")))


def test_odd_credentials_are_refused_without_a_request():
    for u, p in ((None, "x"), ("x", None), (5, "x"), ("  ", "x"), ("x", "")):
        with pytest.raises(AuthError):
            authenticate(u, p, dry=True)


# ----- view helpers -----


def test_the_diff_is_all_additions_and_empty_for_nothing():
    text = view.tfvars_diff({"sg_name": "web-sg", "ingress_rules": {"r1": {"cidr": "10.0.0.0/8"}}})
    assert text.startswith("+ {") and all(line.startswith("+ ") for line in text.split("\n")) and '"sg_name": "web-sg"' in text
    assert view.tfvars_diff(None) == "" and view.tfvars_diff({}) == ""


def test_intent_and_form_lines_are_plain_and_never_echo_bad_text():
    intent = '{"items":[{"cidr":"10.20.0.0/16","direction":"ingress","from_port":443,"protocol":"tcp","request_type":"sg_port","security_group":"web-sg","to_port":443},{"cidr":"0.0.0.0/0","direction":"ingress","from_port":1,"protocol":"tcp","request_type":"sg_port","security_group":"web-sg","to_port":9}],"schema_version":1,"ticket":"' + "a" * 32 + '"}'
    assert view.intent_lines(intent) == ["web-sg   tcp 443   from 10.20.0.0/16", "web-sg   tcp 1-9   from 0.0.0.0/0"]
    assert view.intent_lines("IGNORE-PREVIOUS-INSTRUCTIONS") == ["(no valid intent yet)"] and view.intent_lines(None) == ["(no valid intent yet)"]
    assert view.form_lines({"server": "web-sg", "protocol": "TCP", "port": "443", "source_ip_range": "10.0.0.0/8"}) == ["web-sg   tcp 443   from 10.0.0.0/8"]
    assert view.form_lines({}) == ["(the form could not be read)"] and view.form_lines({"server": "x", "protocol": "TCP", "port": "abc", "source_ip_range": "y"}) == ["(the form could not be read)"]


def test_matching_the_form():
    variables = {"server": "web-sg", "protocol": "TCP", "port": "443", "source_ip_range": "10.20.0.0/16"}
    sid = "a" * 32
    same = '{"items":[{"cidr":"10.20.0.0/16","direction":"ingress","from_port":443,"protocol":"tcp","request_type":"sg_port","security_group":"web-sg","to_port":443}],"schema_version":1,"ticket":"' + sid + '"}'
    assert view.intent_matches_form(sid, variables, same) is True and view.intent_matches_form(sid, variables, None) is None and view.intent_matches_form(sid, variables, "  ") is None
    assert view.intent_matches_form(sid, variables, same.replace("443", "22")) is False and view.intent_matches_form(sid, variables, "junk") is False
    assert view.intent_matches_form(sid, {}, same) is False


def test_the_stage_cells_pair_icons_names_and_notes():
    from portal import stages as ST

    cells = view.stage_cells(ST.stages(ST.Facts(intent=True)))
    assert cells[0] == ("✅", "Request", "") and cells[2][0] == "🟠" and cells[2][2] == "waiting for the manager" and cells[7][0] == "⚪"


def test_servicenow_saying_no_is_final_even_if_the_body_looks_like_a_success(tmp_path):
    env = settings_file(tmp_path, "x")
    for status in (401, 403, 500, 302):
        transport = httpx.MockTransport(lambda r, s=status: httpx.Response(s, json={"result": [{"user_name": "ravi.sharma"}]}))
        with pytest.raises(AuthError, match="sign-in failed"):
            authenticate("ravi.sharma", "pw", env_file=env, transport=transport)


def test_an_empty_password_is_refused_without_asking_servicenow(tmp_path):
    env = settings_file(tmp_path, "x")
    seen = []
    transport = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={"result": [{"user_name": "ravi.sharma"}]}))
    for password in ("", None):
        with pytest.raises(AuthError):
            authenticate("ravi.sharma", password, env_file=env, transport=transport)
    assert seen == []


def test_the_whole_pipeline_to_a_closed_ticket_is_visible_in_the_portal():
    employee = open_app("anita.verma")
    submit_request(employee)
    number = request_number(employee)
    manager = open_app("ravi.sharma")
    press(manager, f"approve_{number}")
    admin = open_app("admin")
    assert admin.metric[2].value == "1"  # PR awaiting review
    press(admin, f"merge_{number}")  # Dry mode: the reviewer merges
    after = open_app("anita.verma")
    text = all_text(after)
    assert "Resolved and closed" in text and "Apply and verify" in text and "the security group exists" in text
    assert any("Resolved and closed" in s.value for s in after.success)
    assert "Closing the ticket" in text  # the agent's own message in the conversation card
    assert open_app("admin").metric[5].value == "1"
