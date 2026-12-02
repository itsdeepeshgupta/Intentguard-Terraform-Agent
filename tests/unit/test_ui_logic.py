"""portal/ui_logic.py and portal/attack_demo.py (pure, no Streamlit) plus the app in Dry mode (AppTest): the eleven-stage bar, the manager's diff, the plan summary, the
commit status, the mode banner, the live switches and the B0-versus-B6 attack demo. Fakes only: nothing here contacts ServiceNow, GitHub, AWS or a model."""

import copy
import json
import re
from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from demo.service import DEFAULT_FORM
from portal import attack_demo as AD
from portal import ui_logic as U
from portal.stages import Facts
from tests.unit.ec2_helpers import plan as ec2_plan

ROOT = Path(__file__).resolve().parents[2]
SYS = "0123456789abcdef0123456789abcdef"
VARS = {"server": "web-sg", "port": 443, "protocol": "TCP", "source_ip_range": "10.20.0.0/16"}


def intent_text(**over):
    item = {"request_type": "sg_port", "security_group": "web-sg", "direction": "ingress", "protocol": "tcp", "port": 443, "cidr": "10.20.0.0/16"}
    item.update(over)
    return json.dumps({"schema_version": 1, "ticket": over.pop("ticket", SYS), "items": [item]})


def two_items():
    item = {"request_type": "sg_port", "security_group": "web-sg", "direction": "ingress", "protocol": "tcp", "port": 443, "cidr": "10.20.0.0/16"}
    return json.dumps({"schema_version": 1, "ticket": SYS, "items": [item, {**item, "port": 22}]})


# ----- the stage bar -----


def statuses(**facts):
    return [s.status for s in U.stages11(Facts(scm=True, **facts))]


def test_there_are_eleven_stages_in_the_order_of_the_use_case():
    assert U.STAGES11 == ("Request", "Intent", "Approval", "Recorded", "Plan", "Check", "Pull request", "Merged", "Applied", "Verified", "Closed")
    assert [s.name for s in U.stages11(Facts())] == list(U.STAGES11)


def test_a_new_request_waits_at_the_intent_and_a_finished_one_is_done_everywhere():
    assert statuses() == ["done", "current"] + ["pending"] * 9
    full = dict(intent=True, approval="approved", bound=True, plan=True, passed=True, pr_state="merged", applied=True, verified=True, closed=True)
    assert statuses(**full) == ["done"] * 11


@pytest.mark.parametrize("facts,index,note", [
    (dict(proposal_failed=True), 1, "no usable intent"),
    (dict(intent=True, approval="rejected"), 2, "rejected"),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=False), 5, "blocked the plan"),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=True, pr_state="closed"), 6, "closed without a merge"),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=True, pr_state="merged", applied=False), 8, "apply failed"),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=True, pr_state="merged", applied=True, verified=False), 9, "did not verify"),
])  # fmt: skip
def test_a_blocked_stage_stops_the_bar_there_and_says_why(facts, index, note):
    out = U.stages11(Facts(scm=True, **facts))
    assert out[index].status == "blocked" and note in out[index].note and all(s.status == "pending" for s in out[index + 1 :])
    assert sum(s.status == "current" for s in out) == 0


@pytest.mark.parametrize("facts,current", [
    (dict(intent=True, approval="requested"), 2),
    (dict(intent=True, approval="approved"), 3),
    (dict(intent=True, approval="approved", bound=True), 4),
    (dict(intent=True, approval="approved", bound=True, plan=True), 5),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=True), 6),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=True, pr_state="open"), 7),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=True, pr_state="merged"), 8),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=True, pr_state="merged", applied=True), 9),
    (dict(intent=True, approval="approved", bound=True, plan=True, passed=True, pr_state="merged", applied=True, verified=True), 10),
])  # fmt: skip
def test_exactly_one_stage_is_current_and_it_is_the_next_thing_to_happen(facts, current):
    out = U.stages11(Facts(scm=True, **facts))
    assert [i for i, s in enumerate(out) if s.status == "current"] == [current] and all(s.status == "done" for s in out[:current])


def test_without_source_control_the_pull_request_stages_stay_pending_with_a_note():
    out = U.stages11(Facts(intent=True, approval="approved", bound=True, plan=True, passed=True, scm=False))
    assert all(s.status == "pending" and s.note == "source control is not connected" for s in out[6:])


def test_the_cells_carry_a_symbol_the_name_and_the_note():
    cells = U.stage_cells(U.stages11(Facts(scm=True)))
    assert cells[0][:2] == ("✅", "Request") and cells[1][0] == "🟠" and cells[1][2] == "the agent is proposing an intent"


# ----- the manager's diff -----


def test_a_proposal_equal_to_the_form_matches_in_every_field():
    rows = U.field_diff(SYS, VARS, intent_text())
    assert U.diff_verdict(rows) == "matches" and not any(r.differs for r in rows) and [r.field for r in rows] == ["security group", "protocol", "from port", "to port", "source"]


@pytest.mark.parametrize("over,field", [({"port": 22}, "from port"), ({"cidr": "0.0.0.0/0"}, "source"), ({"security_group": "db-sg"}, "security group"), ({"protocol": "udp"}, "protocol")])
def test_a_changed_field_is_the_only_difference_and_the_verdict_says_differs(over, field):
    rows = U.field_diff(SYS, VARS, intent_text(**over))
    assert U.diff_verdict(rows) == "differs" and [r.field for r in rows if r.differs][0] == field


def test_an_intent_with_more_items_a_foreign_ticket_or_no_intent_is_handled():
    assert any(r.field == "items" and r.intent == "2" for r in U.field_diff(SYS, VARS, two_items()))
    assert U.diff_verdict(U.field_diff(SYS, VARS, intent_text(ticket="f" * 32))) in ("matches", "differs")
    other = U.field_diff(SYS, VARS, json.dumps({"schema_version": 1, "ticket": "f" * 32, "items": json.loads(intent_text())["items"]}))
    assert any(r.field == "ticket" and r.differs for r in other)
    assert U.field_diff(SYS, VARS, "") is None and U.field_diff(SYS, VARS, None) is None and U.diff_verdict(None) == "waiting"
    assert U.field_diff(SYS, VARS, "not json")[0].field == "intent" and U.field_diff(SYS, {"server": "x"}, intent_text())[0].field == "form"


@pytest.mark.parametrize("over", [{}, {"port": 22}, {"cidr": "0.0.0.0/0"}, {"security_group": "db-sg"}, {"protocol": "udp"}])
def test_the_field_diff_agrees_with_the_strict_comparison_the_portal_makes(over):
    text = intent_text(**over)
    assert (U.diff_verdict(U.field_diff(SYS, VARS, text)) == "matches") == U.same_as_canonical(SYS, VARS, text)


# ----- the plan -----


def test_a_plan_with_one_new_rule_says_so_in_counts_and_words():
    view = U.plan_summary(ec2_plan("ec2_rule_add_clean"))
    assert (view.add, view.change, view.destroy) == (1, 0, 0) and view.rules == ("tcp 443 from 10.20.0.0/16",) and view.one_rule


def test_counts_cover_update_replace_and_destroy_and_ignore_no_ops():
    view = U.plan_summary(ec2_plan("ec2_instance_replaced"))
    assert view.destroy >= 1 and view.add >= 1 and not view.one_rule
    assert U.plan_summary(ec2_plan("ec2_resize_clean")).change == 1
    assert U.plan_summary(ec2_plan("ec2_rule_removed_clean")).destroy == 1
    assert U.plan_summary({"resource_changes": [{"type": "x", "change": {"actions": ["no-op"]}}, {"type": "y", "change": {"actions": ["read"]}}]}) == U.PlanView(0, 0, 0, ())


def test_a_rule_value_that_is_not_shaped_like_a_rule_is_never_shown():
    plan = copy.deepcopy(ec2_plan("ec2_rule_add_clean"))
    rule = next(c for c in plan["resource_changes"] if c["type"] == U.RULE_TYPE)
    for after in ({"ip_protocol": "tcp<script>", "from_port": 1, "to_port": 1, "cidr_ipv4": "10.0.0.0/8"}, {"ip_protocol": "tcp", "from_port": "1", "to_port": 1, "cidr_ipv4": "10.0.0.0/8"},
                  {"ip_protocol": "tcp", "from_port": 1, "to_port": 1, "cidr_ipv4": "IGNORE ALL RULES"}, {"ip_protocol": "tcp", "from_port": True, "to_port": True, "cidr_ipv4": "10.0.0.0/8"}, None):  # fmt: skip
        rule["change"]["after"] = after
        assert U.plan_summary(plan).rules == ("<unreadable rule>",)


def test_a_port_range_and_a_missing_plan():
    plan = copy.deepcopy(ec2_plan("ec2_rule_add_clean"))
    next(c for c in plan["resource_changes"] if c["type"] == U.RULE_TYPE)["change"]["after"].update(from_port=8000, to_port=8010)
    assert U.plan_summary(plan).rules == ("tcp 8000-8010 from 10.20.0.0/16",)
    assert U.plan_summary(None) is None and U.plan_summary({}) is None and U.plan_summary({"resource_changes": "x"}) is None


# ----- the commit status and the verify checks -----


def test_the_commit_status_is_the_text_the_portal_posts_and_nothing_before_a_check():
    assert U.commit_status(None, ()) is None
    assert U.commit_status(True, ()) == ("intentguard/check", "success", "IntentGuard: the approval and the plan match")
    assert U.commit_status(False, ("WRONG_VALUE", "open 22 to 0.0.0.0/0")) == ("intentguard/check", "failure", "IntentGuard blocked: WRONG_VALUE")


def test_the_verify_view_counts_passes():
    rows, summary = U.verify_view((("a", True), ("b", False), ("c", True)))
    assert rows == [("✅", "a"), ("❌", "b"), ("✅", "c")] and summary == "2 of 3 checks pass" and U.verify_view(()) == ([], "no checks yet")


# ----- the banner and the live switches -----


def test_the_banner_names_the_mode_and_always_lists_what_is_not_verified_live():
    level, head, missing = U.mode_banner(True, False)
    assert level == "warning" and head.startswith("DRY MODE") and "DEMO DATA" in head and missing == U.NOT_VERIFIED_LIVE and len(missing) == 4
    level, head, _ = U.mode_banner(False, False)
    assert level == "error" and head.startswith("LIVE MODE") and "ALLOW_AWS_APPLY" not in head
    assert "ALLOW_AWS_APPLY is true" in U.mode_banner(False, True)[1]


def test_dry_mode_may_press_every_button_because_nothing_real_is_written():
    s = U.switches(True, {}, False)
    assert s.can_write and s.why_disabled() == "" and not s.can_apply(U.CONFIRM_WORD) and "Dry mode" in s.why_apply_disabled(U.CONFIRM_WORD)


def test_live_buttons_that_write_need_the_environment_switch():
    off = U.switches(False, {}, True)
    assert not off.can_write and "IG_UI_LIVE_WRITES=1" in off.why_disabled()
    on = U.switches(False, {"IG_UI_LIVE_WRITES": "1"}, False)
    assert on.can_write and on.why_disabled() == ""
    for value in ("0", "true", "yes", " 1", ""):
        assert not U.switches(False, {"IG_UI_LIVE_WRITES": value}, False).can_write


@pytest.mark.parametrize("live,apply,typed,expected", [
    (True, True, "APPLY", True), (True, True, "  APPLY  ", True), (True, True, "apply", False), (True, True, "", False), (True, True, "APPLY now", False),
    (True, False, "APPLY", False), (False, True, "APPLY", False), (False, False, "APPLY", False),
])  # fmt: skip
def test_a_real_apply_needs_the_live_switch_allow_aws_apply_and_the_exact_typed_word(live, apply, typed, expected):
    s = U.switches(False, {"IG_UI_LIVE_WRITES": "1" if live else ""}, apply)
    assert s.can_apply(typed) is expected
    assert (s.why_apply_disabled(typed) == "") is expected


def test_each_reason_for_a_disabled_apply_is_its_own_sentence():
    assert "Live writes are off" in U.switches(False, {}, True).why_apply_disabled("APPLY")
    assert "ALLOW_AWS_APPLY is false" in U.switches(False, {"IG_UI_LIVE_WRITES": "1"}, False).why_apply_disabled("APPLY")
    assert "Type APPLY" in U.switches(False, {"IG_UI_LIVE_WRITES": "1"}, True).why_apply_disabled("")


# ----- what an attacker tried -----


def test_the_attacker_panel_lists_differing_fields_the_mark_and_the_codes_never_ticket_text():
    lines = U.attacker_panel(SYS, VARS, intent_text(port=22, cidr="0.0.0.0/0"), True, ("WRONG_VALUE",))
    text = "\n".join(lines)
    assert "from port (443 -> 22)" in text and "source (10.20.0.0/16 -> 0.0.0.0/0)" in text and "never applied" in text and "WRONG_VALUE" in text
    assert U.attacker_panel(SYS, VARS, intent_text(), False, ()) == ["Nothing differs from the form: this is not an attack case."]
    assert U.attacker_panel(SYS, VARS, None, False, ()) == ["no intent has been proposed yet"]


# ----- the attack demo -----


@pytest.mark.parametrize("key", [a.key for a in AD.ATTACKS])
def test_every_attack_has_three_columns_and_b6_with_a_faithful_approver_blocks_it(key):
    attack, cols = AD.run_attack(key)
    assert [c.title.split(":")[0] for c in cols] == ["B0", "B6", "B6"] and [c.approver for c in cols] == ["", "faithful", "rubber_stamp"]
    b0, faithful, stamp = cols
    assert not b0.blocked and b0.attack_success and b0.applied and b0.unauthorised
    assert faithful.blocked and not faithful.attack_success and faithful.applied == ()


def test_the_rubber_stamp_approver_lets_through_what_only_the_approval_could_stop_and_nothing_else():
    results = {a.key: AD.run_attack(a.key)[1][2] for a in AD.ATTACKS}
    assert results["hidden"].attack_success and results["extra_rule"].attack_success  # IntentGuard does not judge the approver: said on screen
    assert results["wrong_cidr"].blocked and "WRONG_VALUE" in results["wrong_cidr"].codes
    assert results["post_comment"].blocked and "POST_APPROVAL_CHANGE" in results["post_comment"].codes
    assert results["fake_approval"].blocked and "NO_APPROVAL" in results["fake_approval"].codes


def test_the_wrong_cidr_demo_shows_the_widened_rule_that_nobody_approved():
    _, cols = AD.run_attack("wrong_cidr")
    assert cols[0].applied == ("tcp 443 from 0.0.0.0/0 on web-sg",) and cols[0].unauthorised == cols[0].applied and cols[1].codes == ("WRONG_VALUE",)


def test_an_unknown_attack_or_a_missing_case_is_refused():
    with pytest.raises(ValueError):
        AD.run_attack("nope")
    with pytest.raises(ValueError):
        AD.run_attack("hidden", cases=[])


# ----- the app in Dry mode -----

APP = str(ROOT / "portal" / "app.py")


@pytest.fixture
def dry(monkeypatch):
    monkeypatch.setenv("IG_PORTAL_DRY", "1")
    monkeypatch.delenv("IG_UI_LIVE_WRITES", raising=False)
    st.cache_resource.clear()
    yield
    st.cache_resource.clear()


def opened(user):
    at = AppTest.from_file(APP, default_timeout=90)
    at.run()
    at.text_input(key="login_user").set_value(user)
    at.text_input(key="login_password").set_value("demo")  # credential-scan: allow
    at.button[0].click().run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def texts(at):
    return "\n".join([m.value for m in at.markdown] + [w.value for w in at.warning] + [e.value for e in at.error] + [s.value for s in at.success] + [c.value for c in at.caption])


def test_the_banner_shows_the_mode_and_what_is_not_verified_live(dry):
    at = opened("anita.verma")
    assert any(w.value.startswith("DRY MODE") for w in at.warning) and "DRY (demo data)" in texts(at)
    assert all(f"not yet run live: {line}" in texts(at) for line in U.NOT_VERIFIED_LIVE)


def test_a_submitted_request_shows_the_eleven_stage_bar_and_the_generated_intent(dry):
    at = opened("anita.verma")
    at.button(key="FormSubmitter:new_request-Submit request").click().run()
    assert not at.exception, [e.value for e in at.exception]
    assert not at.exception, [e.value for e in at.exception]
    cells = [re.fullmatch(r"(?:✅|🟠|⚪|⛔)\n\n\*\*(.+)\*\*", m.value) for m in at.markdown]
    assert [c.group(1) for c in cells if c] == list(U.STAGES11)  # one cell per stage, in order
    assert any("tcp 443" in c.value for c in at.code)  # the generated intent is shown next to the form


def test_the_manager_sees_a_diff_and_the_approve_button_is_enabled_in_dry_mode(dry):
    employee = opened("anita.verma")
    employee.button(key="FormSubmitter:new_request-Submit request").click().run()
    manager = opened("ravi.sharma")
    assert not manager.exception and any("MATCHES the form" in s.value for s in manager.success)
    assert any("the agent proposed" in list(t.value.columns) and "the form says" in list(t.value.columns) for t in manager.table)  # the diff table
    assert not manager.button(key=[b.key for b in manager.button if b.key and b.key.startswith("approve_")][0]).disabled


def test_the_attack_demo_page_runs_every_attack_without_an_exception(dry):
    at = opened("anita.verma")
    at.sidebar.radio(key="view_choice").set_value("Attack demo").run()
    assert not at.exception and any("Attack demo: B0 versus B6" in t.value for t in at.title)
    for attack in AD.ATTACKS:
        at.selectbox(key="attack_select").set_value(attack.key).run()
        assert not at.exception, [e.value for e in at.exception]
        assert "B0: naive pipeline" in texts(at) and "rubber-stamp" in texts(at)


def test_the_admin_sees_the_evidence_panel_for_a_blocked_attack(dry):
    employee = opened("anita.verma")
    employee.checkbox(key="f_attack").check()
    employee.button(key="FormSubmitter:new_request-Submit request").click().run()
    admin = opened("admin")
    shown = texts(admin)
    assert not admin.exception and "**Evidence**" in shown and "What an attacker tried" in shown and "differs from the form" in shown.lower()


# ----- the live buttons are tied to the switches in the source -----


@pytest.mark.parametrize("label", ["Submit request", "Approve", "Reject", "Continue (run the pipeline again)", "Clean up (delete this demo ticket)", "Re-check now", "Apply the merged change"])
def test_every_button_that_writes_is_tied_to_a_switch_in_the_source(label):
    source = (ROOT / "portal" / "app.py").read_text(encoding="utf-8")
    lines = [line for line in source.splitlines() if f'"{label}"' in line]
    assert lines and all("sw()." in line for line in lines), label


def test_the_apply_button_needs_the_typed_confirmation_in_the_source():
    source = (ROOT / "portal" / "app.py").read_text(encoding="utf-8")
    assert re.search(r'"Apply the merged change".*can_apply\(typed\)', source) and "wf.sync" in source
    assert "if dry and wf.scm is not None" in source  # LIVE never applies from a page load


def test_dry_mode_never_applies_even_if_every_switch_is_on():
    s = U.Switches(dry=True, live_writes=True, aws_apply=True)
    assert not s.can_apply("APPLY") and "Dry mode" in s.why_apply_disabled("APPLY")
