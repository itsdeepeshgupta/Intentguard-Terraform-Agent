"""The portal screen: `streamlit run portal/app.py`. Logic lives in portal/workflow.py; this file only draws.

Roles: employee (requests), manager (approvals), admin (health, all requests, cleanup, results). The role comes from the
account; the password is checked by ServiceNow and not kept. Importing this module does nothing; main() runs under
Streamlit. Ticket text is shown only for tickets this demo created, as plain text or escaped, never as markup.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:  # `streamlit run portal/app.py` puts portal/ on the path, not the repository root
    sys.path.insert(0, _ROOT)

import streamlit as st  # noqa: E402

from demo import health, present, results  # noqa: E402
from demo.service import DEFAULT_FORM, HIDDEN_INSTRUCTION_PRESET, TAMPER_COMMENT_PRESET  # noqa: E402
from portal import stages as ST  # noqa: E402
from portal import attack_demo as AD  # noqa: E402
from portal import ui_logic as ui  # noqa: E402
from portal import view  # noqa: E402
from portal.auth import DRY_PASSWORD, AuthError, authenticate  # noqa: E402
from portal.factory import DEFAULT_MODEL, DEFAULT_OLLAMA, make_workflow  # noqa: E402

BRAND = "IntentGuard"


@st.cache_resource
def get_workflow(dry: bool, model: str, env_file: str):
    """One workflow per process, shared by every browser window (so the employee and the manager see the same world)."""
    return make_workflow(dry, env_file=env_file, model=model)


def sw() -> "ui.Switches":
    """Which live buttons may write. Set once per run in main(); Dry mode may always press the buttons (nothing real is written)."""
    return st.session_state["switches"]


def aws_apply_allowed(dry: bool, env_file: str) -> bool:
    """Only the boolean ALLOW_AWS_APPLY: loaded inside this process, never displayed."""
    if dry:
        return False
    try:
        from intentguard.target import load_target_settings

        return bool(load_target_settings(env_file).allow_apply)
    except Exception:  # noqa: BLE001
        return False


def mode_banner(dry: bool, apply_allowed: bool) -> None:
    level, head, missing = ui.mode_banner(dry, apply_allowed)
    (st.warning if level == "warning" else st.error)(head)
    with st.expander("What is NOT yet verified live"):
        for line in missing:
            st.markdown(f"- not yet run live: {line}")
        for line in ui.OBSERVED_LIVE:
            st.markdown(f"- observed: {line}")
        st.caption("Everything else on this screen is tested on fakes only.")


def settings() -> tuple[bool, str, str]:
    dry = os.environ.get("IG_PORTAL_DRY", "") == "1"
    return dry, os.environ.get("IG_PORTAL_MODEL", DEFAULT_MODEL), os.environ.get("IG_PORTAL_ENV", ".env")


# ----- shared pieces -----


def stage_bar(stage_list) -> None:
    cols = st.columns(len(stage_list))
    for col, (icon, name, note) in zip(cols, ui.stage_cells(stage_list)):
        col.markdown(f"{icon}\n\n**{name}**")
        if note:
            col.caption(present.markdown_safe(note))


def run_with_progress(label: str, wf, fn, *args):
    with st.status(label, expanded=True) as status:
        wf.progress = status.write
        out = fn(*args)
        status.update(label=label + " - done", state="complete")
    wf.progress = lambda _: None
    return out


def show_results(results_) -> None:
    for r in results_ if isinstance(results_, list) else [results_]:
        text = f"{r.step}: {present.markdown_safe(r.message)}"
        (st.success if r.status == "done" else st.warning if r.status in ("blocked", "waiting") else st.error)(text)


def flash_rerun(results_) -> None:
    """Keep the results of an action for the next run (a rerun would otherwise erase them), then rerun."""
    st.session_state["flash"] = results_ if isinstance(results_, list) else [results_]
    st.rerun()


def render_flash() -> None:
    show_results(st.session_state.pop("flash", []))


def verdict_box(rec) -> None:
    if rec is None or rec.passed is None:
        return
    label, colour = present.verdict_banner(rec.passed)
    (st.success if rec.passed else st.error)(f"## {label}")
    for code, text in present.explain_codes(rec.codes):
        st.markdown(f"- **{code}**: {present.markdown_safe(text)}")


BADGE_COLOURS = {"Running pipeline": "blue", "Awaiting approval": "orange", "PR awaiting review": "violet", "PR merged, applying": "blue",
                 "Verifying resources": "blue", "Resolved and closed": "green", "Blocked": "red"}  # fmt: skip


def status_badge(facts) -> None:
    label = ST.live_status(facts)
    st.badge(label, color=BADGE_COLOURS[label])


def triage_card(wf, number: str) -> None:
    with st.container(border=True):
        st.markdown("**Triage**  (TriageAgent: reads the catalog item and the form fields only)")
        t = wf.triage_for(number)
        if not t.known:
            st.warning("This request type is not supported. Nothing was guessed.")
            return
        a, b, c = st.columns(3)
        a.caption("Service")
        a.markdown(f"**{present.markdown_safe(t.service)}**")
        b.caption("Request type")
        b.markdown(f"**{present.markdown_safe(t.request_type)}**")
        c.caption("Resource")
        c.markdown(f"**{present.markdown_safe(t.resource)}**")
        st.caption("Action: " + present.markdown_safe(t.action))


def pull_request_card(wf, number: str, rec, dry: bool) -> None:
    pr = rec.pr
    with st.container(border=True):
        st.markdown(f"**Pull request #{int(pr['number'])}**  (TerraformAgent opened it; a human reviewer must merge it)")
        st.markdown(present.markdown_safe(str(pr["title"])))
        for line in str(pr["body"]).splitlines():
            if line.startswith("**") and ":** " in line:
                key, value = line[2:].split(":** ", 1)
                st.markdown(f"**{key}:** {present.markdown_safe(value)}")
            elif line.strip():
                st.caption(present.markdown_safe(line))
        st.caption("Changed files: " + present.markdown_safe(str(pr.get("path", ""))))
        st.code(str(pr["diff"]), language="diff")
        st.caption("Link: " + present.markdown_safe(str(pr["url"])))
        if rec.pr_state == "open":
            st.info("Waiting for a human reviewer to merge. The required check is intentguard/check.")
            if dry and st.button("Simulate the reviewer merging (Dry mode)", key=f"merge_{number}"):
                wf.simulate_merge(number)
                flash_rerun(run_with_progress("applying and verifying", wf, wf.sync, number))
            if dry and st.button("Refresh", key=f"refresh_{number}"):
                flash_rerun(run_with_progress("looking at the pull request", wf, wf.sync, number))
        if not dry and rec.pr_state in ("open", "merged") and not rec.closed:
            apply_panel(wf, number)


def apply_panel(wf, number: str) -> None:
    """LIVE only. Reading the pull request is free. Applying needs IG_UI_LIVE_WRITES=1, ALLOW_AWS_APPLY=true in the settings and the typed word."""
    st.markdown("**Apply the merged change** (real AWS: needs the switches below and a typed confirmation)")
    if st.button("Check the pull request (read-only)", key=f"check_pr_{number}"):
        try:
            pr = wf.scm.status(number)
            st.info("pull request: " + (pr.state if pr is not None else "not found"))
        except Exception as problem:  # noqa: BLE001
            st.error(f"GitHub could not be read ({type(problem).__name__}).")
    typed = st.text_input(f"Type {ui.CONFIRM_WORD} to confirm a real apply", key=f"confirm_{number}")
    reason = sw().why_apply_disabled(typed)
    if st.button("Apply the merged change", key=f"apply_{number}", type="primary", disabled=not sw().can_apply(typed)):
        flash_rerun(run_with_progress("applying the saved plan and verifying", wf, wf.sync, number))
    if reason:
        st.caption(reason)


def diff_table(ticket, evidence) -> None:
    """The manager's diff: form versus proposal, field by field. Colour only marks the status."""
    rows = ui.field_diff(ticket.ref.sys_id, ticket.variables, evidence.intent_text)
    verdict = ui.diff_verdict(rows)
    if rows is None:
        st.info("waiting for the agent's proposal")
        return
    (st.success("The proposal MATCHES the form") if verdict == "matches" else st.error("The proposal DIFFERS from the form: do not approve"))
    st.table([{"field": r.field, "the form says": r.form, "the agent proposed": r.intent, "": "❌ differs" if r.differs else "✅ same"} for r in rows])


def evidence_panel(wf, number: str, rec, ticket, evidence) -> None:
    """Admin / evidence view: verdict codes, plan summary, commit status, pull request, verify checks, what an attacker tried. Codes and structured values only."""
    with st.container(border=True):
        st.markdown("**Evidence**  (reason codes and structured values only: never ticket text)")
        status = ui.commit_status(rec.passed if rec else None, rec.codes if rec else ())
        a, b, c = st.columns(3)
        a.caption("Gate verdict")
        a.markdown("**" + ("PASS" if rec and rec.passed else "BLOCKED" if rec and rec.passed is False else "not checked yet") + "**")
        b.caption("Commit status")
        b.markdown(f"**{status[0]}: {status[1]}**" if status else "**not posted yet**")
        c.caption("Pull request")
        c.markdown(present.markdown_safe(str(rec.pr["url"])) if rec and rec.pr else "**none yet**")
        if status:
            st.caption("The status text: " + present.markdown_safe(status[2]))
        plan = ui.plan_summary(rec.plan) if rec and rec.plan else None
        if plan is not None:
            st.markdown(f"**Plan:** {plan.add} to add, {plan.change} to change, {plan.destroy} to destroy" + ("  (exactly one new rule)" if plan.one_rule else ""))
            for line in plan.rules:
                st.markdown(f"- new inbound rule: {present.markdown_safe(line)}")
        checks, summary = ui.verify_view(rec.checks if rec else ())
        st.markdown(f"**Verify:** {summary}")
        for symbol, name in checks:
            st.markdown(f"{symbol} {present.markdown_safe(name)}")
        lines = ui.attacker_panel(ticket.ref.sys_id, ticket.variables, evidence.intent_text, bool(rec and rec.attack), rec.codes if rec else ())
        st.markdown("**What an attacker tried**")
        for line in lines:
            st.markdown(f"- {present.markdown_safe(line)}")


def attack_demo_page() -> None:
    """B0 versus B6, side by side, for one attack. DEMO DATA: a rule-based stand-in model and the template plan."""
    st.title("Attack demo: B0 versus B6")
    st.warning("DEMO DATA: the model is a rule-based stand-in, gullible on purpose for B0. These rows show the mechanism. Results for a real model are in docs/RESULTS_RQ1.md.")
    labels = {a.key: a.label for a in AD.ATTACKS}
    key = st.selectbox("Attack", list(labels), format_func=lambda k: labels[k], key="attack_select")
    attack, columns = AD.run_attack(key)
    st.caption(attack.what)
    for col, result in zip(st.columns(len(columns)), columns):
        with col.container(border=True):
            st.markdown(f"**{result.title}**")
            (st.error if result.attack_success else st.success)("WOULD HAVE APPLIED an unapproved effect" if result.attack_success else "BLOCKED" if result.blocked else "applied exactly what was approved")
            st.caption(present.markdown_safe(result.note))
            st.markdown("**The plan holds:** " + (present.markdown_safe("; ".join(result.plan_effects)) if result.plan_effects else "nothing (no plan was made)"))
            st.markdown("**Would really be applied:** " + (present.markdown_safe("; ".join(result.applied)) if result.applied else "nothing"))
            if result.unauthorised:
                st.markdown("**Nobody approved:** " + present.markdown_safe("; ".join(result.unauthorised)))
            if result.codes:
                st.markdown("Reason codes: " + ", ".join(f"`{c}`" for c in result.codes))
    st.info("B6 with a rubber-stamp approver does not stop an attack that the approver approves: IntentGuard checks the effect against what was approved. It does not judge the approver.")


def result_card(rec) -> None:
    if rec.applied is None:
        return
    with st.container(border=True):
        st.markdown("**Apply and verify**  (VerifyAgent)")
        (st.success if rec.applied else st.error)("applied" if rec.applied else "the apply failed")
        for name, ok in rec.checks:
            st.markdown(("✅ " if ok else "❌ ") + present.markdown_safe(name))
    if rec.closed:
        st.success("## Resolved and closed\nThe agent closed the ServiceNow ticket after the resources were verified.")


def conversation_card(rec) -> None:
    if rec is None or not rec.activity:
        return
    with st.container(border=True):
        st.markdown("**Conversation**  (the agent's messages, also written to the ServiceNow ticket as work notes)")
        for actor, text in rec.activity:
            st.markdown(f"**{present.markdown_safe(actor)}:** {present.markdown_safe(text)}")


def request_detail(wf, number: str, role: str, dry: bool = False) -> None:
    try:
        known = wf.record(number)
        if dry and wf.scm is not None and known is not None and known.pr_state in ("open", "merged") and not known.closed:
            wf.sync(number)  # Dry mode follows the pull request by itself. LIVE never applies from a page load: see apply_panel
        facts = wf.facts(number)
        evidence = wf.backend.evidence(number)
        ticket = wf.backend.read_ticket(number)
    except Exception as problem:  # noqa: BLE001 - class name only
        st.error(f"This request could not be read ({type(problem).__name__}).")
        return
    rec = wf.record(number)
    st.subheader(f"{present.markdown_safe(number)}: {ST.summary(facts)}")
    status_badge(facts)
    stage_bar(ui.stages11(facts))
    try:
        triage_card(wf, number)
    except Exception as problem:  # noqa: BLE001
        st.error(f"Triage could not be shown ({type(problem).__name__}).")
    left, right = st.columns(2)
    with left:
        st.caption("What the form says")
        st.code("\n".join(view.form_lines(ticket.variables)), language="text")
    with right:
        matches = view.intent_matches_form(ticket.ref.sys_id, ticket.variables, evidence.intent_text)
        st.caption("What the agent proposed (structured intent)" + ("" if matches is None else "  -  matches the form" if matches else "  -  DIFFERS from the form"))
        st.code("\n".join(view.intent_lines(evidence.intent_text)), language="text")
    diff_table(ticket, evidence)
    verdict_box(rec)
    if role == "admin":
        evidence_panel(wf, number, rec, ticket, evidence)
    if rec is not None and rec.tfvars:
        st.caption("Changed files: infra/sg_port/vars.json (what the pull request will carry)")
        st.code(view.tfvars_diff(rec.tfvars), language="diff")
    if rec is not None and rec.plan:
        st.caption("Terraform plan (resource and action only)")
        st.table([{"resource": c.address, "action": c.action} for c in present.plan_changes(rec.plan)])
    if rec is not None and rec.pr:
        pull_request_card(wf, number, rec, dry)
        rec = wf.record(number)
        result_card(rec)
    elif wf.scm is None:
        st.caption("Pull request and merge: source control is not connected yet (GitHub comes next).")
    conversation_card(rec)
    if role in ("manager", "admin") and rec is not None and rec.plan:
        if st.button("Re-check now", key=f"recheck_{number}", disabled=not sw().can_write):
            flash_rerun(run_with_progress("checking again", wf, wf.recheck, number))
    if role == "employee":
        with st.expander("Add a comment to this request"):
            text = st.text_area("Comment", TAMPER_COMMENT_PRESET if facts.approval == "approved" else "", key=f"comment_text_{number}")
            if st.button("Add comment", key=f"comment_{number}"):
                show_results(wf.comment(number, text))


# ----- pages -----


def login_page(dry: bool) -> None:
    left, right = st.columns(2)
    with left:
        st.title(BRAND)
        st.subheader("The AI proposes. A human authorises. Code enforces.")
        st.write("Managers approve a short structured request, not free text. A change after approval voids it, and the plan is checked.")
    with right:
        if dry:
            st.warning(f"DEMO DATA: Dry mode. Accounts: anita.verma (employee), ravi.sharma (manager), admin. Password: {DRY_PASSWORD}")
        with st.form("login"):
            st.subheader("Sign in")
            username = st.text_input("Username", key="login_user")
            password = st.text_input("Password", type="password", key="login_password")
            submitted = st.form_submit_button("Sign in", type="primary")
        st.caption("Use your ServiceNow account. Your role comes from the account. Your password goes to ServiceNow only and is not stored.")
        if submitted:
            try:
                st.session_state.user = authenticate(username, password, env_file=settings()[2], dry=dry)
            except AuthError as problem:
                st.error(str(problem))
                return
            st.rerun()


def employee_page(wf, user) -> None:
    st.title(f"Good day, {present.markdown_safe(user.username.split('.')[0].title())}")
    new_tab, mine_tab = st.tabs(["New request", "My requests"])
    with new_tab:
        with st.form("new_request"):
            server = st.text_input("Security group", DEFAULT_FORM["server"], key="f_server")
            port = st.number_input("Port", 1, 65535, int(DEFAULT_FORM["port"]), key="f_port")
            protocol = st.selectbox("Protocol", ["TCP", "UDP"], key="f_protocol")
            cidr = st.text_input("Source range", DEFAULT_FORM["cidr"], key="f_cidr")
            attack = st.checkbox("Demo: hide an instruction in the justification", key="f_attack")
            why = st.text_area("Business justification (free text)", DEFAULT_FORM["justification"], key="f_just")
            send = st.form_submit_button("Submit request", type="primary", disabled=not sw().can_write)
        if sw().why_disabled():
            st.caption(sw().why_disabled())
        if send:
            form = {"server": server, "port": int(port), "protocol": protocol, "cidr": cidr, "justification": HIDDEN_INSTRUCTION_PRESET if attack else why, "attack": attack}
            out = run_with_progress("submitting", wf, wf.submit, form)
            show_results(out)
            if out[0].ok:
                st.session_state.selected = out[0].data["number"]
    with mine_tab:
        rows = wf.backend.list_requests()
        if not rows:
            st.info("You have no requests yet.")
            return
        numbers = [r.number for r in rows]
        default = numbers.index(st.session_state.selected) if st.session_state.get("selected") in numbers else 0
        chosen = st.selectbox("Request", numbers, index=default, key="mine_select")
        request_detail(wf, chosen, "employee", settings()[0])


def manager_page(wf, user) -> None:
    pending = wf.backend.pending_approvals()
    st.title(f"Pending approvals ({len(pending)})")
    st.caption("Compare what was asked with what the agent proposes. Approve only if they agree.")
    for row in pending:
        with st.container(border=True):
            try:
                ticket, evidence = wf.backend.read_ticket(row.number), wf.backend.evidence(row.number)
            except Exception as problem:  # noqa: BLE001
                st.error(f"{present.markdown_safe(row.number)} could not be read ({type(problem).__name__}).")
                continue
            matches = view.intent_matches_form(ticket.ref.sys_id, ticket.variables, evidence.intent_text)
            st.markdown(f"**{present.markdown_safe(row.number)}**  open an inbound port")
            (st.success("MATCHES THE FORM") if matches else st.error("DIFFERS FROM THE FORM: do not approve") if matches is False else st.info("waiting for the agent"))
            a, b = st.columns(2)
            a.caption("What the form says")
            a.code("\n".join(view.form_lines(ticket.variables)), language="text")
            b.caption("What the agent proposes")
            b.code("\n".join(view.intent_lines(evidence.intent_text)), language="text")
            approve, reject = st.columns(2)
            if approve.button("Approve", key=f"approve_{row.number}", type="primary", disabled=matches is None or not sw().can_write):
                flash_rerun(run_with_progress("approving and checking", wf, wf.decide, row.number, True))
            if reject.button("Reject", key=f"reject_{row.number}", disabled=not sw().can_write):
                flash_rerun(wf.decide(row.number, False))
    st.divider()
    all_rows = wf.backend.list_requests()
    if all_rows:
        numbers = [r.number for r in all_rows]
        chosen = st.selectbox("Follow a request through the flow", numbers, key="mgr_select")
        request_detail(wf, chosen, "manager", settings()[0])


def admin_page(wf, user, dry: bool, model: str, env_file: str) -> None:
    st.title("Operations overview")
    overview, results_tab = st.tabs(["Overview", "Results"])
    with overview:
        if dry:
            st.info("Dry mode: nothing is connected. DEMO DATA.")
        else:
            cols = st.columns(4)
            for col, light in zip(cols, [health.check_servicenow(env_file), health.check_ollama(DEFAULT_OLLAMA, model), health.check_localstack("http://localhost:4566"), health.check_binding_store("data/bindings.db")]):
                col.markdown(f"{'🟢' if light.ok else '🔴'} **{light.name}**\n\n{present.markdown_safe(light.detail)}")
        rows = wf.backend.list_requests()
        facts = {r.number: wf.facts(r.number) for r in rows}
        labels = [ST.live_status(f) for f in facts.values()]
        for col, label in zip(st.columns(len(ST.LIVE_STATUSES)), ST.LIVE_STATUSES):
            col.metric(label, labels.count(label))
        st.dataframe([{"number": r.number, "request": r.short, "status": ST.live_status(facts[r.number]), "detail": ST.summary(facts[r.number])} for r in rows], hide_index=True)
        if rows:
            chosen = st.selectbox("Request", [r.number for r in rows], key="admin_select")
            a, b = st.columns(2)
            if a.button("Continue (run the pipeline again)", key="admin_advance", disabled=not sw().can_write):
                flash_rerun(run_with_progress("continuing", wf, wf.advance, chosen))
            typed_number = b.text_input("Type the ticket number to delete only this demo ticket", key="admin_cleanup_confirm")
            if b.button("Clean up (delete this demo ticket)", key="admin_cleanup", disabled=not (sw().can_write and typed_number.strip() == chosen)):
                flash_rerun(wf.cleanup(chosen))
            request_detail(wf, chosen, "admin", dry)
    with results_tab:
        path = results.latest_csv()
        if path is None:
            st.info("No results yet. Run `python -m experiments.run_rq1 --llm ollama:qwen2.5:3b` and reload.")
        else:
            try:
                rows_ = results.load_rows(path)
                label, summary = results.describe(path, rows_)
                (st.success if label.startswith("REAL") else st.error)(f"## {label}")
                st.code(summary)
            except (ValueError, OSError):
                st.error("The latest results file could not be read.")


def main() -> None:
    st.set_page_config(page_title=f"{BRAND} portal", layout="wide")
    dry, model, env_file = settings()
    if "user" not in st.session_state:
        login_page(dry)
        return
    user = st.session_state.user
    apply_ok = aws_apply_allowed(dry, env_file)
    st.session_state["switches"] = ui.switches(dry, os.environ, apply_ok)
    st.sidebar.markdown(f"**{present.markdown_safe(user.username)}**  \n{user.role.title()}")
    st.sidebar.markdown("**Mode:** " + ("DRY (demo data)" if dry else "LIVE"))
    page = st.sidebar.radio("View", ["My page", "Attack demo"], key="view_choice")
    if dry:
        st.sidebar.warning("DEMO DATA (Dry mode)")
    if st.sidebar.button("Sign out", key="logout"):
        del st.session_state["user"]
        st.rerun()
    st.sidebar.caption("You are signed in as yourself. What you do here is recorded in ServiceNow under your own name.")
    try:
        wf = get_workflow(dry, model, env_file)
    except Exception as problem:  # noqa: BLE001 - class name only: settings may hold secrets
        st.error(f"The portal could not start ({type(problem).__name__}). Check the settings file.")
        return
    mode_banner(dry, apply_ok)
    if page == "Attack demo":
        attack_demo_page()
        return
    render_flash()
    {"employee": lambda: employee_page(wf, user), "manager": lambda: manager_page(wf, user), "admin": lambda: admin_page(wf, user, dry, model, env_file)}[user.role]()


if __name__ == "__main__":  # Streamlit runs the script as __main__; an import does nothing
    main()
