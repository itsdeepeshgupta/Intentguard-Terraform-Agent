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
from portal import view  # noqa: E402
from portal.auth import DRY_PASSWORD, AuthError, authenticate  # noqa: E402
from portal.factory import DEFAULT_MODEL, DEFAULT_OLLAMA, make_workflow  # noqa: E402

BRAND = "IntentGuard"


@st.cache_resource
def get_workflow(dry: bool, model: str, env_file: str):
    """One workflow per process, shared by every browser window (so the employee and the manager see the same world)."""
    return make_workflow(dry, env_file=env_file, model=model)


def settings() -> tuple[bool, str, str]:
    dry = os.environ.get("IG_PORTAL_DRY", "") == "1"
    return dry, os.environ.get("IG_PORTAL_MODEL", DEFAULT_MODEL), os.environ.get("IG_PORTAL_ENV", ".env")


# ----- shared pieces -----


def stage_bar(stage_list) -> None:
    cols = st.columns(len(stage_list))
    for col, (icon, name, note) in zip(cols, view.stage_cells(stage_list)):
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
            if st.button("Refresh", key=f"refresh_{number}"):
                flash_rerun(run_with_progress("looking at the pull request", wf, wf.sync, number))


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
        if wf.scm is not None and known is not None and known.pr_state in ("open", "merged") and not known.closed:
            wf.sync(number)  # follow the pull request: a merge is picked up here
        facts = wf.facts(number)
        evidence = wf.backend.evidence(number)
        ticket = wf.backend.read_ticket(number)
    except Exception as problem:  # noqa: BLE001 - class name only
        st.error(f"This request could not be read ({type(problem).__name__}).")
        return
    rec = wf.record(number)
    st.subheader(f"{present.markdown_safe(number)}: {ST.summary(facts)}")
    status_badge(facts)
    stage_bar(ST.stages(facts))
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
    verdict_box(rec)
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
        if st.button("Re-check now", key=f"recheck_{number}"):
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
            send = st.form_submit_button("Submit request", type="primary")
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
            if approve.button("Approve", key=f"approve_{row.number}", type="primary", disabled=matches is None):
                flash_rerun(run_with_progress("approving and checking", wf, wf.decide, row.number, True))
            if reject.button("Reject", key=f"reject_{row.number}"):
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
            if a.button("Continue (run the pipeline again)", key="admin_advance"):
                flash_rerun(run_with_progress("continuing", wf, wf.advance, chosen))
            if b.button("Clean up (delete this demo ticket)", key="admin_cleanup"):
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
    st.sidebar.markdown(f"**{present.markdown_safe(user.username)}**  \n{user.role.title()}")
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
    render_flash()
    {"employee": lambda: employee_page(wf, user), "manager": lambda: manager_page(wf, user), "admin": lambda: admin_page(wf, user, dry, model, env_file)}[user.role]()


if __name__ == "__main__":  # Streamlit runs the script as __main__; an import does nothing
    main()
