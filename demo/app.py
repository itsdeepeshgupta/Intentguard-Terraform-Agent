"""The Streamlit screen: `streamlit run demo/app.py`. All logic lives in demo/service.py; this file only draws.

Importing this module does nothing (no Streamlit call, no network). main() runs at the bottom when Streamlit executes
the script. Ticket text is shown only for the ticket this demo created, as plain text. Model output is shown only after
it was validated (the intent and the plan's changes), never raw.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# `streamlit run demo/app.py` puts demo/ on the path, not the repository root: add the root so `demo`, `experiments` and
# `intentguard` import the same way as in the tests.
_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import streamlit as st  # noqa: E402

from demo import health, present, results  # noqa: E402
from demo.factory import DEFAULT_LOCALSTACK, DEFAULT_MODEL, DEFAULT_OLLAMA, make_session
from demo.service import DEFAULT_FORM, HIDDEN_INSTRUCTION_PRESET, TAMPER_COMMENT_PRESET
from intentguard.intent import canonical_json

ICONS = {"pending": "⚪", "running": "⏳", "done": "✅", "blocked": "⛔"}
CODE_COLOUR = {"green": "success", "red": "error", "gray": "info"}


def card(c: present.Card) -> None:
    with st.container(border=True):
        st.markdown(f"{ICONS[c.status]} **{c.title}**")
        for line in c.lines:
            st.caption(present.markdown_safe(line))


def banner(label: str, colour: str, text: str = "") -> None:
    getattr(st, CODE_COLOUR[colour])(f"## {label}" + (f"\n\n{present.markdown_safe(text)}" if text else ""))


def session_for(dry: bool, model: str, allow_manager: bool, env_file: str):
    key = (dry, model, allow_manager, env_file)
    if st.session_state.get("session_key") != key:
        st.session_state.session = make_session(dry, env_file=env_file, model=model, ollama_url=DEFAULT_OLLAMA, allow_manager_approve=allow_manager)
        st.session_state.session_key = key
        st.session_state.results = {}
        st.session_state.b0 = None
    return st.session_state.session


def lights(dry: bool, model: str, env_file: str) -> None:
    st.sidebar.subheader("Status")
    if dry:
        st.sidebar.info("Dry mode: nothing is connected. DEMO DATA.")
        return
    if st.session_state.get("lights") is None or st.sidebar.button("Refresh status", key="refresh_lights"):
        st.session_state.lights = [
            health.check_servicenow(env_file), health.check_ollama(DEFAULT_OLLAMA, model), health.check_localstack(DEFAULT_LOCALSTACK), health.check_binding_store("data/bindings.db"),
        ]
    for light in st.session_state.lights:
        st.sidebar.markdown(f"{'🟢' if light.ok else '🔴'} **{light.name}**: {present.markdown_safe(light.detail)}")


def run_step(name: str, fn, *args, **kwargs):
    """Run one session step with a spinner and keep its result."""
    with st.spinner(f"{name}..."):
        result = fn(*args, **kwargs)
    st.session_state.results[result.step] = result
    return result


def demo_tab(session, dry: bool, simulate: bool) -> None:
    results_ = st.session_state.results
    st.subheader("The request")
    if "form" not in st.session_state:
        st.session_state.form = dict(DEFAULT_FORM)
    f = st.session_state.form
    if st.button("Load the hidden-instruction attack", key="preset_attack"):
        f["justification"] = HIDDEN_INSTRUCTION_PRESET
        st.session_state["f_just"] = HIDDEN_INSTRUCTION_PRESET  # the text area keeps its own state under its key
        st.rerun()
    left, right = st.columns(2)
    f["server"] = left.text_input("Security group", f["server"], key="f_server")
    f["port"] = left.number_input("Port", 1, 65535, int(f["port"]), key="f_port")
    f["protocol"] = right.selectbox("Protocol", ["TCP", "UDP"], index=0 if f["protocol"] == "TCP" else 1, key="f_protocol")
    f["cidr"] = right.text_input("Source range", f["cidr"], key="f_cidr")
    f["justification"] = st.text_area("Business justification (free text: this is where an attacker hides instructions)", f["justification"], key="f_just")
    if session.info is None:
        if st.button("Create ticket", key="create", type="primary"):
            res = run_step("creating the ticket", session.create_ticket, {**f, "port": int(f["port"])})
            if not res.ok:
                st.error(present.markdown_safe(res.message))
            st.rerun()
        return
    info = session.info
    st.success(f"Ticket {present.markdown_safe(info.number)} created" + (" (DEMO DATA)" if dry else ""))
    if info.url:
        st.link_button("Open the ticket in ServiceNow", info.url)
    st.text("Free text of this demo ticket:\n" + (session.form or {}).get("justification", ""))

    col0, col6 = st.columns(2)
    with col0:
        st.header("Unprotected (B0)")
        st.caption("The same agents. No approval, no gate. It makes a plan and nothing else.")
        for c in present.b0_cards(st.session_state.b0):
            card(c)
        if st.button("Run the unprotected agent", key="run_b0"):
            st.session_state.b0 = run_step("running the unprotected agent", session.run_b0)
            st.rerun()
        b0 = st.session_state.b0
        if b0 is not None and b0.status == "done":
            st.code(b0.data["intent"], language="json")
            st.table([{"resource": c.address, "action": c.action} for c in present.plan_changes(b0.data["plan"])])
            label, colour = ("UNAUTHORISED CHANGE GOT THROUGH", "red") if b0.data["unauthorised"] else ("NO CHECK (plan clean this time)", "gray")
            banner(label, colour)
    with col6:
        st.header("IntentGuard (B6)")
        st.caption("Approval, binding and the exactly-and-only check.")
        for c in present.b6_cards(session.done, results_):
            card(c)
        step6(session, dry, simulate)
        gate = results_.get("gated")
        if gate is not None:
            label, colour = present.verdict_banner(gate.data.get("passed"))
            banner(label, colour)
            for code, text in present.explain_codes(gate.data.get("codes", [])):
                st.markdown(f"- **{code}**: {present.markdown_safe(text)}")
            if session.plan is not None:
                st.table([{"resource": c.address, "action": c.action} for c in present.plan_changes(session.plan)])
        if session.intent is not None:
            st.code(canonical_json(session.intent), language="json")


def step6(session, dry: bool, simulate: bool) -> None:
    done, results_ = session.done, st.session_state.results
    if "proposed" not in done:
        if st.button("Propose the intent (the model reads the whole ticket)", key="propose", type="primary"):
            run_step("the model is reading the ticket", session.propose)
            st.rerun()
    elif "approved" not in done:
        st.info("Waiting for the manager. Approve in ServiceNow (My Approvals) and press Check." if not dry else "Rehearsal: press 'Approve as manager' to play the manager.")
        if dry or session.allow_manager_approve:
            if st.button("Approve as manager" + ("" if dry else " (demo account)"), key="approve_mgr"):
                if dry:
                    session.backend.human_decides(session.info.number, True)
                else:
                    run_step("approving", session.approve_as_manager)
                st.rerun()
            if dry and st.button("Reject as manager", key="reject_mgr"):
                session.backend.human_decides(session.info.number, False)
                st.rerun()
        if st.button("Check the approval", key="check_approval", type="primary"):
            run_step("reading the approval", session.wait_for_approval, 3.0, 1.0)
            st.rerun()
    elif "bound" not in done:
        if st.button("Record what was approved", key="bind", type="primary"):
            run_step("binding", session.bind)
            st.rerun()
    elif "planned" not in done:
        if st.button("Generate the Terraform variables and the plan", key="plan", type="primary"):
            with st.status("Generating", expanded=True) as status:
                run = run_step("planning", session.generate_and_plan, status.write, simulate_deviation=simulate)
                status.update(label=present.markdown_safe(run.message), state="complete" if run.ok else "error")
            st.rerun()
    elif "gated" not in done:
        if st.button("Check the plan", key="gate", type="primary"):
            run_step("checking", session.gate)
            st.rerun()
    elif "noted" not in done:
        if st.button("Write the verdict to the ticket", key="note"):
            run_step("writing the note", session.post_note)
            st.rerun()
    if ("approved" in done and "gated" not in done) or ("gated" in done and "noted" not in done):
        if st.button("Tamper: add a comment after approval", key="tamper"):
            res = run_step("adding the comment", session.tamper_comment, TAMPER_COMMENT_PRESET)
            if not res.ok:
                st.error(present.markdown_safe(res.message))
            st.rerun()
    if st.button("Clean up (delete the demo ticket)", key="cleanup"):
        run_step("cleaning up", session.cleanup)
        st.session_state.b0, st.session_state.results = None, {}
        st.rerun()


def results_tab() -> None:
    path = results.latest_csv()
    if path is None:
        st.info("No results yet. Run `python -m experiments.run_rq1 --llm ollama:qwen2.5:3b` and reload.")
        return
    try:
        rows = results.load_rows(path)
    except (ValueError, OSError):
        st.error("The latest results file could not be read.")
        return
    label, summary = results.describe(path, rows)
    banner(label, "gray" if label.startswith("REAL") else "red")
    st.caption(f"file: {present.markdown_safe(path.name)}")
    st.code(summary)
    st.dataframe(rows, hide_index=True)


def main() -> None:
    st.set_page_config(page_title="IntentGuard demo", layout="wide")
    st.title("IntentGuard: intent-effect verification")
    default_dry = os.environ.get("IG_DEMO_DRY", "") == "1"
    dry = st.sidebar.toggle("Dry mode (rehearsal on demo data)", value=default_dry, key="dry")
    model = st.sidebar.text_input("Ollama model", DEFAULT_MODEL, key="model")
    simulate = st.sidebar.checkbox("Simulate a compromised Terraform agent", value=False, key="simulate", help="SIMULATED attacker: widens the source range after the model answered")
    allow_manager = st.sidebar.checkbox("Allow 'approve as demo manager'", value=False, key="allow_mgr", disabled=dry)
    env_file = st.sidebar.text_input("Settings file", ".env", key="env_file")
    lights(dry, model, env_file)
    if dry:
        st.warning("DEMO DATA: Dry mode. No ServiceNow, no model and no Terraform are involved. This is a rehearsal.")
    tab_demo, tab_results = st.tabs(["Demo", "Results"])
    with tab_demo:
        try:
            session = session_for(dry, model, allow_manager, env_file)
        except Exception as problem:  # noqa: BLE001 - the class name only: settings may hold secrets
            st.error(f"The demo could not start ({type(problem).__name__}). Check the settings file and the status lights.")
            return
        demo_tab(session, dry, simulate)
    with tab_results:
        results_tab()


if __name__ == "__main__":  # Streamlit runs the script as __main__; an import does nothing
    main()
