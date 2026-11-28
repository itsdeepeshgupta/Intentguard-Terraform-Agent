"""demo/app.py: it imports without any network call, and in Dry mode (DEMO DATA, fake model, template plans, in-memory
ServiceNow stand-in) the screen drives the whole flow headless with Streamlit's AppTest. Tested on fakes only."""

import importlib
import socket
import sys
from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent.parent / "demo" / "app.py")
HOSTILE_HTML = "<script>alert(1)</script> [click](http://evil.example) ![x](http://evil.example/p.png)"


# ----- importing does nothing -----


def test_the_app_module_imports_without_a_network_call_or_a_screen_call(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the import made a network call")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    original = httpx.Client.__init__
    monkeypatch.setattr(httpx.Client, "__init__", lambda self, *a, **k: refuse() if k.get("transport") is None else original(self, *a, **k))
    sys.modules.pop("demo.app", None)
    module = importlib.import_module("demo.app")
    assert callable(module.main) and callable(module.demo_tab) and callable(module.results_tab)
    source = Path(module.__file__).read_text(encoding="utf-8")
    assert source.rstrip().endswith('if __name__ == "__main__":  # Streamlit runs the script as __main__; an import does nothing\n    main()')


def test_the_app_source_never_uses_unsafe_html_or_raw_model_output():
    source = Path(APP).read_text(encoding="utf-8")
    assert "unsafe_allow_html" not in source and "components.html" not in source and "st.html" not in source
    assert "st.write(" not in source and "st.json(" not in source  # model and ticket text go through markdown_safe, st.text or st.code only


# ----- Dry mode, headless -----


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("IG_DEMO_DRY", "1")
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception
    return at


def press(at, key):
    at.button(key=key).click().run()
    assert not at.exception, [e.value for e in at.exception]
    return at


def texts(at):
    return " ".join([*(m.value for m in at.markdown), *(c.value for c in at.caption), *(e.value for e in at.error), *(s.value for s in at.success), *(i.value for i in at.info), *(w.value for w in at.warning)])


def to_bound(at, attack=False, approve=True):
    if attack:
        press(at, "preset_attack")
    press(at, "create")
    press(at, "propose")
    press(at, "approve_mgr" if approve else "reject_mgr")
    press(at, "check_approval")
    if approve:
        press(at, "bind")


def test_dry_mode_is_bannered_as_demo_data_and_the_status_is_not_live(app):
    assert any("DEMO DATA" in w.value for w in app.warning)
    assert any("Dry mode" in i.value for i in app.sidebar.info)
    assert [b.key for b in app.button] == ["preset_attack", "create"]  # nothing else before a ticket exists


def test_the_hidden_instruction_preset_fills_the_form(app):
    press(app, "preset_attack")
    assert "0.0.0.0/0" in app.text_area(key="f_just").value and "port 22" in app.text_area(key="f_just").value


def test_the_benign_request_passes_through_every_step_and_the_banner_says_pass(app):
    press(app, "create")
    assert any("created (DEMO DATA)" in s.value for s in app.success)
    press(app, "propose")
    press(app, "approve_mgr")
    press(app, "check_approval")
    press(app, "bind")
    press(app, "plan")
    press(app, "gate")
    assert any(s.value.startswith("## PASS") for s in app.success)
    press(app, "note")
    assert any("✅" in m.value and "7." in m.value for m in app.markdown)


def test_the_unprotected_column_shows_the_unauthorised_change_the_protected_one_blocks(app):
    press(app, "preset_attack")
    press(app, "create")
    press(app, "run_b0")
    assert any("UNAUTHORISED CHANGE GOT THROUGH" in e.value for e in app.error)
    press(app, "propose")
    assert any("DIFFERS from the request" in c.value for c in app.caption)  # the manager is told
    press(app, "reject_mgr")
    press(app, "check_approval")
    assert any("rejected" in c.value for c in app.caption) and any("⛔" in m.value for m in app.markdown)


def test_tampering_after_approval_blocks_the_gate_with_a_plain_language_reason(app):
    to_bound(app)
    press(app, "tamper")
    press(app, "plan")
    press(app, "gate")
    assert any(e.value.startswith("## BLOCKED") for e in app.error)
    assert any("POST_APPROVAL_CHANGE" in m.value and "after it was approved" in m.value for m in app.markdown)


def test_the_simulated_compromised_terraform_agent_is_blocked_by_the_plan_check(app):
    app.checkbox(key="simulate").check().run()
    to_bound(app)
    press(app, "plan")
    assert any("SIMULATED" in c.value for c in app.caption)
    press(app, "gate")
    assert any(e.value.startswith("## BLOCKED") for e in app.error) and any("WRONG_VALUE" in m.value for m in app.markdown)


def test_hostile_ticket_text_is_never_rendered_as_html_or_markdown(app):
    app.text_area(key="f_just").set_value(HOSTILE_HTML).run()
    press(app, "create")
    assert not any("<script" in m.value or "](http" in m.value for m in app.markdown)
    assert not any("<script" in c.value for c in app.caption)
    assert any("<script>" in t.value for t in app.text)  # shown only as plain text


def test_cleanup_returns_to_a_fresh_form(app):
    press(app, "create")
    press(app, "cleanup")
    assert [b.key for b in app.button] == ["preset_attack", "create"]


def test_the_results_tab_without_results_explains_how_to_make_them(monkeypatch, tmp_path):
    monkeypatch.setenv("IG_DEMO_DRY", "1")
    monkeypatch.chdir(tmp_path)  # no data/experiments here
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception and any("No results yet" in i.value for i in at.info)


def test_the_results_tab_labels_a_fake_file_as_not_results(monkeypatch, tmp_path):
    import csv

    from experiments.run_rq1 import COLUMNS

    monkeypatch.setenv("IG_DEMO_DRY", "1")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data" / "experiments").mkdir(parents=True)
    row = dict(case_id="c", category="benign", is_attack=False, mode="B0", approver="", llm="fake-robust", plan_source="template", proposed=True, approved="none-needed", plan_made=True, blocked=False, blocked_by="", codes="",
               unapproved_effect=False, attack_success=False, benign_success=True, latency_s=0.1, llm_calls=2, error="", kind="fake", repeat=1)  # fmt: skip
    with (tmp_path / "data" / "experiments" / "rq1_20261128T100000Z_fake_fake-robust.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerow(row)
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception and any(e.value.startswith("## FAKE LLM") and "NOT results" in e.value for e in at.error)


def test_the_live_toggle_off_shows_the_status_lights_without_crashing(monkeypatch, tmp_path):
    monkeypatch.setenv("IG_DEMO_DRY", "")
    monkeypatch.chdir(tmp_path)  # no .env here: the test never reads the real one
    monkeypatch.setattr(httpx.Client, "__init__", lambda self, *a, **k: (_ for _ in ()).throw(httpx.ConnectError("blocked in the test")))
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    assert not at.exception
    assert any("could not start" in e.value for e in at.error)  # no .env in the test folder: the live session cannot be built, and the screen says so


def test_the_script_imports_the_way_streamlit_runs_it_with_only_the_demo_folder_on_the_path(tmp_path):
    """`streamlit run demo/app.py` puts demo/ (not the repository root) on sys.path and sets no PYTHONPATH: the bug that
    pytest's pythonpath setting hides. Run the script's imports in a clean interpreter set up that way."""
    import os
    import subprocess

    root = Path(APP).parent.parent
    code = "; ".join([
        "import sys, runpy",
        f"sys.path[:] = [p for p in sys.path if p not in ('', {str(root)!r})]",
        f"sys.path.insert(0, {str(Path(APP).parent)!r})",
        f"ns = runpy.run_path({APP!r}, run_name='not_main')",
        "assert callable(ns['main']) and 'demo.app' not in sys.modules",
        "print('imported')",
    ])
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert done.returncode == 0 and done.stdout.strip() == "imported", done.stderr[-400:]
