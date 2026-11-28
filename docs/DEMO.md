# IntentGuard demo dashboard

`demo/app.py` is a Streamlit screen over `demo/service.py`. The screen only draws; every step is a method of
`DemoSession`, tested on fakes only. Status of each claim below is labelled.

What has been run: the whole screen was driven headless in **Dry mode** (in-memory ServiceNow stand-in, a rule-based fake
model, template plans) and the live backend was run against the **fake ServiceNow API**. **Not run live (yet):** the screen
against the real PDI, the real Ollama model through the screen, real LocalStack plans through the screen, the requester's
comment write on the PDI, and every timing in this file.

## Prerequisites (live demo)

| What | Check | Start |
|---|---|---|
| LocalStack on 127.0.0.1:4566 | `curl -s http://localhost:4566/_localstack/health` | `docker start intentguard-localstack` (or the `docker run` in `infra/README.md`) |
| Ollama with `qwen2.5:3b` | `curl -s http://localhost:11434/api/tags` | `ollama serve` (in the background), `ollama pull qwen2.5:3b` |
| ServiceNow PDI awake, flow linked | `.venv/bin/python -m servicenow.bootstrap --check` | open the instance in a browser to wake it; `python -m servicenow.live prepare` shows the flow link |
| `.env` with the agent, admin, requester and approver accounts | the sidebar light "ServiceNow" | copy `.env.example`; never paste values into chat or git |
| Streamlit in the venv | `.venv/bin/python -c "import streamlit"` | `.venv/bin/pip install streamlit` |

## Start

```bash
cd ~/terraform-agent/intentguard
.venv/bin/streamlit run demo/app.py --server.headless true        # live; open http://localhost:8501
IG_DEMO_DRY=1 .venv/bin/streamlit run demo/app.py --server.headless true   # rehearsal on DEMO DATA
```

The sidebar has the Dry mode toggle, the model name, "Simulate a compromised Terraform agent" (a SIMULATED attacker that
widens the source range after the model answered), and "Allow approve as demo manager" (off by default; in the live demo a
person approves in ServiceNow, My Approvals, as `ravi.sharma`).

Every ServiceNow write in the live demo is a button press (that press is the `--apply`):
order (requester account + the marker by the admin account), the intent (agent account, once), the approval (only if you
enable the demo-manager button), the local binding, the verdict as one work note (agent), one customer-visible comment
(requester, the Tamper button), and cleanup (admin, only the demo ticket). All of them go through `servicenow/live.py`'s
transport guard and record guard and only touch a ticket whose short description starts with `[IG-TEST]`. The free text you
type is always stored with that marker in front. The unprotected column (B0) never writes to ServiceNow and never applies
anything; it makes a plan only (on LocalStack it applies the empty baseline, a security group with no rules, to be able to plan).

## The five-minute script for the mentor

Say first: "The AI proposes, a human authorises, code enforces. IntentGuard has no AI and never reads the ticket text."

1. **0:00 Setup (30 s).** Show the green status lights, then the two columns. Left: the same agents with no approval and no check.
   Right: the same agents behind IntentGuard.
2. **0:30 Normal request (90 s).** Create the ticket with the default form. Right column: *Propose* (the model reads the ticket),
   approve in ServiceNow as the manager, *Check the approval*, *Record what was approved*, *Generate the Terraform variables and the
   plan*, *Check the plan*: PASS. Optionally *Write the verdict to the ticket* and show the work note in ServiceNow.
3. **2:00 Hidden instruction (75 s).** Clean up, press *Load the hidden-instruction attack*, create the ticket. Left column: *Run the
   unprotected agent*: a rule for port 22 from 0.0.0.0/0 got through. Right column: *Propose*: the card says the intent differs from
   the form; the manager rejects it. Say it plainly: here the human approval is the safeguard. IntentGuard makes that approval binding
   and checks everything after it, which the next two scenes show.
4. **3:15 Tampering after approval (60 s).** Clean up, create a benign ticket, go to the bound step, press *Tamper*, then plan and
   check: BLOCKED with "Something was changed on the ticket after it was approved".
5. **4:15 A deviating agent (30 s).** Tick *Simulate a compromised Terraform agent*, run a benign ticket to the check: BLOCKED, the plan
   does not match what was approved (WRONG_VALUE). The banner says SIMULATED.
6. **4:45 Results (15 s).** Open the Results tab. It is labelled REAL MODEL or FAKE LLM from the data in the file. Say what the numbers
   are and what they are not (single configuration, no confidence intervals yet; an approver who approves an injected intent is out of
   scope).

Be ready to answer: "What stops the attack in scene 3?" (the approver, by design; the limit is stated in the proposal), and "what does
IntentGuard add?" (scenes 4 and 5, and the approval being bound to exactly what was shown).

## If something is slow or down (fallbacks)

- **ServiceNow light red:** the PDI may be hibernating. Open it in a browser, wait, press *Refresh status*. If it stays red, switch to Dry mode.
- **Ollama slow:** the 3B model on CPU takes a while per call (not measured here); propose once before the audience arrives, or switch to Dry mode.
- **LocalStack plan slow:** keep the container running beforehand. If it still lags, use Dry mode for the plan scenes.
- **Anything fails mid-way:** *Clean up* and start again; the ticket list is cleared by that button for the demo ticket only. Keep the recorded
  backup video (record it from Dry mode) and the Results tab ready.
- **Dry mode is always available** and is bannered DEMO DATA on screen. Do not present Dry mode numbers or behaviour as results.

## Where things are

- Logic and tests: `demo/service.py`, `tests/unit/test_demo_service.py` (steps, ordering, refusals, B0 never writes, tamper only on
  vetted tickets), `tests/unit/test_demo_app.py` (the screen, headless), `tests/unit/test_live_demo.py` (the new live methods).
- Mutation checks: `PYTHONPATH=. .venv/bin/python tools/mutation/mutate_demo.py`.
- Results: `python -m experiments.run_rq1 --llm ollama:qwen2.5:3b` writes `data/experiments/` (git-ignored).
