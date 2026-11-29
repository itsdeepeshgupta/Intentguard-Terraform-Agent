"""The request pipeline as operations. No Streamlit. Stateless apart from the portal store: every operation re-reads ServiceNow.

submit        order the ticket (the employee) and let the agent propose an intent (written to the ticket once).
decide        the manager approves or rejects through ServiceNow; an approval continues with advance().
advance       idempotent automation after an approval: record what was approved, make the plan, check it, write the verdict
              to the ticket. It can be called again safely (the admin's "continue" button).
recheck       run the check again from fresh evidence (what a pull request check would do later).
comment       the employee adds a comment (after approval it voids the approval: shown by the next check).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Callable

from demo.service import StepResult, form_intent
from intentguard.agent.intent_agent import IntentAgent
from intentguard.agent.tf_agent import TfAgent
from intentguard.gate import gate as run_gate
from intentguard.intent import canonical_json, parse_intent_json
from intentguard.verifier.approval import verify_approval
from portal.backend import approval_state
from portal.stages import Facts
from portal.store import PortalStore, Record


def _error(step: str, problem: Exception) -> StepResult:
    return StepResult(step, "error", f"{type(problem).__name__}: the step failed (no detail is shown; see the terminal log)")


class Workflow:
    def __init__(self, backend, store: PortalStore, *, intent_llm, tf_llm, plans, gate_fn: Callable = run_gate, progress: Callable[[str], None] = lambda _: None) -> None:
        self.backend, self.store, self._intent_llm, self._tf_llm, self._plans, self._gate = backend, store, intent_llm, tf_llm, plans, gate_fn
        self.progress = progress

    # ---- the employee ----

    def submit(self, form: dict) -> list[StepResult]:
        try:
            self.progress("creating the ticket in ServiceNow")
            info = self.backend.order(dict(form))
        except Exception as problem:  # noqa: BLE001
            if type(problem).__name__ == "Refused":
                return [StepResult("request", "refused", str(problem))]
            return [_error("request", problem)]
        results = [StepResult("request", "done", f"ticket {info.number} created", {"number": info.number, "url": info.url})]
        try:
            self.progress("the agent is reading the ticket")
            ticket = self.backend.read_ticket(info.number)
            proposal = IntentAgent(self._intent_llm).propose(ticket, [])
            if proposal.intent is None:
                self.store.put(Record(info.number, info.sys_id, proposal_failed=True))
                return results + [StepResult("intent", "error", f"the model gave no usable intent ({proposal.refusal})", {"refusal": proposal.refusal})]
            self.backend.write_intent(info.number, proposal.intent)
            matches = canonical_json(proposal.intent) == canonical_json(form_intent(ticket.ref.sys_id, ticket.variables))
            self.store.put(Record(info.number, info.sys_id, matches_form=matches))
        except Exception as problem:  # noqa: BLE001
            return results + [_error("intent", problem)]
        return results + [StepResult("intent", "done", "the intent was written to the ticket", {"matches_form": matches})]

    def comment(self, number: str, text: str) -> StepResult:
        try:
            self.backend.comment(number, text)
        except Exception as problem:  # noqa: BLE001
            return StepResult("comment", "refused", str(problem)) if type(problem).__name__ == "Refused" else _error("comment", problem)
        return StepResult("comment", "done", "your comment was added")

    # ---- the manager ----

    def decide(self, number: str, approve: bool) -> list[StepResult]:
        try:
            self.backend.decide(number, approve)
        except Exception as problem:  # noqa: BLE001
            return [StepResult("approval", "refused", str(problem)) if type(problem).__name__ == "Refused" else _error("approval", problem)]
        done = StepResult("approval", "done" if approve else "blocked", "approved" if approve else "rejected")
        return [done] + (self.advance(number) if approve else [])

    # ---- the automation ----

    def advance(self, number: str) -> list[StepResult]:
        results: list[StepResult] = []
        try:
            evidence = self.backend.evidence(number)
            if approval_state(evidence) != "approved":
                return [StepResult("advance", "refused", "the request is not approved")]
            rec = self.store.get(number) or Record(number, evidence.ticket.sys_id)
            if evidence.binding is None:
                self.progress("recording what was approved")
                reasons = sorted(r.value for r in verify_approval(evidence).reasons)
                if reasons != ["NO_BINDING"]:
                    rec = replace(rec, passed=False, codes=tuple(reasons), summary="BLOCKED: approval=" + ",".join(reasons))
                    return results + [StepResult("record", "blocked", "the approval cannot be recorded", {"codes": reasons}), self._note(number, rec)]
                self.backend.bind(number)
                results.append(StepResult("record", "done", "what was approved is recorded"))
                evidence = self.backend.evidence(number)
            if rec.plan is None:
                self.progress("the Terraform agent is writing the variables")
                tf = TfAgent(self._tf_llm).generate(parse_intent_json(evidence.intent_text or ""))
                if tf.tfvars is None:
                    return results + [StepResult("plan", "error", f"the model gave no usable variables ({tf.refusal})", {"refusal": tf.refusal})]
                self.progress("making the Terraform plan")
                rec = replace(rec, tfvars=tf.tfvars, plan=self._plans.plan_for(tf.tfvars))
                self.store.put(rec)
                results.append(StepResult("plan", "done", "the plan is ready"))
            self.progress("IntentGuard is checking the plan")
            results.append(self._check(number, rec))
        except Exception as problem:  # noqa: BLE001
            results.append(_error("advance", problem))
        return results

    def recheck(self, number: str) -> StepResult:
        try:
            rec = self.store.get(number)
            if rec is None or rec.plan is None:
                return StepResult("check", "refused", "there is no plan to check yet")
            return self._check(number, rec)
        except Exception as problem:  # noqa: BLE001
            return _error("check", problem)

    def _check(self, number: str, rec: Record) -> StepResult:
        verdict = self._gate(self.backend.evidence(number), rec.plan)  # fresh evidence: a comment added since approval is visible here
        rec = replace(rec, passed=verdict.passed, codes=tuple(verdict.codes), summary=verdict.summary)
        note = self._note(number, rec)
        return StepResult("check", "done" if verdict.passed else "blocked", "PASS" if verdict.passed else "BLOCKED", {"codes": list(verdict.codes), "summary": verdict.summary, "note": note.status})

    def _note(self, number: str, rec: Record) -> StepResult:
        """Write the verdict to the ticket once per distinct verdict, then save the record."""
        from servicenow.live import gate_note_text

        class _V:
            summary = rec.summary

        if rec.noted_summary != rec.summary:
            self.backend.note(number, gate_note_text(_V))
            rec = replace(rec, noted_summary=rec.summary)
        self.store.put(rec)
        return StepResult("note", "done", "the verdict is on the ticket")

    # ---- reading ----

    def facts(self, number: str) -> Facts:
        evidence = self.backend.evidence(number)
        rec = self.store.get(number)
        return Facts(exists=True, intent=bool((evidence.intent_text or "").strip()), approval=approval_state(evidence), bound=evidence.binding is not None,
                     plan=bool(rec and rec.plan), passed=rec.passed if rec else None, proposal_failed=bool(rec and rec.proposal_failed))  # fmt: skip

    def record(self, number: str) -> Record | None:
        return self.store.get(number)

    def cleanup(self, number: str) -> StepResult:
        try:
            self.backend.cleanup(number)
            self.store.delete(number)
        except Exception as problem:  # noqa: BLE001
            return _error("cleanup", problem)
        return StepResult("cleanup", "done", f"{number} was deleted")
