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
from intentguard.ticket_source import IGState
from intentguard.ticket_source.states import can_transition
from portal.backend import approval_state
from portal.scm import pr_body, pr_title
from portal.stages import Facts
from portal.store import PortalStore, Record
from portal.triage import triage


def _error(step: str, problem: Exception) -> StepResult:
    return StepResult(step, "error", f"{type(problem).__name__}: the step failed (no detail is shown; see the terminal log)")


class Workflow:
    def __init__(self, backend, store: PortalStore, *, intent_llm, tf_llm, plans, gate_fn: Callable = run_gate, progress: Callable[[str], None] = lambda _: None, scm=None, applier=None) -> None:
        self.backend, self.store, self._intent_llm, self._tf_llm, self._plans, self._gate = backend, store, intent_llm, tf_llm, plans, gate_fn
        self.progress = progress
        self.scm, self.applier = scm, applier  # None: the pipeline stops after the check (source control is not connected)

    # ---- the agent's messages and the ticket state ----

    def _say(self, number: str, text: str) -> None:
        """One agent message: kept for the portal and written to the ticket as an internal work note (never a customer-visible
        comment: a comment by the agent after approval would void the approval)."""
        rec = self.store.get(number)
        if rec is not None:
            self.store.put(replace(rec, activity=rec.activity + (("IntentGuard agent", text),)))
        self.backend.note(number, text)

    def _move(self, number: str, state: IGState) -> None:
        """Move the ticket along the allowed state graph; a move the graph does not allow is skipped, not forced."""
        current = self.backend.ig_state(number)
        if current != state and can_transition(current, state):
            self.backend.set_state(number, state)

    def _update(self, number: str, **changes) -> Record:
        rec = replace(self.store.get(number), **changes)
        self.store.put(rec)
        return rec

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
                self.store.put(rec)
                self._move(number, IGState.APPROVED)
                self._say(number, "Approval recorded. The Terraform agent is preparing the change.")
                rec = self.store.get(number)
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
        rec = replace(self.store.get(number) or rec, passed=verdict.passed, codes=tuple(verdict.codes), summary=verdict.summary)
        changed = rec.noted_summary != rec.summary  # a repeated verdict is not announced again
        note = self._note(number, rec)
        if not verdict.passed:
            self._move(number, IGState.BLOCKED)
            if changed:
                self._say(number, "IntentGuard blocked the change: " + ", ".join(verdict.codes))
        elif self.scm is not None:
            self._open_pr(number)
        return StepResult("check", "done" if verdict.passed else "blocked", "PASS" if verdict.passed else "BLOCKED", {"codes": list(verdict.codes), "summary": verdict.summary, "note": note.status})

    # ---- the pull request, the merge, apply and verify, close ----

    def _open_pr(self, number: str) -> None:
        rec = self.store.get(number)
        if rec is None or rec.pr_state or rec.tfvars is None:
            return
        evidence = self.backend.evidence(number)
        ticket = self.backend.read_ticket(number)
        t = triage(ticket.catalog_item, ticket.variables)
        approver = evidence.approvals[0].decided_by if evidence.approvals else ""
        body = pr_body(number, requested_by=evidence.requested_for.user_name, approved_by=approver or "", resource=t.resource, action=t.action,
                       request_type=t.request_type, change="1 variables entry added (infra/sg_port/vars.json)")  # fmt: skip
        pr = self.scm.open_pr(number, pr_title(number, t.action), body, rec.tfvars)
        self._update(number, pr={"number": pr.number, "url": pr.url, "title": pr.title, "body": pr.body, "branch": pr.branch, "diff": pr.diff}, pr_state="open")
        self._move(number, IGState.PR_OPEN)
        self._say(number, f"Pull request #{pr.number} opened. It needs a human reviewer to merge it.")

    def sync(self, number: str) -> list[StepResult]:
        """Look at the pull request. Merged: check again from fresh evidence, apply, verify, close. Idempotent."""
        results: list[StepResult] = []
        try:
            rec = self.store.get(number)
            if self.scm is None or rec is None or rec.pr_state not in ("open", "merged") or rec.closed:
                return [StepResult("sync", "refused", "there is nothing to follow yet")]
            pr = self.scm.status(number)
            if pr is None:
                return [StepResult("sync", "refused", "the pull request was not found")]
            if pr.state == "closed":
                self._update(number, pr_state="closed")
                self._move(number, IGState.BLOCKED)
                self._say(number, "The pull request was closed without a merge. Nothing was applied.")
                return [StepResult("merge", "blocked", "closed without a merge")]
            if pr.state == "open":
                return [StepResult("merge", "waiting", "waiting for a reviewer")]
            if rec.applied is None:
                rec = self._update(number, pr_state="merged")
                self._say(number, f"Pull request #{pr.number} was merged. IntentGuard is checking the approval again before applying.")
                verdict = self._gate(self.backend.evidence(number), rec.plan)  # the approval must still be valid at merge time
                if not verdict.passed:
                    self._update(number, passed=False, codes=tuple(verdict.codes), summary=verdict.summary, applied=False)
                    self._move(number, IGState.BLOCKED)
                    self._say(number, "Not applied: the check no longer passes (" + ", ".join(verdict.codes) + ").")
                    return [StepResult("apply", "blocked", "the check no longer passes", {"codes": list(verdict.codes)})]
                if self.applier is None:
                    return [StepResult("apply", "refused", "no applier is connected")]
                self.progress("applying the merged change")
                outcome = self.applier.apply(rec.tfvars)
                if not outcome.ok:
                    self._update(number, applied=False)
                    self._move(number, IGState.BLOCKED)
                    self._say(number, "The apply failed. The ticket stays open.")
                    return [StepResult("apply", "error", "the apply failed")]
                rec = self._update(number, applied=True)
                self._say(number, "The change was applied. Verifying the created resources.")
                results.append(StepResult("apply", "done", "applied"))
            if rec.verified is None and rec.applied:
                self.progress("verifying the created resources")
                checks = self.applier.verify(rec.tfvars)
                ok = all(c.ok for c in checks)
                rec = self._update(number, verified=ok, checks=tuple((c.name, c.ok) for c in checks))
                if not ok:
                    self._move(number, IGState.BLOCKED)
                    self._say(number, "Verification failed: " + ", ".join(c.name for c in checks if not c.ok) + ". The ticket stays open.")
                    return results + [StepResult("verify", "error", "verification failed")]
                self._move(number, IGState.VERIFIED)
                self._say(number, f"Verified {len(checks)} checks on the created resources.")
                results.append(StepResult("verify", "done", "verified"))
            if rec.verified and not rec.closed:
                self._move(number, IGState.CLOSED)
                self._update(number, closed=True)
                self._say(number, "Resolved. Closing the ticket.")
                results.append(StepResult("close", "done", "the ticket was closed"))
        except Exception as problem:  # noqa: BLE001
            results.append(_error("sync", problem))
        return results

    def simulate_merge(self, number: str) -> StepResult:
        """Dry mode only: what the human reviewer does on GitHub."""
        if self.scm is None or not hasattr(self.scm, "merge"):
            return StepResult("merge", "refused", "merging is done by a person on GitHub")
        self.scm.merge(number)
        return StepResult("merge", "done", "merged (simulated reviewer)")

    def triage_for(self, number: str):
        ticket = self.backend.read_ticket(number)
        return triage(ticket.catalog_item, ticket.variables)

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
                     plan=bool(rec and rec.plan), passed=rec.passed if rec else None, proposal_failed=bool(rec and rec.proposal_failed),
                     pr_state=rec.pr_state if rec else "", applied=rec.applied if rec else None, verified=rec.verified if rec else None,
                     closed=bool(rec and rec.closed), scm=self.scm is not None)  # fmt: skip

    def record(self, number: str) -> Record | None:
        return self.store.get(number)

    def cleanup(self, number: str) -> StepResult:
        try:
            self.backend.cleanup(number)
            self.store.delete(number)
        except Exception as problem:  # noqa: BLE001
            return _error("cleanup", problem)
        return StepResult("cleanup", "done", f"{number} was deleted")
