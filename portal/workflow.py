"""The request pipeline as operations. No Streamlit. Stateless apart from the portal store: every operation re-reads ServiceNow.

submit        order the ticket (the employee) and let the agent propose an intent (written to the ticket once).
decide        the manager approves or rejects through ServiceNow; an approval continues with advance().
advance       idempotent automation after an approval: record what was approved, make the plan, check it, write the verdict
              to the ticket. It can be called again safely (the admin's "continue" button).
recheck       run the check again from fresh evidence (what a pull request check would do later).
comment       the employee adds a comment (after approval it voids the approval: shown by the next check).
"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import datetime, timezone
from typing import Callable

from demo.service import StepResult, form_intent
from intentguard.agent.intent_agent import IntentAgent
from intentguard.agent.tf_agent import TfAgent
from intentguard.gate import gate as run_gate
from intentguard.intent import canonical_json, parse_intent_json
from intentguard.verifier.approval import verify_approval
from intentguard.ticket_source import IGState
from intentguard.ticket_source.states import can_transition
from portal.apply import ApplyContext
from portal.backend import approval_state
from portal.scm import pr_body, pr_title
from portal.stages import Facts
from portal.store import PortalStore, Record
from portal.triage import triage


def _error(step: str, problem: Exception) -> StepResult:
    return StepResult(step, "error", f"{type(problem).__name__}: the step failed (no detail is shown; see the terminal log)")


class Workflow:
    def __init__(self, backend, store: PortalStore, *, intent_llm, tf_llm, plans, gate_fn: Callable = run_gate, progress: Callable[[str], None] = lambda _: None, scm=None, applier=None, provenance_path=None, provenance_target: str = "localstack", stack=None) -> None:
        self.backend, self.store, self._intent_llm, self._tf_llm, self._plans, self._gate = backend, store, intent_llm, tf_llm, plans, gate_fn
        self.progress = progress
        self.stack = stack  # set: the EC2 stack (portal/ec2_stack.py). The pull request is opened FIRST and the real plan is made from its content
        self.scm, self.applier = scm, applier  # None: the pipeline stops after the check (source control is not connected)
        self.provenance_path, self.provenance_target = provenance_path, provenance_target  # set: a provenance record is made at pull request time and REQUIRED at apply time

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
        if current is None and state != IGState.PROPOSED:
            # Observed on the PDI: the intent write leaves u_ig_state empty, and the graph allows only (none) -> proposed.
            self.backend.set_state(number, IGState.PROPOSED)
            current = IGState.PROPOSED
        if current != state and can_transition(current, state):
            self.backend.set_state(number, state)

    def _update(self, number: str, **changes) -> Record:
        rec = replace(self.store.get(number), **changes)
        self.store.put(rec)
        return rec

    # ---- the employee ----

    def submit(self, form: dict) -> list[StepResult]:
        form = dict(form)
        attack = bool(form.pop("attack", False))  # the demo's "hide an instruction" box: such a request is plan only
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
                self.store.put(Record(info.number, info.sys_id, proposal_failed=True, attack=attack))
                return results + [StepResult("intent", "error", f"the model gave no usable intent ({proposal.refusal})", {"refusal": proposal.refusal})]
            self.backend.write_intent(info.number, proposal.intent)
            matches = canonical_json(proposal.intent) == canonical_json(form_intent(ticket.ref.sys_id, ticket.variables))
            self.store.put(Record(info.number, info.sys_id, matches_form=matches, attack=attack or not matches))
            self._move(info.number, IGState.PROPOSED)  # the ticket now says "proposed" (the graph's first state)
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
            if rec.plan is None and self.stack is not None:
                return results + self._advance_stack(number, rec, evidence)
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
            if rec is not None and rec.closed:
                return StepResult("check", "refused", "the ticket is closed")  # observed: closing adds closure bookkeeping events, so a later check would report a false change
            if rec is None or rec.plan is None:
                return StepResult("check", "refused", "there is no plan to check yet")
            return self._check(number, rec)
        except Exception as problem:  # noqa: BLE001
            return _error("check", problem)

    # ---- the EC2 stack: the pull request first, then the real plan from its content, then the check and the commit status ----

    def _pr_text(self, number: str, change: str) -> tuple[str, str]:
        evidence, ticket = self.backend.evidence(number), self.backend.read_ticket(number)
        t = triage(ticket.catalog_item, ticket.variables)
        approver = evidence.approvals[0].decided_by if evidence.approvals else ""
        body = pr_body(number, requested_by=evidence.requested_for.user_name, approved_by=approver or "", resource=t.resource, action=t.action, request_type=t.request_type, change=change)
        return pr_title(number, t.action), body

    @staticmethod
    def _pr_record(pr) -> dict:
        return {"number": pr.number, "url": pr.url, "title": pr.title, "body": pr.body, "branch": pr.branch, "diff": pr.diff, "path": pr.path, "head_sha": pr.head_sha,
                "file_sha256": hashlib.sha256(pr.file_bytes).hexdigest()}  # fmt: skip

    def _advance_stack(self, number: str, rec: Record, evidence) -> list[StepResult]:
        from portal.demo_vars import NotExpressible

        self.progress("the Terraform agent is writing the variables")
        tf = TfAgent(self._tf_llm).generate(parse_intent_json(evidence.intent_text or ""))
        if tf.tfvars is None:
            return [StepResult("plan", "error", f"the model gave no usable variables ({tf.refusal})", {"refusal": tf.refusal})]
        rec = self._update(number, tfvars=tf.tfvars)
        try:
            data = self.stack.render(tf.tfvars, number)
        except NotExpressible:
            self._move(number, IGState.BLOCKED)
            self._say(number, "IntentGuard did not plan this request: it cannot be written as one inbound-rule request file for this stack.")
            return [StepResult("plan", "blocked", "the variables cannot be written as a request file for this stack", {"codes": ["NOT_EXPRESSIBLE"]})]
        attack = bool(rec.attack or rec.matches_form is not True)  # an intent that differs from the form: plan only, no pull request, never applied
        pr = None
        results: list[StepResult] = []
        if self.scm is not None and not attack:
            self.progress("opening the pull request")
            title, body = self._pr_text(number, f"1 request file added ({self.stack.writer.path(number)})")
            pr = self.scm.open_pr(number, title, body, tf.tfvars)
            data = pr.file_bytes  # the plan is made from the content of the pull request, not from what was rendered here
            rec = self._update(number, pr=self._pr_record(pr), pr_state="open")
            results.append(StepResult("pull request", "done", f"pull request #{pr.number} opened"))
        self.progress("making the Terraform plan on the sandbox account")
        try:
            plan = self.stack.plans.plan_request(number, data)
        except Exception as problem:  # noqa: BLE001 - no plan, so no check: the pull request must not look fine
            if pr is not None:
                self._post_status(number, pr.head_sha, False, ("PLAN_FAILED",))
            self._move(number, IGState.BLOCKED)
            self._say(number, "No plan could be made for this request (the identity or VPC check, the baseline or terraform refused or failed). Nothing was applied.")
            return results + [_error("plan", problem)]
        rec = self._update(number, plan=plan)
        results.append(StepResult("plan", "done", "the plan is ready"))
        self.progress("IntentGuard is checking the plan")
        return results + [self._stack_check(number, rec, pr)]

    def _post_status(self, number: str, sha: str, passed: bool, codes: tuple[str, ...]) -> None:
        post = getattr(self.scm, "post_status", None)
        if post is None:
            return
        try:
            post(sha, passed, codes)
        except Exception:  # noqa: BLE001 - a status that cannot be posted never stops the pipeline; the ticket says so
            self._say(number, "The commit status intentguard/check could not be posted to GitHub.")

    def _stack_check(self, number: str, rec: Record, pr_obj=None) -> StepResult:
        """The gate on the real plan, then the commit status on the pull request's head commit (success or failure, codes only)."""
        evidence = self.backend.evidence(number)
        verdict = self._gate(evidence, rec.plan)
        passed, codes, summary = bool(verdict.passed), list(verdict.codes), verdict.summary
        current = None
        if rec.pr and self.scm is not None:
            current = pr_obj or self.scm.status(number)
            if current is None or current.head_sha != rec.pr.get("head_sha") or hashlib.sha256(current.file_bytes).hexdigest() != rec.pr.get("file_sha256"):
                passed, codes, summary = False, codes + ["PR_CHANGED_SINCE_PLAN"], "BLOCKED: pull request changed since the plan was made"  # the plan is not of this content
        if passed and current is not None and self.provenance_path:
            try:
                try:
                    known = self._provenance_for(evidence, rec.plan)
                except Exception:  # noqa: BLE001 - no store yet
                    known = None
                if known is None:
                    self._record_provenance(number, current)  # binds this plan to the head commit and the exact file
            except Exception:  # noqa: BLE001 - fail closed
                passed, codes, summary = False, codes + ["PROVENANCE_NOT_RECORDED"], "BLOCKED: the provenance record could not be made"
        rec = replace(self.store.get(number) or rec, passed=passed, codes=tuple(codes), summary=summary)
        changed = rec.noted_summary != rec.summary
        note = self._note(number, rec)
        if current is not None:
            self._post_status(number, current.head_sha, passed, tuple(codes))
        if not passed:
            self._move(number, IGState.BLOCKED)
            if changed:
                self._say(number, "IntentGuard blocked the change: " + ", ".join(codes))
        elif current is not None:
            self._move(number, IGState.PR_OPEN)
            if changed:
                self._say(number, f"Pull request #{current.number} is open and the check passed. It needs a human reviewer to merge it.")
        return StepResult("check", "done" if passed else "blocked", "PASS" if passed else "BLOCKED", {"codes": codes, "summary": summary, "note": note.status})

    def _check(self, number: str, rec: Record) -> StepResult:
        if self.stack is not None:
            return self._stack_check(number, rec)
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
        self._update(number, pr={"number": pr.number, "url": pr.url, "title": pr.title, "body": pr.body, "branch": pr.branch, "diff": pr.diff, "path": pr.path,
                                 "head_sha": pr.head_sha, "file_sha256": hashlib.sha256(pr.file_bytes).hexdigest()}, pr_state="open")  # fmt: skip
        self._record_provenance(number, pr)
        self._move(number, IGState.PR_OPEN)
        self._say(number, f"Pull request #{pr.number} opened. It needs a human reviewer to merge it.")

    def _record_provenance(self, number: str, pr) -> None:
        """When a provenance store is set: bind THIS plan to the approved intent, the pull request head commit and the exact
        request file. The apply step later requires this record to match what was really merged."""
        if not self.provenance_path:
            return
        from intentguard.provenance import build_record
        from intentguard.provenance_store import ProvenanceStore

        rec, evidence = self.store.get(number), self.backend.evidence(number)
        if rec is None or rec.plan is None or evidence.binding is None:
            raise RuntimeError("no plan or no binding to record")
        record = build_record(ticket_sys_id=evidence.ticket.sys_id, intent_hash=evidence.binding.bound_hash, plan_json=rec.plan, commit_sha=pr.head_sha,
                              tfvars_bytes=pr.file_bytes, terraform_version=str(rec.plan.get("terraform_version") or "unknown"), target=self.provenance_target,
                              created_at=datetime.now(timezone.utc))  # fmt: skip
        with ProvenanceStore(self.provenance_path) as store:
            store.put(record)

    def _provenance_for(self, evidence, plan):
        if not self.provenance_path:
            return None
        from intentguard.provenance import plan_sha256
        from intentguard.provenance_store import ReadOnlyProvenanceStore

        with ReadOnlyProvenanceStore(self.provenance_path) as store:
            return store.get(evidence.ticket.sys_id, plan_sha256(plan) or "")

    def _block_apply(self, number: str, text: str, codes: tuple[str, ...] = ()) -> list[StepResult]:
        self._update(number, applied=False)
        self._move(number, IGState.BLOCKED)
        self._say(number, text)
        return [StepResult("apply", "blocked", text, {"codes": list(codes)})]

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
                if rec.attack or rec.matches_form is not True:
                    return self._block_apply(number, "Not applied: this request is marked as an attack or its intent differed from the form. Attack cases are plan only.", ("ATTACK_CASE_NO_APPLY",))
                if hashlib.sha256(pr.file_bytes).hexdigest() != (rec.pr or {}).get("file_sha256"):
                    return self._block_apply(number, "Not applied: the merged file is not the file that was checked (MERGED_CONTENT_DIFFERS).", ("MERGED_CONTENT_DIFFERS",))
                evidence = self.backend.evidence(number)
                provenance = self._provenance_for(evidence, rec.plan)
                extra = {"provenance": provenance, "commit_sha": pr.head_sha, "tfvars_bytes": pr.file_bytes, "require_provenance": True} if self.provenance_path else {}
                verdict = self._gate(evidence, rec.plan, **extra)  # the approval must still be valid at merge time
                if not verdict.passed:
                    self._update(number, passed=False, codes=tuple(verdict.codes), summary=verdict.summary)
                    return self._block_apply(number, "Not applied: the check no longer passes (" + ", ".join(verdict.codes) + ").", tuple(verdict.codes))
                if pr.head_sha != (rec.pr or {}).get("head_sha"):  # with provenance the gate above already says PROV_COMMIT_MISMATCH; this is the same comparison without it
                    return self._block_apply(number, "Not applied: the head commit of the merged pull request is not the commit that was checked (MERGED_HEAD_DIFFERS).", ("MERGED_HEAD_DIFFERS",))
                if self.applier is None:
                    return [StepResult("apply", "refused", "no applier is connected")]
                self.progress("applying the merged change")
                ctx = ApplyContext(number, evidence, pr.head_sha, pr.file_bytes, bool(rec.attack), provenance)
                outcome = self.applier.apply(rec.tfvars, ctx)
                if not outcome.ok:
                    self._update(number, applied=False)
                    self._move(number, IGState.BLOCKED)
                    self._say(number, "The apply failed or was refused" + (f" ({outcome.detail})" if outcome.detail else "") + ". The ticket stays open.")
                    return [StepResult("apply", "error", "the apply failed")]
                rec = self._update(number, applied=True)
                self._say(number, "The change was applied. Verifying the created resources.")
                results.append(StepResult("apply", "done", "applied"))
            if rec.verified is None and rec.applied:
                self.progress("verifying the created resources")
                checks = self.applier.verify(rec.tfvars, ApplyContext(number, self.backend.evidence(number), (rec.pr or {}).get("head_sha", ""), pr.file_bytes, bool(rec.attack)))
                ok = all(c.ok for c in checks)
                rec = self._update(number, verified=ok, checks=tuple((c.name, c.ok) for c in checks))
                if not ok:
                    self._move(number, IGState.BLOCKED)
                    self._say(number, "Verification failed: " + ", ".join(c.name for c in checks if not c.ok) + ". The ticket stays open.")
                    note = getattr(self.applier, "rollback_note", None)
                    if note is not None:
                        self._say(number, note(rec.tfvars))  # the rollback note, as a work note on the ticket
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
