"""The role-based portal (employee, manager, admin) over ServiceNow, for the security group use case.

portal/workflow.py holds the logic (no Streamlit); portal/app.py draws it. ServiceNow stays the system of record: tickets,
approvals and the audit trail live there. The portal's own SQLite file (data/portal.db, git-ignored) only keeps what the
pipeline produced locally (the plan and the verdict) so that different people, in different browser windows, see the same flow.
"""
