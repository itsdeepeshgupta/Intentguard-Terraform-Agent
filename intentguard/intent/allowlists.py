"""Allow-lists used by the intent schema.

These are starting values for the synthetic benchmark. Real deployments would load them from policy; they
are constants here so the schema stays deterministic and testable.
"""

ALLOWED_INSTANCE_TYPES = frozenset(
    {"t3.micro", "t3.small", "t3.medium", "t3.large", "t3.xlarge", "m5.large", "m5.xlarge"}
)

ALLOWED_TAG_KEYS = frozenset({"Application", "CostCenter", "Environment", "Owner", "Project"})
