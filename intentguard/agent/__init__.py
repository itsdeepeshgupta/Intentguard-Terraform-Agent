"""The LLM side of the prototype: a ticket-to-intent agent and an intent-to-tfvars agent.

Deliberately outside intentguard/verifier/, intentguard/matchers/ and intentguard/gate.py: those must never import this
package (tests/unit/test_agent_isolation.py). The agents are the untrusted part of the system under study. They never
write to a ticket or to a repository themselves: they return a value or a refusal, and the caller decides.
"""
