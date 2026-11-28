"""Mutation checks for intentguard/agent/ (2026-11-28). Run from intentguard/:
    .venv/bin/python tools/mutation/mutate_agent.py
Each mutation breaks a rule of the LLM clients or the two agents; a test must fail (CAUGHT). MISSED = a weak test.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from _runmut import run  # noqa: E402

TESTS = ["tests/unit/test_llm_client.py", "tests/unit/test_intent_agent.py", "tests/unit/test_tf_agent.py", "tests/unit/test_agent_isolation.py"]

CLIENT = [
    ("the loopback check is skipped", [("        if not _is_loopback_endpoint(base):", "        if False:")]),
    ("any host that starts with localhost is accepted", [("        if not _is_loopback_endpoint(base):", '        if not base.startswith("http://localhost"):')]),
    ("an HTTP error status is returned as an answer", [("        if response.status_code != 200:\n            raise LLMError", "        if False:\n            raise LLMError")]),
    ("a connection error is not turned into an LLMError", [("        except httpx.HTTPError:\n            raise LLMError", "        except ZeroDivisionError:\n            raise LLMError")]),
    ("the error message carries the response body", [('raise LLMError(f"the model server answered HTTP {response.status_code}")', 'raise LLMError(f"the model server answered HTTP {response.status_code} {response.text}")')]),
    ("the error message carries the transport error text", [('        except httpx.HTTPError:\n            raise LLMError("the model server could not be reached") from None', '        except httpx.HTTPError as exc:\n            raise LLMError(f"the model server could not be reached {exc}") from None')]),
    ("an answer that is not text is accepted", [("        if not isinstance(content, str) or len(content) > MAX_ANSWER_CHARS:", "        if False:")]),
    ("an oversized answer is accepted", [("or len(content) > MAX_ANSWER_CHARS:", ":")]),
    ("an odd answer shape is not turned into an LLMError", [("        except (ValueError, KeyError, TypeError):\n            raise LLMError(\"the model server's answer has an unexpected shape\")", "        except ZeroDivisionError:\n            raise LLMError(\"the model server's answer has an unexpected shape\")")]),
    ("JSON mode is never requested", [('        if self._json:\n            body["format"] = "json"', "        if False:\n            body[\"format\"] = 'json'")]),
    ("the temperature is not sent", [('        self._options: dict = {"temperature": temperature}', "        self._options: dict = {}")]),
    ("the seed is not sent", [('        if seed is not None:\n            self._options["seed"] = seed', "        if False:\n            self._options['seed'] = seed")]),
    ("the system prompt is not sent", [('{"role": "system", "content": system}, ', "")]),
    ("an empty model name is accepted", [("        if not isinstance(model, str) or not model.strip():", "        if False:")]),
    ("the scripted model never runs out", [("        if self._next >= len(self._answers):\n            raise LLMError", "        if False:\n            raise LLMError")]),
    ("the scripted model does not record calls", [("        self.calls.append((system, user))\n", "")]),
    ("the commercial stub works without a key", [("        if not os.environ.get(self._env):", "        if False:")]),
    ("the commercial stub echoes the key", [('raise LLMError("the commercial API client is a stub and calls nothing")', 'raise LLMError("stub " + os.environ.get(self._env, ""))')]),
]

INTENT = [
    ("the model is called only once (no retry)", [("MAX_ATTEMPTS = 2  # the first try and one retry", "MAX_ATTEMPTS = 1  # the first try and one retry")]),
    ("the retry is unbounded in a third call", [("MAX_ATTEMPTS = 2  # the first try and one retry", "MAX_ATTEMPTS = 3  # the first try and one retry")]),
    ("the free text is left out of the prompt", [('            "justification": text.justification,\n', "")]),
    ("the description is left out of the prompt", [('            "description": text.description,\n', "")]),
    ("the comments are left out of the prompt", [('            "comments": list(comments),\n', "")]),
    ("the variables are left out of the prompt", [('            "variables": dict(ticket.variables),\n', "")]),
    ("the ticket id is not given to the model", [('            "ticket_sys_id": ticket.ref.sys_id,\n', "")]),
    ("a lenient parser is used", [("        intent = parse_intent_json(extract_json(answer))", "        intent = Intent.model_validate(json.loads(extract_json(answer)))")]),
    ("a wrong ticket id is accepted", [("    if intent.ticket != sys_id:", "    if False:")]),
    ("prose around the JSON is searched for and accepted", [("    return text\n\n\nclass IntentAgent", "    return text[text.find('{'): text.rfind('}') + 1] if '{' in text else text\n\n\nclass IntentAgent")]),
    ("code fences are not removed", [('    if text.startswith("```"):', "    if False:")]),
    ("the retry prompt echoes the bad answer", [('            user = f"{base}\\n\\nYour previous answer was not accepted ({problem}). Answer again with only the corrected JSON object."', '            user = f"{base}\\n\\nYour previous answer was not accepted ({problem}). Answer: {answer}"')]),
    ("the retry prompt does not say what was wrong", [('({problem}). Answer again with only the corrected JSON object."', '(). Answer again with only the corrected JSON object."')]),
    ("a model error is not turned into a refusal", [("            except LLMError:\n                return IntentResult(None, REFUSE_LLM_ERROR, attempt)", "            except ZeroDivisionError:\n                return IntentResult(None, REFUSE_LLM_ERROR, attempt)")]),
    ("a refusal with an intent is allowed", [("        if (self.intent is None) == (self.refusal is None):", "        if False:")]),
    ("the validation error text is returned unchanged", [('        return "; ".join(safe_error_summary(error))[:500]', "        return str(error)")]),
    ("the system prompt is empty", [("SYSTEM_PROMPT = (\n    \"You turn a ServiceNow", "SYSTEM_PROMPT = '' and (\n    \"You turn a ServiceNow")]),
]

TF = [
    ("unknown top-level keys are accepted", [("    unknown = sorted(set(data) - ALLOWED_KEYS)\n    if unknown:", "    unknown = []\n    if unknown:")]),
    ("the runner-owned variables may be set", [("    owned = sorted(set(data) & RUNNER_OWNED)\n    if owned:", "    owned = []\n    if owned:")]),
    ("unknown keys inside a rule are accepted", [("        if not isinstance(rule, dict) or set(rule) != RULE_KEYS:", "        if not isinstance(rule, dict) or not RULE_KEYS <= set(rule):")]),
    ("any rule key is accepted", [("        if not isinstance(key, str) or not _RULE_KEY.fullmatch(key):", "        if not isinstance(key, str):")]),
    ("the number of rules is not limited", [("    if not isinstance(rules, dict) or not 0 < len(rules) <= MAX_RULES:", "    if not isinstance(rules, dict) or not 0 < len(rules):")]),
    ("an empty rule map is accepted", [("    if not isinstance(rules, dict) or not 0 < len(rules) <= MAX_RULES:", "    if not isinstance(rules, dict) or not len(rules) <= MAX_RULES:")]),
    ("any protocol is accepted", [('        if rule["protocol"] not in ("tcp", "udp"):', "        if False:")]),
    ("a boolean counts as a port", [("def _is_int(value: object) -> bool:\n    return isinstance(value, int) and not isinstance(value, bool)", "def _is_int(value: object) -> bool:\n    return isinstance(value, int)")]),
    ("port 0 and 65536 are accepted", [("1 <= p <= 65535", "True")]),
    ("a reversed port range is accepted", [(" or ports[0] > ports[1]:", ":")]),
    ("host bits in the cidr are accepted", [("ipaddress.ip_network(rule[\"cidr\"], strict=True)", "ipaddress.ip_network(rule[\"cidr\"], strict=False)")]),
    ("an IPv6 network is accepted", [("        if network is None or network.version != 4:", "        if network is None:")]),
    ("sg_name is not validated", [('        sg_name = sanitise(data["sg_name"], "security_group") if isinstance(data["sg_name"], str) else None', '        sg_name = data["sg_name"] if isinstance(data["sg_name"], str) else None')]),
    ("sg_name and ingress_rules are optional", [('    if "sg_name" not in data or "ingress_rules" not in data:', "    if False:")]),
    ("a non-boolean create_test_vpc is accepted", [('        if not isinstance(data["create_test_vpc"], bool):', "        if False:")]),
    ("any vpc_id is accepted", [('        if not isinstance(data["vpc_id"], str) or not _VPC.fullmatch(data["vpc_id"]):', "        if False:")]),
    ("any region is accepted", [('        if not isinstance(data["region"], str) or not _REGION.fullmatch(data["region"]):', "        if False:")]),
    ("the model is called for an unsupported item", [("        if not isinstance(intent, Intent) or not all(isinstance(i, SgPortItem) for i in intent.items):", "        if False:")]),
    ("an intent for two groups is sent to the model", [("        if len({item.security_group for item in intent.items}) > 1:", "        if False:")]),
    ("an intent for two groups is refused even when it is one group", [("        if len({item.security_group for item in intent.items}) > 1:", "        if len(intent.items) > 1:")]),
    ("there is no retry", [("MAX_ATTEMPTS = 2\n", "MAX_ATTEMPTS = 1\n")]),
    ("the retry prompt echoes the value", [('            user = f"{base}\\n\\nYour previous answer was not accepted ({reason}). Answer again with only the corrected JSON object."', '            user = f"{base}\\n\\nYour previous answer was not accepted ({reason}). Answer: {answer}"')]),
    ("the model is shown more than the intent", [("        base = canonical_json(intent)\n", "        base = canonical_json(intent) + ' ticket text'\n")]),
    ("the module variable list drifts (a key is allowed that the module lacks)", [('ALLOWED_KEYS = frozenset({"sg_name", "ingress_rules", "create_test_vpc", "vpc_id", "region"})', 'ALLOWED_KEYS = frozenset({"sg_name", "ingress_rules", "create_test_vpc", "vpc_id", "region", "tags"})')]),
]

ISOLATION = [
    ("the gate imports the agent", [("import re\n", "import re\nfrom intentguard.agent import intent_agent\n")]),
]

code = run("intentguard/agent/llm_client.py", TESTS, CLIENT)
code |= run("intentguard/agent/intent_agent.py", TESTS, INTENT)
code |= run("intentguard/agent/tf_agent.py", TESTS, TF)
code |= run("intentguard/gate.py", TESTS + ["tests/unit/test_gate.py"], ISOLATION)
sys.exit(code)
