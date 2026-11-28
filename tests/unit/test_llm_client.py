"""The LLM clients, tested on fakes only (httpx mock transport and scripted answers). No model and no network."""

import json

import httpx
import pytest

from intentguard.agent.llm_client import CommercialApiClient, LLMError, OllamaClient, ScriptedLLM
from tests.creds import make_token


def transport(handler):
    return httpx.MockTransport(handler)


def ok(content):
    return lambda request: httpx.Response(200, json={"message": {"role": "assistant", "content": content}})


# ----- OllamaClient -----


def test_it_posts_a_chat_request_and_returns_the_content():
    seen = {}

    def handler(request):
        seen["url"], seen["body"] = str(request.url), json.loads(request.content)
        return httpx.Response(200, json={"message": {"content": '{"a": 1}'}})

    client = OllamaClient("qwen-test", transport=transport(handler))
    assert client.complete("SYS", "USER") == '{"a": 1}'
    assert seen["url"] == "http://localhost:11434/api/chat"
    body = seen["body"]
    assert body["model"] == "qwen-test" and body["stream"] is False and body["format"] == "json"
    assert body["messages"] == [{"role": "system", "content": "SYS"}, {"role": "user", "content": "USER"}]
    assert body["options"] == {"temperature": 0.0, "seed": 0}
    assert client.name == "ollama:qwen-test"


def test_json_mode_and_seed_can_be_switched_off():
    seen = {}
    OllamaClient("m", json_mode=False, seed=None, temperature=0.7, transport=transport(lambda r: seen.update(b=json.loads(r.content)) or ok("x")(r))).complete("s", "u")
    assert "format" not in seen["b"] and seen["b"]["options"] == {"temperature": 0.7}


@pytest.mark.parametrize("url", ["http://localhost:11434", "http://127.0.0.1:11434", "http://[::1]:11434", "https://localhost:11434/", "http://127.1.2.3:9"])
def test_loopback_endpoints_are_accepted(url):
    OllamaClient("m", base_url=url)


@pytest.mark.parametrize("url", ["http://example.com:11434", "http://10.0.0.5:11434", "https://api.openai.com", "http://localhost.evil.com", "http://user:pw@localhost:1", "localhost:11434", "ftp://localhost", "http://0.0.0.0:11434", ""])
def test_any_other_endpoint_is_refused_before_a_request_is_made(url):
    with pytest.raises(ValueError):
        OllamaClient("m", base_url=url)


@pytest.mark.parametrize("model", ["", "   ", None, 5])
def test_a_model_name_is_required(model):
    with pytest.raises(ValueError):
        OllamaClient(model)


@pytest.mark.parametrize(
    "handler",
    [
        lambda r: httpx.Response(500, text="boom prompt-echo"),
        lambda r: httpx.Response(404, json={"error": "model not found"}),
        lambda r: httpx.Response(200, text="not json"),
        lambda r: httpx.Response(200, json={}),
        lambda r: httpx.Response(200, json={"message": {}}),
        lambda r: httpx.Response(200, json={"message": {"content": 5}}),
        lambda r: httpx.Response(200, json={"message": {"content": "x" * 200_001}}),
        lambda r: (_ for _ in ()).throw(httpx.ConnectError("refused to connect to the-model-text")),
        lambda r: (_ for _ in ()).throw(httpx.ReadTimeout("timeout")),
    ],
)
def test_every_failure_is_an_llm_error_without_prompt_or_answer_text(handler):
    client = OllamaClient("m", transport=transport(handler))
    with pytest.raises(LLMError) as err:
        client.complete("SYSTEM-MARKER", "USER-MARKER")
    text = str(err.value)
    assert "MARKER" not in text and "boom" not in text and "the-model-text" not in text and "model not found" not in text


def test_no_request_goes_to_any_other_host():
    hosts = []
    OllamaClient("m", transport=transport(lambda r: hosts.append(r.url.host) or ok("x")(r))).complete("s", "u")
    assert hosts == ["localhost"]


# ----- ScriptedLLM -----


def test_answers_are_returned_in_order_and_calls_are_recorded():
    llm = ScriptedLLM(["a", "b"])
    assert (llm.complete("s1", "u1"), llm.complete("s2", "u2")) == ("a", "b")
    assert llm.calls == [("s1", "u1"), ("s2", "u2")] and llm.name == "scripted"


def test_running_out_of_answers_is_an_llm_error():
    llm = ScriptedLLM(["only"])
    llm.complete("s", "u")
    with pytest.raises(LLMError):
        llm.complete("s", "u")


def test_a_function_gets_both_prompts():
    assert ScriptedLLM(lambda s, u: f"{s}|{u}").complete("S", "U") == "S|U"


def test_an_exception_in_the_script_is_raised():
    with pytest.raises(LLMError):
        ScriptedLLM([LLMError("scripted failure")]).complete("s", "u")


# ----- CommercialApiClient (a stub) -----


def test_the_stub_needs_its_key_in_the_environment_and_never_calls_anything(monkeypatch):
    client = CommercialApiClient("some-model", key_env_var="IG_TEST_API_KEY")
    monkeypatch.delenv("IG_TEST_API_KEY", raising=False)
    with pytest.raises(LLMError, match="IG_TEST_API_KEY"):
        client.complete("s", "u")
    key = make_token()
    monkeypatch.setenv("IG_TEST_API_KEY", key)
    with pytest.raises(LLMError) as err:
        client.complete("s", "u")
    assert key not in str(err.value) and key not in repr(client) and "stub" in str(err.value)
    assert client.name == "api:some-model"


def test_the_stub_takes_no_key_argument():
    import inspect

    assert "key" not in " ".join(inspect.signature(CommercialApiClient).parameters).replace("key_env_var", "")


def test_an_error_status_is_refused_even_when_the_body_looks_like_an_answer():
    for status in (400, 404, 500, 503):
        client = OllamaClient("m", transport=transport(lambda r, s=status: httpx.Response(s, json={"message": {"content": "{}"}})))
        with pytest.raises(LLMError, match=str(status)):
            client.complete("s", "u")
