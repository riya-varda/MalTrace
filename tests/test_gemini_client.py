import json
from types import SimpleNamespace

import pytest
import requests

import ai.gemini_client as gemini_module
from ai import GeminiClient


@pytest.fixture
def gemini(monkeypatch):
    controller = SimpleNamespace(
        api_key=None, calls=[], responses=[], internet_calls=0
    )

    class FakeModels:
        def generate_content(self, **kwargs):
            controller.calls.append(kwargs)
            item = controller.responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return SimpleNamespace(text=item)

    class FakeClient:
        def __init__(self, api_key):
            controller.api_key = api_key
            self.models = FakeModels()

    def fake_get(url, timeout=None):
        controller.internet_calls += 1
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(gemini_module.genai, "Client", FakeClient)
    monkeypatch.setattr(gemini_module.requests, "get", fake_get)
    return controller


def test_defaults_and_client_construction(gemini):
    client = GeminiClient("KEY")

    assert gemini.api_key == "KEY"
    assert client.model == GeminiClient.DEFAULT_MODEL
    assert client.fallback_models == GeminiClient.FALLBACK_MODELS


def test_explicit_model_and_fallbacks(gemini):
    client = GeminiClient("KEY", model="m1", fallback_models=["f1", "f2"])

    assert client.model == "m1"
    assert client.fallback_models == ["f1", "f2"]


def test_build_prompt_injects_json_once(gemini):
    prompt = GeminiClient("KEY").build_prompt({"file": {"name": "x"}, "size": 1})

    assert "{analysis_data}" not in prompt
    assert prompt.count('"name": "x"') == 1
    assert "ANALYSIS DATA:" in prompt
    assert "Return ONLY valid JSON" in prompt
    assert '"verdict": "malicious | suspicious' in prompt


def test_build_prompt_preserves_non_ascii(gemini):
    prompt = GeminiClient("KEY").build_prompt({"s": "café ☃"})

    assert "café ☃" in prompt
    assert "\\u" not in prompt


def test_build_prompt_does_not_reprocess_data_placeholders(gemini):
    prompt = GeminiClient("KEY").build_prompt({"x": "{analysis_data}"})

    assert prompt.count("{analysis_data}") == 1


def test_build_prompt_rejects_unserialisable_input(gemini):
    with pytest.raises(TypeError):
        GeminiClient("KEY").build_prompt({"x": object()})


def test_check_internet_success(gemini, monkeypatch):
    calls = []

    def fake_get(url, timeout=None):
        calls.append((url, timeout))
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(gemini_module.requests, "get", fake_get)

    assert GeminiClient("KEY").check_internet() is True
    assert calls == [("https://www.google.com", 10)]


def test_check_internet_failure(gemini, monkeypatch):
    monkeypatch.setattr(
        gemini_module.requests,
        "get",
        lambda url, timeout=None: SimpleNamespace(ok=False),
    )

    assert GeminiClient("KEY").check_internet() is False


def test_check_internet_handles_request_exceptions(gemini, monkeypatch):
    def raise_connection_error(*args, **kwargs):
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(gemini_module.requests, "get", raise_connection_error)

    assert GeminiClient("KEY").check_internet() is False


def test_check_internet_propagates_unexpected_errors(gemini, monkeypatch):
    def raise_value_error(*args, **kwargs):
        raise ValueError("bug")

    monkeypatch.setattr(gemini_module.requests, "get", raise_value_error)

    with pytest.raises(ValueError):
        GeminiClient("KEY").check_internet()


def test_analyze_with_model_sends_json_config(gemini):
    gemini.responses = ['{"verdict": "inconclusive"}']

    result = GeminiClient("KEY")._analyze_with_model("PROMPT", model="m1")

    assert result == {"verdict": "inconclusive"}
    call = gemini.calls[0]
    assert call["model"] == "m1"
    assert call["contents"] == "PROMPT"
    config = call["config"]
    assert config.response_mime_type == "application/json"
    assert config.automatic_function_calling.disable is True


@pytest.mark.parametrize("text", ["", None])
def test_analyze_with_model_rejects_empty_response(gemini, text):
    gemini.responses = [text]

    with pytest.raises(ValueError, match="m1"):
        GeminiClient("KEY")._analyze_with_model("PROMPT", model="m1")


def test_analyze_with_model_rejects_invalid_json(gemini):
    gemini.responses = ["not json"]

    with pytest.raises(ValueError, match="invalid JSON") as exc_info:
        GeminiClient("KEY")._analyze_with_model("PROMPT", model="m1")

    assert isinstance(exc_info.value.__cause__, json.JSONDecodeError)


def test_analyze_fails_without_internet(gemini, monkeypatch):
    def offline(*args, **kwargs):
        raise requests.ConnectionError("offline")

    monkeypatch.setattr(gemini_module.requests, "get", offline)

    with pytest.raises(ConnectionError):
        GeminiClient("KEY").analyze("PROMPT")

    assert gemini.calls == []


def test_analyze_uses_fallback_order_without_duplicates(gemini):
    gemini.responses = [RuntimeError("first failed"), '{"verdict": "inconclusive"}']

    result = GeminiClient(
        "KEY", model="m1", fallback_models=["m1", "m2"]
    ).analyze("PROMPT")

    assert [call["model"] for call in gemini.calls] == ["m1", "m2"]
    assert result == {"model": "m2", "assessment": {"verdict": "inconclusive"}}


def test_analyze_uses_explicit_fallbacks(gemini):
    gemini.responses = [RuntimeError("failed"), '{"ok": true}']

    GeminiClient("KEY", model="m1", fallback_models=["custom"]).analyze("PROMPT")

    assert [call["model"] for call in gemini.calls] == ["m1", "custom"]


def test_analyze_raises_when_all_models_fail(gemini):
    last_error = RuntimeError("last failed")
    gemini.responses = [RuntimeError("first failed"), last_error]

    with pytest.raises(RuntimeError, match="All models failed") as exc_info:
        GeminiClient("KEY", model="m1", fallback_models=["m2"]).analyze("PROMPT")

    assert exc_info.value.__cause__ is last_error


def test_single_model_path_makes_one_call(gemini):
    gemini.responses = ['{"ok": true}']

    GeminiClient("KEY", model="m1").analyze("PROMPT", try_multi_models=False)

    assert [call["model"] for call in gemini.calls] == ["m1"]


def test_analyze_model_argument_overrides_instance_model(gemini):
    gemini.responses = ['{"ok": true}']

    GeminiClient("KEY", model="instance-model").analyze(
        "PROMPT", model="explicit-model", try_multi_models=False
    )

    assert gemini.calls[0]["model"] == "explicit-model"


def test_internet_is_checked_once_per_analyze(gemini):
    gemini.responses = [RuntimeError("failed"), '{"ok": true}']

    GeminiClient("KEY", model="m1", fallback_models=["m2"]).analyze("PROMPT")

    assert gemini.internet_calls == 1


def test_single_model_path_uses_documented_shape(gemini):
    gemini.responses = ['{"ok": true}']

    result = GeminiClient("KEY", model="m1").analyze(
        "PROMPT", try_multi_models=False
    )

    assert result == {"model": "m1", "assessment": {"ok": True}}


def test_non_object_json_is_rejected(gemini):
    gemini.responses = ["[]"]

    with pytest.raises(ValueError):
        GeminiClient("KEY")._analyze_with_model("PROMPT", model="m1")


def test_prompt_template_contains_valid_json_example(gemini):
    prompt = GeminiClient("KEY").build_prompt({"sample": "ok"})
    start = prompt.index("Use exactly this structure:\n\n") + len(
        "Use exactly this structure:\n\n"
    )
    end = prompt.index("\n\nANALYSIS DATA:")
    parsed = json.loads(prompt[start:end])
    assert "ai_analysis" in parsed
    assert "findings" in parsed
    assert "section_assessments" in parsed
