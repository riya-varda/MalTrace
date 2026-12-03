import copy
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import cli.main as cli_main

HASHES = {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}
SENTINEL_KEY = "SENTINEL-key-0123456789"

STATIC_RESULT = {
    "file": "sample.exe",
    "size": 2048,
    "type": "PE32 executable",
    "hashes": HASHES,
    "indicators": {"urls": ["http://evil.example/x"]},
    "vt": {
        "status": "found",
        "malicious": 0,
        "suspicious": 0,
        "undetected": 70,
        "harmless": 4,
        "total_engines": 74,
        "permalink": "https://virustotal.com/gui/file/" + HASHES["sha256"],
    },
    "pe": {"entry_point": "0x1000"},
    "yara": {"matched_rules": [], "count": 0, "errors": []},
    "packing": {
        "is_pe": True,
        "score": 0.0,
        "level": "Low",
        "total_sections": 0,
        "yara_matched": [],
    },
}

AI_RESPONSE = {
    "model": "gemini-test",
    "assessment": {
        "ai_analysis": {
            "verdict": "inconclusive",
            "confidence": "low",
            "summary": "summary",
            "filename": "sample.exe",
        }
    },
}

PRINTER_NAMES = [
    "print_banner",
    "print_file_info",
    "print_hashes",
    "print_iocs",
    "print_packing_results",
    "print_pe_analysis",
    "print_virustotal_result",
    "print_yara_results",
    "print_ai",
    "print_error",
    "print_info",
]


class FakeAnalyzer:
    instances = []
    size = 2048
    fail_method = None

    def __init__(self, file_path, api_key="", yara_rules_dir_path=""):
        self.file_path = str(file_path)
        self.api_key = api_key
        self.yara_rules_dir_path = str(yara_rules_dir_path)
        self.calls = []
        self.vt_hash = None
        FakeAnalyzer.instances.append(self)

    def _record(self, name, value):
        if FakeAnalyzer.fail_method == name:
            raise RuntimeError("boom")
        self.calls.append(name)
        return copy.deepcopy(value)

    def static_analysis(self):
        return self._record("static_analysis", STATIC_RESULT)

    def get_file_type(self):
        return self._record("get_file_type", "PE32 executable")

    def get_file_size(self):
        return self._record("get_file_size", FakeAnalyzer.size)

    def get_file_hashes(self):
        return self._record("get_file_hashes", HASHES)

    def virus_total_analysis(self, sha256_hash=None):
        if FakeAnalyzer.fail_method == "virus_total_analysis":
            raise RuntimeError("boom")
        self.calls.append("virus_total_analysis")
        self.vt_hash = sha256_hash
        return copy.deepcopy(STATIC_RESULT["vt"])

    def pe_analysis(self):
        return self._record("pe_analysis", STATIC_RESULT["pe"])

    def extract_iocs(self):
        return self._record("extract_iocs", STATIC_RESULT["indicators"])

    def yara_analysis(self):
        return self._record("yara_analysis", STATIC_RESULT["yara"])

    def packing_detection(self):
        return self._record("packing_detection", STATIC_RESULT["packing"])


class FakeGemini:
    instances = []
    response = AI_RESPONSE

    def __init__(self, api_key, model=None, fallback_models=None):
        self.api_key = api_key
        self.model = model
        self.fallback_models = fallback_models
        self.ai_input = None
        self.analyze_calls = []
        FakeGemini.instances.append(self)

    def build_prompt(self, ai_input):
        self.ai_input = ai_input
        return "PROMPT"

    def analyze(self, prompt, try_multi_models=True):
        self.analyze_calls.append(
            {"prompt": prompt, "try_multi_models": try_multi_models}
        )
        return copy.deepcopy(FakeGemini.response)


class FakeAIReport:
    generated = []

    def __init__(self, ai_data, file_name):
        self.ai_data = ai_data
        self.file_name = file_name

    def generate(self, output_path):
        FakeAIReport.generated.append(Path(output_path))


@pytest.fixture
def cli_env(monkeypatch):
    prints = {}

    def recorder(name):
        def record(*args, **kwargs):
            prints.setdefault(name, []).append((args, kwargs))

        return record

    for name in PRINTER_NAMES:
        monkeypatch.setattr(cli_main, name, recorder(name))
    monkeypatch.setattr(cli_main, "load_dotenv", lambda *args, **kwargs: None)
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    return SimpleNamespace(prints=prints)


@pytest.fixture
def fake_analyzer(monkeypatch):
    FakeAnalyzer.instances = []
    FakeAnalyzer.size = 2048
    FakeAnalyzer.fail_method = None
    monkeypatch.setattr(cli_main, "StaticAnalyzer", FakeAnalyzer)
    return FakeAnalyzer


@pytest.fixture
def fake_gemini(monkeypatch):
    FakeGemini.instances = []
    FakeGemini.response = AI_RESPONSE
    monkeypatch.setattr(cli_main, "GeminiClient", FakeGemini)
    return FakeGemini


@pytest.fixture
def fake_ai_report(monkeypatch):
    FakeAIReport.generated = []
    monkeypatch.setattr(cli_main, "AIReport", FakeAIReport)
    return FakeAIReport


@pytest.fixture
def reports_dir(monkeypatch, tmp_path):
    package_dir = tmp_path / "package"
    (package_dir / "cli").mkdir(parents=True)
    monkeypatch.setattr(cli_main, "__file__", str(package_dir / "cli" / "main.py"))
    return package_dir / "reports"


def run_cli(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["maltrace", *argv])
    cli_main.main()


def error_messages(cli_env):
    return [call[0][0] for call in cli_env.prints.get("print_error", [])]


def test_no_file_prints_help(cli_env, fake_analyzer, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["maltrace"])

    cli_main.main()

    assert "usage:" in capsys.readouterr().out.lower()
    assert FakeAnalyzer.instances == []


def test_no_module_flags_run_full_analysis(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe")

    analyzer = FakeAnalyzer.instances[0]
    assert analyzer.calls == ["static_analysis"]
    assert "print_hashes" in cli_env.prints


def test_type_flag(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--type")

    analyzer = FakeAnalyzer.instances[0]
    assert analyzer.calls == ["get_file_type"]
    assert cli_env.prints["print_file_info"][0][0] == ("PE32 executable",)


@pytest.mark.parametrize(
    ("size", "expected"),
    [
        (None, "N/A"),
        (0, "0 B"),
        (1023, "1023 B"),
        (1024, "1.00 KB"),
        (1048575, "1024.00 KB"),
        (1048576, "1.00 MB"),
        (1073741824, "1.00 GB"),
    ],
)
def test_size_flag_formats_size(cli_env, fake_analyzer, monkeypatch, size, expected):
    fake_analyzer.size = size

    run_cli(monkeypatch, "sample.exe", "--size")

    assert FakeAnalyzer.instances[0].calls == ["get_file_size"]
    assert cli_env.prints["print_file_info"][0][0] == (expected,)


def test_hashes_flag(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--hashes")

    assert FakeAnalyzer.instances[0].calls == ["get_file_hashes"]
    assert cli_env.prints["print_hashes"][0][0] == (HASHES,)


@pytest.mark.parametrize(
    ("flag", "method", "printer"),
    [
        ("--ioc", "extract_iocs", "print_iocs"),
        ("--pe", "pe_analysis", "print_pe_analysis"),
        ("--yara", "yara_analysis", "print_yara_results"),
        ("--packing", "packing_detection", "print_packing_results"),
    ],
)
def test_single_module_flags(
    cli_env, fake_analyzer, monkeypatch, flag, method, printer
):
    run_cli(monkeypatch, "sample.exe", flag)

    assert FakeAnalyzer.instances[0].calls == [method]
    assert printer in cli_env.prints


def test_vt_key_implies_vt(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--vt-key", "KEY")

    analyzer = FakeAnalyzer.instances[0]
    assert analyzer.api_key == "KEY"
    assert analyzer.calls == ["get_file_hashes", "virus_total_analysis"]
    assert analyzer.vt_hash == HASHES["sha256"]
    assert "print_virustotal_result" in cli_env.prints


def test_vt_key_from_environment(cli_env, fake_analyzer, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "ENV-KEY")

    run_cli(monkeypatch, "sample.exe", "--vt")

    analyzer = FakeAnalyzer.instances[0]
    assert analyzer.api_key == "ENV-KEY"
    assert "print_virustotal_result" in cli_env.prints
    assert "print_error" not in cli_env.prints


def test_vt_without_key_skips_api_call(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--vt")

    assert error_messages(cli_env)
    assert FakeAnalyzer.instances[0].calls == ["get_file_hashes"]


def test_ai_without_key_is_skipped(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--ai")

    assert FakeAnalyzer.instances[0].calls == ["static_analysis"]
    assert any(
        "Gemini API key is not provided" in message
        for message in error_messages(cli_env)
    )
    assert "print_ai" not in cli_env.prints


def test_all_without_keys_skips_vt_and_ai(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--all")

    messages = error_messages(cli_env)
    assert any("VirusTotal API key is not provided" in message for message in messages)
    assert not any("Gemini API key" in message for message in messages)
    assert "print_ai" not in cli_env.prints
    assert FakeAnalyzer.instances[0].calls == ["static_analysis"]


def test_all_with_ai_without_keys_reports_both(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--all", "--ai")

    messages = error_messages(cli_env)
    assert any("VirusTotal API key is not provided" in message for message in messages)
    assert any("Gemini API key is not provided" in message for message in messages)
    assert "print_ai" not in cli_env.prints


def test_invalid_yara_dir_falls_back(cli_env, fake_analyzer, monkeypatch, tmp_path):
    missing = tmp_path / "missing-rules"

    run_cli(monkeypatch, "sample.exe", "--yara", "--yara-rules-dir", str(missing))

    default_dir = Path(cli_main.__file__).resolve().parent.parent / "core" / "rules"
    analyzer = FakeAnalyzer.instances[0]
    assert analyzer.yara_rules_dir_path == str(default_dir)
    args = cli_env.prints["print_yara_results"][0][0]
    assert args[1] is False
    assert args[2] == str(default_dir)


def test_valid_yara_dir_is_used(cli_env, fake_analyzer, monkeypatch, tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()

    run_cli(monkeypatch, "sample.exe", "--yara", "--yara-rules-dir", str(rules_dir))

    analyzer = FakeAnalyzer.instances[0]
    assert analyzer.yara_rules_dir_path == str(rules_dir)
    args = cli_env.prints["print_yara_results"][0][0]
    assert args[1] is True


def test_missing_file_exits_with_error(cli_env, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(sys, "argv", ["maltrace", str(tmp_path / "missing.bin")])

    with pytest.raises(SystemExit) as exc_info:
        cli_main.main()

    assert exc_info.value.code == 1
    assert "File not found" in capsys.readouterr().err


def test_unexpected_analyzer_error_exits(cli_env, fake_analyzer, monkeypatch, capsys):
    fake_analyzer.fail_method = "static_analysis"

    with pytest.raises(SystemExit) as exc_info:
        run_cli(monkeypatch, "sample.exe")

    assert exc_info.value.code == 1
    assert "Error: boom" in capsys.readouterr().err


def test_json_writes_report(cli_env, fake_analyzer, reports_dir, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--json")

    output = reports_dir / "sample.exe-analysis.json"
    assert output.is_file()
    assert json.loads(output.read_text(encoding="utf-8")) == STATIC_RESULT
    messages = [call[0][0] for call in cli_env.prints["print_info"]]
    assert any("sample.exe-analysis.json" in message for message in messages)


def test_json_uses_basename_for_nested_path(
    cli_env, fake_analyzer, reports_dir, monkeypatch
):
    evil_path = f"{os.pardir}{os.sep}{os.pardir}{os.sep}evil.exe"

    run_cli(monkeypatch, evil_path, "--json")

    assert (reports_dir / "evil.exe-analysis.json").is_file()
    assert not (reports_dir.parent / "evil.exe-analysis.json").exists()


def test_json_does_not_leak_api_key(
    cli_env, fake_analyzer, reports_dir, monkeypatch
):
    monkeypatch.setenv("VT_API_KEY", SENTINEL_KEY)

    run_cli(monkeypatch, "sample.exe", "--vt", "--json")

    output = reports_dir / "sample.exe-analysis.json"
    assert SENTINEL_KEY not in output.read_text(encoding="utf-8")


def test_ai_report_is_written_inside_reports_dir(
    cli_env, fake_analyzer, fake_gemini, fake_ai_report, reports_dir, monkeypatch
):
    run_cli(monkeypatch, "sample.exe", "--ai-report", "--gemini-api-key", "G")

    assert fake_ai_report.generated == [reports_dir / "sample.exe-ai-report.html"]
    assert "print_ai" in cli_env.prints


def test_ai_report_filename_cannot_escape_reports_dir(
    cli_env, fake_analyzer, fake_gemini, fake_ai_report, reports_dir, monkeypatch
):
    fake_gemini.response = copy.deepcopy(AI_RESPONSE)
    fake_gemini.response["assessment"]["ai_analysis"]["filename"] = (
        f"{os.pardir}{os.sep}{os.pardir}{os.sep}escaped"
    )

    run_cli(monkeypatch, "sample.exe", "--ai-report", "--gemini-api-key", "G")

    generated = fake_ai_report.generated[0]
    assert generated.resolve().is_relative_to(reports_dir.resolve())


@pytest.mark.parametrize("evil_name", ["C:\\Windows\\escaped", "/tmp/escaped"])
def test_ai_report_absolute_filename_is_ignored(
    cli_env,
    fake_analyzer,
    fake_gemini,
    fake_ai_report,
    reports_dir,
    monkeypatch,
    evil_name,
):
    fake_gemini.response = copy.deepcopy(AI_RESPONSE)
    fake_gemini.response["assessment"]["ai_analysis"]["filename"] = evil_name

    run_cli(monkeypatch, "sample.exe", "--ai-report", "--gemini-api-key", "G")

    assert fake_ai_report.generated == [reports_dir / "sample.exe-ai-report.html"]
    assert fake_ai_report.generated[0].resolve().is_relative_to(reports_dir.resolve())


def test_ai_report_without_filename_uses_sample_name(
    cli_env, fake_analyzer, fake_gemini, fake_ai_report, reports_dir, monkeypatch
):
    fake_gemini.response = {"model": "m", "assessment": {"ai_analysis": {}}}

    run_cli(monkeypatch, "sample.exe", "--ai-report", "--gemini-api-key", "G")

    assert fake_ai_report.generated == [reports_dir / "sample.exe-ai-report.html"]


def test_ai_empty_response_does_not_crash(
    cli_env, fake_analyzer, fake_gemini, monkeypatch
):
    fake_gemini.response = {}

    run_cli(monkeypatch, "sample.exe", "--ai", "--gemini-api-key", "G")

    assert "print_ai" not in cli_env.prints


def test_ai_single_model_path_renders_results(cli_env, fake_analyzer, monkeypatch):
    import ai.gemini_client as gemini_module

    class FakeModels:
        def generate_content(self, **kwargs):
            return SimpleNamespace(
                text=(
                    '{"ai_analysis": {"verdict": "inconclusive", "confidence": "low", '
                    '"summary": "s", "filename": "sample.exe"}, "file_info": {}, '
                    '"findings": [], "section_assessments": {}, "limitations": [], '
                    '"recommendations": []}'
                )
            )

    class FakeGenaiClient:
        def __init__(self, api_key):
            self.models = FakeModels()

    monkeypatch.setattr(gemini_module.genai, "Client", FakeGenaiClient)
    monkeypatch.setattr(
        gemini_module.requests,
        "get",
        lambda *args, **kwargs: SimpleNamespace(ok=True),
    )

    run_cli(
        monkeypatch,
        "sample.exe",
        "--ai",
        "--gemini-api-key",
        "G",
        "--gemini-model",
        "m1",
    )

    printed = cli_env.prints["print_ai"][0][0][0]
    assert printed["model"] == "m1"
    assert printed["assessment"]["ai_analysis"]["verdict"] == "inconclusive"


@pytest.mark.parametrize(
    ("flags", "expected_model", "expected_fallbacks", "expected_multi"),
    [
        (["--gemini-model", "m1"], "m1", None, False),
        (["--gemini-fallback-models", "a, b"], None, ["a", "b"], True),
        (
            ["--gemini-model", "m1", "--gemini-fallback-models", "a,b"],
            "m1",
            ["a", "b"],
            True,
        ),
    ],
)
def test_gemini_model_and_fallback_options(
    cli_env,
    fake_analyzer,
    fake_gemini,
    monkeypatch,
    flags,
    expected_model,
    expected_fallbacks,
    expected_multi,
):
    run_cli(monkeypatch, "sample.exe", "--ai", "--gemini-api-key", "G", *flags)

    client = FakeGemini.instances[0]
    assert client.model == expected_model
    assert client.fallback_models == expected_fallbacks
    assert client.analyze_calls[0]["try_multi_models"] is expected_multi


def test_gemini_key_from_environment(cli_env, fake_analyzer, fake_gemini, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "ENV-GEMINI")

    run_cli(monkeypatch, "sample.exe", "--ai")

    assert FakeGemini.instances[0].api_key == "ENV-GEMINI"
    assert "print_ai" in cli_env.prints


def test_api_key_is_not_echoed_on_error(cli_env, fake_analyzer, monkeypatch, capsys):
    monkeypatch.setenv("GEMINI_API_KEY", SENTINEL_KEY)
    fake_analyzer.fail_method = "static_analysis"

    with pytest.raises(SystemExit):
        run_cli(monkeypatch, "sample.exe", "--ai")

    captured = capsys.readouterr()
    assert SENTINEL_KEY not in captured.out + captured.err


def test_repository_env_file_is_not_read(cli_env, fake_analyzer, monkeypatch):
    run_cli(monkeypatch, "sample.exe", "--vt")

    assert any(
        "VirusTotal API key is not provided" in message
        for message in error_messages(cli_env)
    )


def test_web_flag_launches_server(monkeypatch):
    import web.server as web_server

    called = {}

    def fake_serve(host="127.0.0.1", port=8765, open_browser=True):
        called["host"] = host
        called["port"] = port
        called["open_browser"] = open_browser

    monkeypatch.setattr(web_server, "serve", fake_serve)
    run_cli(monkeypatch, "--web", "--host", "127.0.0.1", "--port", "9001", "--no-browser")

    assert called == {"host": "127.0.0.1", "port": 9001, "open_browser": False}
