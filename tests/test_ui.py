import copy
import io

import pytest
from rich.console import Console

import cli.ui as ui
from tests.fixtures_data import (
    AI_RESPONSE,
    HASHES,
    IOCS,
    PACKING_DATA,
    PE_DATA,
    VT_FOUND,
    YARA_MATCHED,
    YARA_NO_MATCH,
)


@pytest.fixture
def ui_output(monkeypatch):
    stream = io.StringIO()
    console = Console(
        file=stream,
        width=120,
        color_system=None,
        force_terminal=False,
        legacy_windows=False,
    )
    monkeypatch.setattr(ui, "console", console)
    return stream


def test_banner(ui_output):
    ui.print_banner()

    text = ui_output.getvalue()
    assert "MALTRACE" in text
    assert "Static Malware Analysis Tool" in text


def test_file_info(ui_output):
    ui.print_file_info("PE32+ executable (GUI) x86-64")

    assert "PE32+ executable (GUI) x86-64" in ui_output.getvalue()


def test_hashes(ui_output):
    ui.print_hashes(HASHES)

    text = ui_output.getvalue()
    assert "MD5" in text
    assert HASHES["sha256"] in text


def test_virustotal_malicious(ui_output):
    ui.print_virustotal_result(VT_FOUND)

    text = ui_output.getvalue()
    assert "MALICIOUS" in text
    assert "(2/74)" in text
    assert VT_FOUND["permalink"] in text


def test_virustotal_suspicious(ui_output):
    ui.print_virustotal_result({**VT_FOUND, "malicious": 0, "suspicious": 2})

    text = ui_output.getvalue()
    assert "SUSPICIOUS" in text
    assert "(2/74)" in text


def test_virustotal_undetected(ui_output):
    ui.print_virustotal_result(
        {**VT_FOUND, "malicious": 0, "suspicious": 0, "undetected": 72}
    )

    text = ui_output.getvalue()
    assert "UNDETECTED" in text
    assert "(72/74)" in text


def test_virustotal_error(ui_output):
    ui.print_virustotal_result({"status": "error", "error": "quota exceeded"})

    text = ui_output.getvalue()
    assert "VirusTotal Error" in text
    assert "quota exceeded" in text


def test_virustotal_not_found(ui_output):
    ui.print_virustotal_result({"status": "not_found", "sha256": "d" * 64})

    text = ui_output.getvalue()
    assert "NOT FOUND" in text
    assert "File not found in VirusTotal database." in text


def test_pe_error(ui_output):
    ui.print_pe_analysis({"error": "Not a valid PE file"})

    text = ui_output.getvalue()
    assert "PE Error" in text
    assert "Not a valid PE file" in text


def test_pe_timestamp_is_formatted_as_utc(ui_output):
    ui.print_pe_analysis(PE_DATA)

    assert "2023-11-14 22:13:20" in ui_output.getvalue()


def test_pe_timestamp_zero_renders_na(ui_output):
    ui.print_pe_analysis({**PE_DATA, "timestamp": 0})

    assert "N/A" in ui_output.getvalue()


def test_pe_sections_imports_exports_resources(ui_output):
    ui.print_pe_analysis(PE_DATA)

    text = ui_output.getvalue()
    assert ".packed" in text
    assert "7.90" in text
    assert "KERNEL32.dll" in text
    assert "func0" in text
    assert "func9" in text
    assert "func10" not in text
    assert ",..." in text
    assert "ExportedFunc" in text
    assert "RT_MANIFEST" in text


def test_iocs_render_counts_and_truncate(ui_output):
    ui.print_iocs(IOCS)

    text = ui_output.getvalue()
    assert "IPs" in text
    assert "10.0.0.1" in text
    assert "http://example4.test/x" in text
    assert "http://example5.test/x" not in text
    assert ",..." in text


def test_iocs_empty_state(ui_output):
    ui.print_iocs({})

    assert "No indicators discovered" in ui_output.getvalue()


def test_yara_invalid_directory_warning(ui_output):
    ui.print_yara_results(YARA_NO_MATCH, False, "bad-dir", "default-dir")

    text = ui_output.getvalue()
    assert "invalid" in text
    assert "default-dir" in text
    assert "No YARA rules matched." in text


def test_yara_matched_rule(ui_output):
    ui.print_yara_results(YARA_MATCHED, True, "rules", "default")

    text = ui_output.getvalue()
    assert "Suspicious_Network_API" in text
    assert "High" in text
    assert "default" in text
    assert "network, c2" in text
    assert "(x3)" in text


def test_yara_errors_render_once(ui_output):
    data = {
        "count": 0,
        "matched_rules": [],
        "errors": ["Syntax error in a.yar: boom", "Syntax error in b.yar: bad"],
    }

    ui.print_yara_results(data, True, "rules", "default")

    text = ui_output.getvalue()
    assert text.count("YARA Rule Errors") == 1
    assert "Syntax error in a.yar: boom" in text
    assert "Syntax error in b.yar: bad" in text


def test_packing_non_pe_error_renders_once(ui_output):
    ui.print_packing_results(
        {
            "is_pe": False,
            "errors": [{"error": "Not a valid PE file"}, {"error": "Second error"}],
        }
    )

    text = ui_output.getvalue()
    assert text.count("Packing Detection Errors") == 1
    assert "Not a valid PE file" in text
    assert "Second error" in text


def test_packing_pe_with_errors_renders_cleanly(ui_output):
    data = {**PACKING_DATA, "errors": [{"error": "Missing rule"}]}

    ui.print_packing_results(data)

    text = ui_output.getvalue()
    assert text.count("Packing Detection Errors") == 1
    assert "Missing rule" in text


def test_packing_results(ui_output):
    ui.print_packing_results(PACKING_DATA)

    text = ui_output.getvalue()
    assert "40.00/100" in text
    assert "Medium" in text
    assert ".packed" in text
    assert "7.90" in text
    assert "Possible_Packed_Executable" in text


def test_ai_empty_state(ui_output):
    ui.print_ai({})

    assert "No AI analysis results available." in ui_output.getvalue()


def test_ai_full_payload(ui_output):
    ui.print_ai(AI_RESPONSE)

    text = ui_output.getvalue()
    assert "gemini-test" in text
    assert "malicious" in text
    assert "Multiple independent indicators" in text
    assert "sample.exe" in text
    assert "4096" in text
    assert HASHES["md5"] in text
    assert "Finding Title" in text
    assert "VT assessment text" in text
    assert "Static analysis cannot observe runtime behavior." in text
    assert "Analyze in an isolated VM." in text


def test_ai_finding_without_evidence_still_renders_detail_panel(ui_output):
    data = copy.deepcopy(AI_RESPONSE)
    data["assessment"]["findings"] = [
        {
            "title": "Finding Without Evidence",
            "category": "CAT",
            "severity": "medium",
            "confidence": "low",
            "evidence": [],
            "interpretation": "INTERP_NO_EVIDENCE",
            "limitations": "LIMIT_NO_EVIDENCE",
        }
    ]

    ui.print_ai(data)

    text = ui_output.getvalue()
    assert "Finding 1: Finding Without Evidence" in text
    assert "INTERP_NO_EVIDENCE" in text
    assert "LIMIT_NO_EVIDENCE" in text


def test_error_and_info_messages(ui_output):
    ui.print_error("something failed")
    ui.print_info("saved successfully")

    text = ui_output.getvalue()
    assert "something failed" in text
    assert "saved successfully" in text


def test_findings_table_shows_category(ui_output):
    ui.print_ai(AI_RESPONSE)

    title_lines = [
        line for line in ui_output.getvalue().splitlines() if "Finding Title" in line
    ]
    assert any("UNIQUE_CATEGORY" in line for line in title_lines)


def test_finding_interpretation_is_rendered(ui_output):
    ui.print_ai(AI_RESPONSE)

    assert "UNIQUE_INTERPRETATION" in ui_output.getvalue()


def test_malformed_ai_payload_is_handled(ui_output):
    ui.print_ai({"model": "gemini-test"})

    assert "No AI analysis results available." in ui_output.getvalue()


def test_ai_null_verdict_and_confidence_are_handled(ui_output):
    data = copy.deepcopy(AI_RESPONSE)
    data["assessment"]["ai_analysis"]["verdict"] = None
    data["assessment"]["ai_analysis"]["confidence"] = None

    ui.print_ai(data)

    assert "N/A" in ui_output.getvalue()


def test_ai_summary_markup_is_escaped(ui_output):
    data = copy.deepcopy(AI_RESPONSE)
    data["assessment"]["ai_analysis"]["summary"] = "[/bold]"

    ui.print_ai(data)

    assert "[/bold]" in ui_output.getvalue()


def test_ioc_markup_is_escaped(ui_output):
    ui.print_iocs({"ips": ["[/bold]"]})

    assert "[/bold]" in ui_output.getvalue()


def test_file_info_markup_is_escaped(ui_output):
    ui.print_file_info("[/bold]")

    assert "[/bold]" in ui_output.getvalue()


def test_pe_section_name_markup_is_escaped(ui_output):
    data = copy.deepcopy(PE_DATA)
    data["sections"][0]["name"] = "[/bold]"

    ui.print_pe_analysis(data)

    assert "[/bold]" in ui_output.getvalue()


def test_yara_matched_string_markup_is_escaped(ui_output):
    data = copy.deepcopy(YARA_MATCHED)
    data["matched_rules"][0]["matched_strings_summary"] = [
        {"string": "[/bold]", "count": 1}
    ]

    ui.print_yara_results(data, True, "rules", "default")

    assert "[/bold]" in ui_output.getvalue()
