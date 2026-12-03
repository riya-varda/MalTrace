import copy
import re
from pathlib import Path

import pytest

import ai.ai_report as ai_report_module
from ai import AIReport
from tests.fixtures_data import AI_ANALYSIS, AI_RESPONSE, HASHES, SECTION_ASSESSMENTS

TEMPLATE_PATH = (
    Path(ai_report_module.__file__).resolve().parent
    / "templates"
    / "ai_report_template.html"
)

PLACEHOLDERS = [
    "{FILE_NAME}",
    "{ANALYSIS_DATE}",
    "{OVERALL_VERDICT}",
    "{ASSESSMENT_VERDICT}",
    "{ASSESSMENT_CONFIDENCE}",
    "{FILE_INFO}",
    "{VIRUSTOTAL}",
    "{PE_ANALYSIS}",
    "{YARA_ANALYSIS}",
    "{PACKING_ANALYSIS}",
    "{IOCS}",
    "{AI_ASSESSMENT}",
]

MINIMAL_TEMPLATE = "\n".join(
    [
        "FILE_NAME={FILE_NAME}",
        "DATE={ANALYSIS_DATE}",
        "OVERALL={OVERALL_VERDICT}",
        "VERDICT={ASSESSMENT_VERDICT}",
        "CONFIDENCE={ASSESSMENT_CONFIDENCE}",
        "FILE_INFO={FILE_INFO}",
        "VT={VIRUSTOTAL}",
        "PE={PE_ANALYSIS}",
        "YARA={YARA_ANALYSIS}",
        "PACKING={PACKING_ANALYSIS}",
        "IOCS={IOCS}",
        "AI={AI_ASSESSMENT}",
    ]
)


def generate(tmp_path, data=None, file_name="sample.exe", template=MINIMAL_TEMPLATE):
    template_path = tmp_path / "template.html"
    template_path.write_text(template, encoding="utf-8")
    output = tmp_path / "report.html"
    AIReport(data if data is not None else AI_RESPONSE, file_name, template_path).generate(
        output
    )
    return output.read_text(encoding="utf-8")


def test_generate_replaces_all_placeholders(tmp_path):
    html = generate(tmp_path)

    assert not re.search(r"\{[A-Z_]+\}", html)
    assert "FILE_NAME=sample.exe" in html
    assert "OVERALL=malicious" in html
    assert "VERDICT=malicious" in html
    assert "CONFIDENCE=high" in html
    assert re.search(r"DATE=\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", html)
    assert HASHES["md5"] in html
    assert SECTION_ASSESSMENTS["pe"] in html
    assert AI_ANALYSIS["summary"] in html


def test_generate_with_shipped_template(tmp_path):
    output = tmp_path / "report.html"

    AIReport(AI_RESPONSE, "sample.exe").generate(output)

    html = output.read_text(encoding="utf-8")
    assert output.is_file()
    assert not re.search(r"\{[A-Z_]+\}", html)
    assert "sample.exe" in html
    assert "malicious" in html
    assert AI_ANALYSIS["summary"] in html
    assert HASHES["sha256"] in html


def test_generate_overwrites_existing_file(tmp_path):
    output = tmp_path / "report.html"
    output.write_text("stale content", encoding="utf-8")

    AIReport(AI_RESPONSE, "sample.exe").generate(output)

    assert "stale content" not in output.read_text(encoding="utf-8")


def test_generate_requires_existing_parent_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        AIReport(AI_RESPONSE, "sample.exe").generate(tmp_path / "missing" / "report.html")


def test_file_name_is_html_escaped_and_does_not_change_path(tmp_path):
    html = generate(tmp_path, file_name='<img src=x onerror="alert(1)">')

    assert "&lt;img" in html
    assert "<img" not in html
    assert (tmp_path / "report.html").is_file()


def test_empty_file_info_uses_fallback(tmp_path):
    data = copy.deepcopy(AI_RESPONSE)
    data["assessment"]["file_info"] = {}

    html = generate(tmp_path, data=data)

    assert "No file information available." in html


def test_empty_sections_use_fallback(tmp_path):
    data = copy.deepcopy(AI_RESPONSE)
    data["assessment"]["section_assessments"] = {}

    html = generate(tmp_path, data=data)

    assert html.count("No assessment available.") == len(SECTION_ASSESSMENTS)


def test_untrusted_values_are_escaped(tmp_path):
    finding = {
        "title": "<script>title</script>",
        "category": "<b>category</b>",
        "severity": "high",
        "confidence": "low",
        "evidence": [{"source": "pe", "detail": "<script>detail</script>"}],
        "interpretation": "<script>interpretation</script>",
        "limitations": "<script>finding-limitation</script>",
    }
    data = {
        "assessment": {
            "ai_analysis": {
                **AI_ANALYSIS,
                "summary": "<script>summary</script>",
                "findings": [finding],
                "limitations": ["<script>limitation</script>"],
            },
            "file_info": {"size": 1, "hashes": HASHES},
            "section_assessments": {"pe": "<script>section</script>"},
        },
        "recommendations": ["<script>recommendation</script>"],
    }

    html = generate(tmp_path, data=data)

    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;script&gt;detail&lt;/script&gt;" in html


def test_confidence_and_verdict_are_rendered_in_both_tokens(tmp_path):
    html = generate(tmp_path)

    assert "OVERALL=malicious" in html
    assert "VERDICT=malicious" in html


def test_shipped_template_contains_every_placeholder():
    template = TEMPLATE_PATH.read_text(encoding="utf-8")

    for placeholder in PLACEHOLDERS:
        assert placeholder in template


def test_custom_template_is_used_verbatim(tmp_path):
    html = generate(tmp_path, template="CUSTOM {FILE_NAME}")

    assert html == "CUSTOM sample.exe"


def test_missing_template_raises(tmp_path):
    report = AIReport(AI_RESPONSE, "sample.exe", tmp_path / "missing.html")

    with pytest.raises(FileNotFoundError):
        report.generate(tmp_path / "report.html")


def test_verdict_and_confidence_are_escaped(tmp_path):
    data = copy.deepcopy(AI_RESPONSE)
    data["assessment"]["ai_analysis"]["verdict"] = "<img src=x onerror=alert(1)>"
    data["assessment"]["ai_analysis"]["confidence"] = "<b>high</b>"

    html = generate(tmp_path, data=data)

    assert "<img" not in html
    assert "<b>high</b>" not in html
    assert "&lt;img" in html


def test_verdict_special_characters_are_escaped(tmp_path):
    data = copy.deepcopy(AI_RESPONSE)
    data["assessment"]["ai_analysis"]["verdict"] = 'a & b "c"'

    html = generate(tmp_path, data=data)

    assert "OVERALL=a &amp; b &quot;c&quot;" in html


def test_values_are_not_reprocessed_as_placeholders(tmp_path):
    html = generate(tmp_path, file_name="{AI_ASSESSMENT}")

    file_name_line = next(
        line for line in html.splitlines() if line.startswith("FILE_NAME=")
    )
    assert file_name_line == "FILE_NAME={AI_ASSESSMENT}"


def test_missing_hashes_render_as_unknown(tmp_path):
    data = copy.deepcopy(AI_RESPONSE)
    data["assessment"]["file_info"] = {"size": 1}

    html = generate(tmp_path, data=data)

    assert "unknown" in html


def test_assessment_findings_and_limitations_are_rendered(tmp_path):
    html = generate(tmp_path, data=AI_RESPONSE)

    assert "Finding Title" in html
    assert "Static analysis cannot observe runtime behavior." in html


def test_assessment_recommendations_are_rendered(tmp_path):
    html = generate(tmp_path, data=AI_RESPONSE)

    assert "Analyze in an isolated VM." in html
