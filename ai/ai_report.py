"""HTML report renderer for MalTrace AI assessments."""

from datetime import datetime
from html import escape
from pathlib import Path
import re
from typing import Any


class AIReport:
    """Render an AI static-analysis assessment dictionary into an HTML report."""

    def __init__(
        self,
        ai_data: dict[str, Any],
        file_name: str,
        template_path: Path | None = None,
    ):
        self.ai_data = ai_data or {}
        self.file_name = file_name
        self.template_path = (
            template_path
            or Path(__file__).resolve().parent / "templates" / "ai_report_template.html"
        )

    def generate(self, output_path: str | Path) -> None:
        """Populate the HTML template with escaped values and write to disk."""
        template = self._load_template()
        values = {
            "{FILE_NAME}": escape(str(self.file_name)),
            "{ANALYSIS_DATE}": self._get_analysis_date(),
            "{OVERALL_VERDICT}": escape(str(self._get_verdict())),
            "{ASSESSMENT_VERDICT}": escape(str(self._get_verdict())),
            "{ASSESSMENT_CONFIDENCE}": escape(str(self._get_confidence())),
            "{FILE_INFO}": self._build_file_info(),
            "{VIRUSTOTAL}": self._build_section_assessment("virustotal"),
            "{PE_ANALYSIS}": self._build_section_assessment("pe"),
            "{YARA_ANALYSIS}": self._build_section_assessment("yara"),
            "{PACKING_ANALYSIS}": self._build_section_assessment("packing"),
            "{IOCS}": self._build_section_assessment("iocs"),
            "{AI_ASSESSMENT}": self._build_ai_assessment(),
        }
        html = re.sub(
            r"\{[A-Z_]+\}",
            lambda match: values.get(match.group(0), match.group(0)),
            template,
        )
        Path(output_path).write_text(html, encoding="utf-8")

    def _load_template(self) -> str:
        return self.template_path.read_text(encoding="utf-8")

    def _get_assessment(self) -> dict[str, Any]:
        assessment = self.ai_data.get("assessment")
        return assessment if isinstance(assessment, dict) else {}

    def _get_ai_analysis(self) -> dict[str, Any]:
        ai_analysis = self._get_assessment().get("ai_analysis")
        return ai_analysis if isinstance(ai_analysis, dict) else {}

    def _get_analysis_date(self) -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _get_verdict(self) -> str:
        return str(self._get_ai_analysis().get("verdict") or "inconclusive")

    def _get_confidence(self) -> str:
        return str(self._get_ai_analysis().get("confidence") or "low")

    def _build_file_info(self) -> str:
        file_info = self._get_assessment().get("file_info")
        if not isinstance(file_info, dict) or not file_info:
            return '<div class="callout"><p>No file information available.</p></div>'
        hashes = file_info.get("hashes") or {}
        if not isinstance(hashes, dict):
            hashes = {}
        html = [
            '<dl class="kv">',
            '<div class="kv-row">',
            "<dt>File Size</dt>",
            f'<dd>{escape(str(file_info.get("size", "unknown")))}</dd>',
            "</div>",
            '<div class="kv-row">',
            "<dt>MD5</dt>",
            f'<dd class="hash">{escape(str(hashes.get("md5", "unknown")))}</dd>',
            "</div>",
            '<div class="kv-row">',
            "<dt>SHA-1</dt>",
            f'<dd class="hash">{escape(str(hashes.get("sha1", "unknown")))}</dd>',
            "</div>",
            '<div class="kv-row">',
            "<dt>SHA-256</dt>",
            f'<dd class="hash">{escape(str(hashes.get("sha256", "unknown")))}</dd>',
            "</div>",
            "</dl>",
        ]
        return "\n".join(html)

    def _build_section_assessment(self, section: str) -> str:
        section_assessments = self._get_assessment().get("section_assessments")
        if not isinstance(section_assessments, dict):
            section_assessments = {}
        assessment = section_assessments.get(section, "")
        if not assessment:
            return '<div class="callout"><p>No assessment available.</p></div>'
        return f"""
        <div class="callout">
            <p>{escape(str(assessment))}</p>
        </div>
        """

    def _build_finding(self, finding: dict[str, Any]) -> str:
        severity_raw = str(finding.get("severity") or "low")
        severity_class = re.sub(r"[^a-z0-9_-]", "", severity_raw.lower()) or "low"
        confidence_raw = str(finding.get("confidence") or "low")
        html = [
            '<div class="callout">',
            f'<span class="callout-title">{escape(str(finding.get("title") or "Finding"))}</span>',
            f'<p><span class="badge badge-{severity_class}">{escape(severity_raw)}</span> ',
            f'<span class="badge badge-info">{escape(confidence_raw)} confidence</span></p>',
            f'<p>{escape(str(finding.get("interpretation") or ""))}</p>',
        ]

        evidence = finding.get("evidence") or []
        if evidence:
            html.append('<h3 class="subheading">Evidence</h3>')
            html.append('<ul class="list">')
            for item in evidence:
                if not isinstance(item, dict):
                    continue
                source = escape(str(item.get("source") or "unknown"))
                detail = escape(str(item.get("detail") or ""))
                html.append(
                    f"""
                    <li>
                        <strong>{source.upper()}</strong>
                        — {detail}
                    </li>
                    """
                )
            html.append("</ul>")

        limitation = finding.get("limitations")
        if limitation:
            html.append(
                f"""
                <h3 class="subheading">Limitation</h3>
                <p>{escape(str(limitation))}</p>
                """
            )
        html.append("</div>")
        return "\n".join(html)

    def _build_ai_assessment(self) -> str:
        html = []
        assessment = self._get_assessment()
        ai_analysis = self._get_ai_analysis()
        summary = ai_analysis.get("summary") or "No summary available."

        html.append(
            f"""
            <div class="callout">
                <span class="callout-title">Summary</span>
                <p>{escape(str(summary))}</p>
            </div>
            """
        )

        findings = assessment.get("findings") or ai_analysis.get("findings") or []
        if findings:
            html.append('<h3 class="subheading">Findings</h3>')
            for finding in findings:
                if isinstance(finding, dict):
                    html.append(self._build_finding(finding))

        limitations = assessment.get("limitations") or ai_analysis.get("limitations") or []
        if limitations:
            html.append('<h3 class="subheading">Limitations</h3>')
            html.append('<ul class="list">')
            for limitation in limitations:
                html.append(f"<li>{escape(str(limitation))}</li>")
            html.append("</ul>")

        recommendations = (
            assessment.get("recommendations")
            or self.ai_data.get("recommendations")
            or []
        )
        if recommendations:
            html.append('<h3 class="subheading">Recommendations</h3>')
            html.append('<ul class="list-bullet">')
            for recommendation in recommendations:
                html.append(f"<li>{escape(str(recommendation))}</li>")
            html.append("</ul>")

        return "\n".join(html)
