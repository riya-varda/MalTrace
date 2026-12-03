"""Normalize static analysis output for AI interpretation."""

from pathlib import Path
from typing import Any


class AIInputBuilder:
    """Prepare structured static-analysis input for the AI model.

    This class does not perform malware analysis itself.
    It only selects, normalizes, and summarizes existing results.
    """

    def __init__(self, analysis_results: dict[str, Any]):
        self.analysis_results = analysis_results

    def build_input(self) -> dict[str, Any]:
        """Build the normalized input dictionary for the AI model."""
        return {
            "file": self._build_file_info(),
            "virus_total": self._build_virus_total_info(),
            "pe": self._build_pe_info(),
            "yara": self._build_yara_analysis(),
            "iocs": self._build_iocs_info(),
            "packing": self._build_packing_info(),
        }

    def _build_file_info(self) -> dict[str, Any]:
        file_value = self.analysis_results.get("file")
        filename = Path(file_value).name if file_value else ""
        hashes = self.analysis_results.get("hashes", {})
        return {
            "name": filename,
            "size": self.analysis_results.get("size", 0),
            "hashes": {
                "md5": hashes.get("md5", ""),
                "sha1": hashes.get("sha1", ""),
                "sha256": hashes.get("sha256", ""),
            },
        }

    def _build_virus_total_info(self) -> dict[str, Any]:
        vt = self.analysis_results.get("vt", {})
        if not vt:
            return {"vt": None}
        status = vt.get("status", "N/A")
        if status != "found":
            return {"status": status, "error": vt.get("error", "N/A")}

        malicious_count = vt.get("malicious", 0)
        suspicious_count = vt.get("suspicious", 0)
        undetected_count = vt.get("undetected", 0)
        harmless_count = vt.get("harmless", 0)
        total_count = vt.get("total_engines", 0)

        if malicious_count > 0:
            detection_status = "malicious"
        elif suspicious_count > 0:
            detection_status = "suspicious"
        else:
            detection_status = "undetected"

        return {
            "status": status,
            "detection_status": detection_status,
            "detections": {
                "malicious": malicious_count,
                "suspicious": suspicious_count,
                "undetected": undetected_count,
                "harmless": harmless_count,
                "total_engines": total_count,
            },
        }

    def _build_pe_info(self) -> dict[str, Any]:
        pe = self.analysis_results.get("pe", {})
        if not pe:
            return {"pe": None}
        if "error" in pe:
            return {"error": pe.get("error", "N/A")}

        return {
            "entry_point": pe.get("entry_point"),
            "image_base": pe.get("image_base"),
            "machine": pe.get("machine"),
            "number_of_sections": pe.get("number_of_sections"),
            "timestamp": pe.get("timestamp"),
            "sections": pe.get("sections", []),
            "imports": pe.get("imports", []),
            "exports": pe.get("exports", []),
            "resources": pe.get("resources", []),
            "overlay_size": pe.get("overlay_size", 0),
        }

    def _build_iocs_info(self) -> dict[str, Any]:
        return self.analysis_results.get("indicators", {})

    def _build_yara_analysis(self) -> dict[str, Any]:
        yara = self.analysis_results.get("yara", {})
        if not yara:
            return {"yara": None}

        return {
            "count": yara.get("count", 0),
            "matched_rules": [
                {
                    "rule": rule.get("rule"),
                    "severity": rule.get("meta", {}).get("severity"),
                    "description": rule.get("meta", {}).get("description"),
                    "tags": rule.get("tags", []),
                    "namespace": rule.get("namespace"),
                    "matched_strings": rule.get("matched_strings_summary", []),
                }
                for rule in yara.get("matched_rules", [])
            ],
        }

    def _build_packing_info(self) -> dict[str, Any]:
        packing = self.analysis_results.get("packing", {})
        if not packing:
            return {"packing": None}

        return {
            "is_pe": packing.get("is_pe", False),
            "score": packing.get("score", 0),
            "level": packing.get("level"),
            "total_sections": packing.get("total_sections", 0),
            "high_entropy_sections": packing.get("high_entropy_sections", []),
            "yara_matched": packing.get("yara_matched", []),
        }
