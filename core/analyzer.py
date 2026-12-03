"""Core static malware analysis engine for MalTrace."""

from collections import Counter
import hashlib
from pathlib import Path
from typing import Any

import magic
import pefile
import vt
import yara

from .string_extractor import StringExtractor
from .vt_client import VirusTotalClient


class StaticAnalyzer:
    """Orchestrate static analysis checks on a target file without execution."""

    def __init__(
        self,
        file_path: str | Path,
        api_key: str = "",
        yara_rules_dir_path: str | Path | None = None,
    ):
        self.file_path = Path(file_path)
        self.vt_api_key: str = api_key or ""
        if yara_rules_dir_path is None:
            self.yara_rules_dir_path: str = str(Path(__file__).parent / "rules")
        else:
            self.yara_rules_dir_path = str(yara_rules_dir_path)
        if not self.file_path.is_file():
            raise FileNotFoundError(f"File not found: {self.file_path}")

    def get_file_type(self) -> str:
        """Return the file type description using libmagic."""
        return magic.from_file(str(self.file_path))

    def get_file_size(self) -> int:
        """Return the file size in bytes."""
        return self.file_path.stat().st_size

    def get_file_hashes(self) -> dict[str, str]:
        """Return MD5, SHA1, and SHA256 hex digests for the target file."""
        hashes = {
            "md5": hashlib.md5(),
            "sha1": hashlib.sha1(),
            "sha256": hashlib.sha256(),
        }
        with open(self.file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                for h in hashes.values():
                    h.update(chunk)
        return {name: h.hexdigest() for name, h in hashes.items()}

    def virus_total_analysis(self, sha256_hash: str | None = None) -> dict[str, Any]:
        """Query VirusTotal by SHA256 hash without uploading the binary."""
        if not sha256_hash:
            return {
                "status": "error",
                "error": "SHA256 hash is required for VirusTotal lookup.",
            }

        vt_client = None
        try:
            vt_client = VirusTotalClient(self.vt_api_key)
            if not vt_client.check_connectivity():
                return {
                    "status": "error",
                    "error": "Cannot connect to VirusTotal API.",
                }
            if not vt_client.check_api_key():
                return {
                    "status": "error",
                    "error": "Invalid VirusTotal API key.",
                }

            file_obj = vt_client.client.get_object(f"/files/{sha256_hash}")
            stats = file_obj.last_analysis_stats
            if stats is None:
                return {
                    "status": "error",
                    "error": "VirusTotal response missing analysis statistics.",
                }
            return {
                "status": "found",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "undetected": stats.get("undetected", 0),
                "harmless": stats.get("harmless", 0),
                "total_engines": sum(stats.values()) if stats else 0,
                "permalink": f"https://virustotal.com/gui/file/{sha256_hash}",
            }
        except vt.error.APIError as e:
            if "NotFound" in str(e) or "not found" in str(e).lower():
                return {
                    "status": "not_found",
                    "error": "File not found in VirusTotal database.",
                }
            return {"status": "error", "error": f"VirusTotal Error {e}"}
        except Exception as e:
            return {"status": "error", "error": str(e)}
        finally:
            if vt_client is not None and getattr(vt_client, "client", None) is not None:
                vt_client.client.close()

    def static_analysis(self) -> dict[str, Any]:
        """Run all available static analysis checks on the target file."""
        output: dict[str, Any] = {
            "file": str(self.file_path),
            "size": self.get_file_size(),
            "type": self.get_file_type(),
            "hashes": self.get_file_hashes(),
            "indicators": self.extract_iocs(),
        }
        if self.vt_api_key:
            output["vt"] = self.virus_total_analysis(output["hashes"]["sha256"])
        output["pe"] = self.pe_analysis()
        if self.yara_rules_dir_path:
            output["yara"] = self.yara_analysis()
        output["packing"] = self.packing_detection()
        return output

    def pe_analysis(self) -> dict[str, Any]:
        """Inspect PE headers, sections, imports, exports, resources, and overlay."""
        pe = None
        try:
            pe = pefile.PE(str(self.file_path))
            result: dict[str, Any] = {}

            # 1. Headers
            result["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)  # type: ignore
            result["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)  # type: ignore
            result["machine"] = hex(pe.FILE_HEADER.Machine)  # type: ignore
            result["number_of_sections"] = len(pe.sections)
            result["timestamp"] = pe.FILE_HEADER.TimeDateStamp  # type: ignore

            # 2. Sections (with entropy)
            sections = []
            for section in pe.sections:
                sections.append(
                    {
                        "name": section.Name.decode(errors="ignore").rstrip("\x00"),
                        "virtual_address": hex(section.VirtualAddress),
                        "virtual_size": hex(section.Misc_VirtualSize),
                        "raw_size": hex(section.SizeOfRawData),
                        "entropy": round(section.get_entropy(), 2),
                    }
                )
            result["sections"] = sections

            # 3. Imports (DLLs and imported functions)
            imports = []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:  # type: ignore
                    dll_name = (
                        entry.dll.decode("utf-8", errors="ignore").rstrip("\x00")
                        if isinstance(entry.dll, (bytes, bytearray))
                        else str(entry.dll)
                    )
                    functions = []
                    for imp in entry.imports:
                        if imp.name:
                            func_name = (
                                imp.name.decode("utf-8", errors="ignore").rstrip("\x00")
                                if isinstance(imp.name, (bytes, bytearray))
                                else str(imp.name)
                            )
                            if func_name:
                                functions.append(func_name)
                    imports.append({"dll": dll_name, "functions": functions})
            result["imports"] = imports

            # 4. Exports (for DLLs)
            exports = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:  # type: ignore
                    if exp.name:
                        exp_name = (
                            exp.name.decode("utf-8", errors="ignore").rstrip("\x00")
                            if isinstance(exp.name, (bytes, bytearray))
                            else str(exp.name)
                        )
                        if exp_name:
                            exports.append(exp_name)
            result["exports"] = exports

            # 5. Resources
            resource_types = {
                1: "RT_CURSOR",
                2: "RT_BITMAP",
                3: "RT_ICON",
                4: "RT_MENU",
                5: "RT_DIALOG",
                6: "RT_STRING",
                7: "RT_FONTDIR",
                8: "RT_FONT",
                9: "RT_ACCELERATOR",
                10: "RT_RCDATA",
                11: "RT_MESSAGETABLE",
                12: "RT_GROUP_CURSOR",
                14: "RT_GROUP_ICON",
                16: "RT_VERSION",
                17: "RT_DLGINCLUDE",
                19: "RT_PLUGPLAY",
                20: "RT_VXD",
                21: "RT_ANICURSOR",
                22: "RT_ANIICON",
                23: "RT_HTML",
                24: "RT_MANIFEST",
            }
            resources = []
            if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
                for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:  # type: ignore
                    for resource_id in resource_type.directory.entries:
                        for resource_lang in resource_id.directory.entries:
                            data = resource_lang.data
                            if data:
                                resources.append(
                                    {
                                        "type": str(resource_type.name)
                                        if resource_type.name
                                        else resource_types.get(
                                            resource_type.struct.Id,
                                            f"Unknown ({resource_type.struct.Id})",
                                        ),
                                        "id": str(resource_id.name)
                                        if resource_id.name
                                        else hex(resource_id.struct.Id),
                                        "language": hex(resource_lang.id),
                                        "size": data.struct.Size,
                                    }
                                )
            result["resources"] = resources

            # 6. Overlay data
            overlay = pe.get_overlay()
            result["overlay_size"] = len(overlay) if overlay else 0
            return result
        except pefile.PEFormatError:
            return {"error": "Not a valid PE file"}
        except Exception as e:
            return {"error": str(e)}
        finally:
            if pe is not None and hasattr(pe, "close"):
                pe.close()

    def extract_iocs(self) -> dict[str, list[str]]:
        """Extract categorized IOCs from file strings."""
        extractor = StringExtractor(str(self.file_path))
        return extractor.extract_target_patterns()

    def extract_all_strings(self) -> list[str]:
        """Extract all ASCII and UTF-16LE strings from the file."""
        extractor = StringExtractor(str(self.file_path))
        return extractor.extract_file_strings()

    def yara_analysis(self) -> dict[str, Any]:
        """Apply YARA rules in ``yara_rules_dir_path`` to the target file."""
        try:
            rules_dir = Path(self.yara_rules_dir_path)
            if not rules_dir.exists():
                return {
                    "matched_rules": [],
                    "count": 0,
                    "errors": [f"YARA rules directory not found: {rules_dir}"],
                }

            matched_rules = []
            errors = []
            for rule_path in sorted(rules_dir.glob("*.yar")):
                try:
                    rules = yara.compile(filepath=str(rule_path))
                    matches = rules.match(str(self.file_path))
                    if matches:
                        for match in matches:
                            matched_strings = [
                                instance.matched_data.decode("utf-8", errors="ignore")
                                for s in match.strings
                                for instance in s.instances
                            ]
                            strings_counter = Counter(matched_strings)
                            matched_strings_summary = [
                                {"string": string, "count": count}
                                for string, count in strings_counter.items()
                            ]
                            matched_rules.append(
                                {
                                    "rule": match.rule,
                                    "tags": match.tags,
                                    "meta": match.meta,
                                    "namespace": match.namespace,
                                    "matched_strings": matched_strings,
                                    "matched_strings_summary": matched_strings_summary,
                                }
                            )
                except yara.SyntaxError as e:
                    errors.append(f"Syntax error in {rule_path}: {e}")
                except Exception as e:
                    errors.append(f"Error processing {rule_path}: {e}")
            return {
                "matched_rules": matched_rules,
                "count": len(matched_rules),
                "errors": errors,
            }
        except Exception as e:
            return {
                "error": f"Unexpected error during YARA analysis: {str(e)}"
            }

    def packing_detection(self) -> dict[str, Any]:
        """Estimate PE packing likelihood via section entropy and YARA signatures."""
        def get_level(score: float) -> str:
            if score < 40:
                return "Low"
            if score < 60:
                return "Medium"
            if score < 70:
                return "High"
            return "Critical"

        result: dict[str, Any] = {
            "is_pe": False,
            "errors": [],
        }
        pe = None
        try:
            pe = pefile.PE(str(self.file_path))
            high_entropy_sections = 0
            result["score"] = 0.0
            result["high_entropy_sections"] = []
            result["total_sections"] = 0
            result["yara_matched"] = []
            result["level"] = "Low"
            result["is_pe"] = True
            entropies = []
            for section in pe.sections:
                result["total_sections"] += 1
                entropy = section.get_entropy()
                entropies.append(entropy)
                if entropy > 7.0:
                    high_entropy_sections += 1
                    result["high_entropy_sections"].append(
                        {
                            "name": section.Name.decode(errors="ignore").rstrip("\x00"),
                            "entropy": round(entropy, 2),
                        }
                    )
            if high_entropy_sections >= 1:
                result["score"] += 20
            if high_entropy_sections >= 2:
                result["score"] += 10
            if any(entropy > 7.5 for entropy in entropies):
                result["score"] += 10

            rules_base = (
                Path(self.yara_rules_dir_path)
                if self.yara_rules_dir_path
                else Path(__file__).parent / "rules"
            )
            yara_packing_rule_path = rules_base / "packed_pe.yar"
            if yara_packing_rule_path.is_file():
                rules = yara.compile(filepath=str(yara_packing_rule_path))
                matches = rules.match(str(self.file_path))
                if matches:
                    result["score"] += 30
                    for match in matches:
                        result["yara_matched"].append(
                            {
                                "rule": match.rule,
                                "tags": match.tags,
                                "meta": match.meta,
                                "namespace": match.namespace,
                            }
                        )
            else:
                result["errors"].append(
                    {
                        "error": f"YARA packing rule file not found: {yara_packing_rule_path}"
                    }
                )
            result["score"] = min(result["score"], 100)
            result["level"] = get_level(result["score"])
        except pefile.PEFormatError:
            result["errors"].append({"error": "Not a valid PE file"})
        except Exception as e:
            result["errors"].append({"error": str(e)})
        finally:
            if pe is not None and hasattr(pe, "close"):
                pe.close()
        return result
