"""CLI entry point and orchestration for MalTrace."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys

from dotenv import load_dotenv


def _register_bundled_libmagic() -> None:
    """Expose python-magic-bin's bundled libmagic.dll on Windows if present."""
    if sys.platform != "win32":
        return
    spec = importlib.util.find_spec("magic")
    if spec is None:
        return
    for location in spec.submodule_search_locations or []:
        dll_dir = Path(location) / "libmagic"
        if (dll_dir / "libmagic.dll").is_file():
            current_path = os.environ.get("PATH", "")
            if str(dll_dir) not in current_path.split(os.pathsep):
                os.environ["PATH"] = str(dll_dir) + os.pathsep + current_path
            return


_register_bundled_libmagic()

# Ensure the project root is importable when running `python cli/main.py`.
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.append(_PROJECT_ROOT)

from ai import AIInputBuilder, AIReport, GeminiClient
from cli.ui import (
    print_ai,
    print_banner,
    print_error,
    print_file_info,
    print_hashes,
    print_info,
    print_iocs,
    print_packing_results,
    print_pe_analysis,
    print_virustotal_result,
    print_yara_results,
)
from core import StaticAnalyzer


def _format_file_size(size: int | None) -> str:
    if size is None:
        return "N/A"
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.2f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024):.2f} MB"
    return f"{size / (1024 * 1024 * 1024):.2f} GB"


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", "") or "").lower()
        if hasattr(stream, "reconfigure") and encoding not in ("utf-8", "utf8"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(
        prog="maltrace",
        description="MalTrace - Static Malware Analysis Tool",
    )
    parser.add_argument("file", nargs="?", help="Path to the file to analyze")
    parser.add_argument("--type", action="store_true", help="Show the file type")
    parser.add_argument("--size", action="store_true", help="Show the file size")
    parser.add_argument(
        "--hashes",
        action="store_true",
        help="Show MD5, SHA1, and SHA256 hashes of the file",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run all available static analysis modules without AI analysis",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Save the analysis result as a JSON file under reports/",
    )

    # VirusTotal
    parser.add_argument(
        "--vt", action="store_true", help="Check file hash reputation with VirusTotal"
    )
    parser.add_argument("--vt-key", help="VirusTotal API key")

    # PE
    parser.add_argument(
        "--pe", action="store_true", help="Inspect PE headers, sections, and tables"
    )

    # IOCs
    parser.add_argument(
        "--ioc",
        action="store_true",
        help=(
            "Extract IOCs (IPs, URLs, Email Addresses, PowerShell Commands, "
            "Registry Keys, File Paths) from the file"
        ),
    )

    # YARA
    parser.add_argument(
        "--yara",
        action="store_true",
        help="Scan file with YARA rules in the configured rules directory",
    )
    parser.add_argument(
        "--yara-rules-dir",
        help="Path to YARA rules directory (default: core/rules/)",
    )

    # Packing
    parser.add_argument(
        "--packing",
        action="store_true",
        help="Analyze PE files for packing indicators using YARA rules and entropy",
    )

    # AI
    parser.add_argument(
        "--ai",
        action="store_true",
        help="Run full static analysis and request an AI assessment via Gemini",
    )
    parser.add_argument(
        "--gemini-api-key", help="Gemini API key for AI analysis"
    )
    parser.add_argument(
        "--gemini-model",
        help="Gemini model to use (Default 'gemini-2.5-flash')",
    )
    parser.add_argument(
        "--gemini-fallback-models",
        help="Comma-separated list of fallback Gemini models",
    )
    parser.add_argument(
        "--ai-report",
        action="store_true",
        help="Generate an HTML AI analysis report under reports/",
    )

    # Interactive Web Workbench
    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch the interactive local web frontend",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host for --web server (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Port for --web server (default: 8765)",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open a browser when starting --web",
    )

    args = parser.parse_args()
    if args.web:
        from web.server import serve

        serve(host=args.host, port=args.port, open_browser=not args.no_browser)
        return

    if args.file is None:
        parser.print_help()
        return

    if args.vt_key and not args.vt:
        args.vt = True
    if (
        args.gemini_api_key
        or args.gemini_model
        or args.gemini_fallback_models
        or args.ai_report
    ) and not args.ai:
        args.ai = True

    if not (
        args.type
        or args.size
        or args.hashes
        or args.vt
        or args.pe
        or args.ioc
        or args.yara
        or args.packing
        or args.ai
        or args.all
    ):
        args.all = True

    try:
        load_dotenv()
        is_valid_yara_dir = True

        api_key = args.vt_key if args.vt_key else os.environ.get("VT_API_KEY") or ""
        is_valid_vt_api_key = True
        vt_requested = args.vt or args.all
        if vt_requested and not api_key:
            is_valid_vt_api_key = False
            print_error(
                "VirusTotal API key is not provided. Please provide it using --vt-key or set VT_API_KEY in .env file."
            )

        gemini_api_key = (
            args.gemini_api_key
            if args.gemini_api_key
            else os.environ.get("GEMINI_API_KEY") or ""
        )
        is_valid_gemini_api_key = True
        if args.ai and not gemini_api_key:
            is_valid_gemini_api_key = False
            print_error(
                "Gemini API key is not provided. Please provide it using --gemini-api-key or set GEMINI_API_KEY in .env file."
            )

        default_yara_rules_dir = (
            Path(__file__).resolve().parent.parent / "core" / "rules"
        )
        if args.yara_rules_dir:
            custom_yara_dir = Path(args.yara_rules_dir)
            if custom_yara_dir.is_dir():
                yara_rules_dir_path = str(custom_yara_dir)
            else:
                is_valid_yara_dir = False
                yara_rules_dir_path = str(default_yara_rules_dir)
        else:
            yara_rules_dir_path = str(default_yara_rules_dir)

        analyzer = StaticAnalyzer(args.file, api_key, yara_rules_dir_path)
        print_banner()

        run_full_analysis = args.all or args.ai
        if run_full_analysis:
            result = analyzer.static_analysis()
        else:
            result = {}
            if args.type:
                result["type"] = analyzer.get_file_type()
            if args.size:
                result["size"] = analyzer.get_file_size()
            if args.hashes:
                result["hashes"] = analyzer.get_file_hashes()
            if args.vt:
                if "hashes" not in result:
                    result["hashes"] = analyzer.get_file_hashes()
                if is_valid_vt_api_key:
                    sha256_hash = result["hashes"]["sha256"]
                    result["vt"] = analyzer.virus_total_analysis(sha256_hash)
            if args.pe:
                result["pe"] = analyzer.pe_analysis()
            if args.ioc:
                result["indicators"] = analyzer.extract_iocs()
            if args.yara:
                result["yara"] = analyzer.yara_analysis()
            if args.packing:
                result["packing"] = analyzer.packing_detection()

        if args.ai and is_valid_gemini_api_key:
            model = args.gemini_model if args.gemini_model else None
            fallback_models = (
                [m.strip() for m in args.gemini_fallback_models.split(",") if m.strip()]
                if args.gemini_fallback_models
                else None
            )
            gemini_client = GeminiClient(
                api_key=gemini_api_key,
                model=model,
                fallback_models=fallback_models,
            )
            ai_input = AIInputBuilder(analysis_results=result).build_input()
            try_multi_models = not (
                args.gemini_model is not None and args.gemini_fallback_models is None
            )
            ai_response = gemini_client.analyze(
                gemini_client.build_prompt(ai_input),
                try_multi_models=try_multi_models,
            )
            if ai_response:
                result["ai"] = ai_response

        if "type" in result and (args.type or args.all):
            print_file_info(result["type"])
        if "size" in result and (args.size or args.all):
            print_file_info(_format_file_size(result["size"]))
        if "hashes" in result and (args.hashes or args.all):
            print_hashes(result["hashes"])

        if "vt" in result and is_valid_vt_api_key and (args.vt or args.all):
            print_virustotal_result(result["vt"])

        if "pe" in result and (args.pe or args.all):
            print_pe_analysis(result["pe"])

        if "indicators" in result and (args.ioc or args.all):
            print_iocs(result["indicators"])

        if "yara" in result and (args.yara or args.all):
            print_yara_results(
                result["yara"],
                is_valid_yara_dir,
                yara_rules_dir_path,
                default_yara_rules_dir,
            )

        if "packing" in result and (args.packing or args.all):
            print_packing_results(result["packing"])

        if args.ai and is_valid_gemini_api_key and result.get("ai"):
            print_ai(result["ai"])

        reports_dir = Path(__file__).resolve().parent.parent / "reports"
        safe_basename = Path(args.file).name

        if args.json:
            reports_dir.mkdir(parents=True, exist_ok=True)
            output_file = reports_dir / f"{safe_basename}-analysis.json"
            with open(output_file, "w", encoding="utf-8") as file:
                json.dump(result, file, indent=4)
            print_info(
                f"File {output_file.name} saved successfully in {output_file}"
            )

        if args.ai_report and is_valid_gemini_api_key and "ai" in result:
            ai_result = result["ai"]
            assessment = (
                ai_result.get("assessment") if isinstance(ai_result, dict) else None
            )
            ai_analysis = (
                assessment.get("ai_analysis")
                if isinstance(assessment, dict)
                else None
            )
            ai_filename = (
                ai_analysis.get("filename")
                if isinstance(ai_analysis, dict)
                else None
            )
            display_filename = (
                Path(ai_filename).name
                if isinstance(ai_filename, str) and ai_filename.strip()
                else safe_basename
            )
            report = AIReport(ai_result, display_filename)
            reports_dir.mkdir(parents=True, exist_ok=True)
            output_file = reports_dir / f"{safe_basename}-ai-report.html"
            report.generate(output_file)
            print_info(
                f"AI Report {output_file.name} saved successfully in {output_file}"
            )

    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
