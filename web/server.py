"""Localhost HTTP server and API endpoints for the MalTrace web workbench."""

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse
import webbrowser

from dotenv import load_dotenv

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.append(_PROJECT_ROOT)

from ai import AIInputBuilder, AIReport, GeminiClient  # noqa: E402
from core import StaticAnalyzer  # noqa: E402

STATIC_DIR = Path(__file__).resolve().parent / "static"
DEFAULT_YARA_DIR = Path(__file__).resolve().parent.parent / "core" / "rules"
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_STRINGS_PREVIEW = 500


def sanitize_filename(filename: str | None) -> str:
    """Reduce a client-supplied filename to a safe basename."""
    raw = (filename or "").replace("\x00", "").strip()
    if not raw:
        return "sample.bin"
    # Handle both POSIX and Windows separators regardless of host OS.
    basename = raw.replace("\\", "/").split("/")[-1]
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", basename).strip(". ")
    return cleaned or "sample.bin"


def _parse_bool(params: dict[str, list[str]], key: str, default: bool = True) -> bool:
    values = params.get(key)
    if not values:
        return default
    return values[0].strip().lower() in {"1", "true", "yes", "on"}


def analyze_bytes(
    data: bytes,
    filename: str = "sample.bin",
    options: dict[str, Any] | None = None,
    vt_key: str = "",
    gemini_key: str = "",
) -> dict[str, Any]:
    """Run static analysis on raw bytes inside an ephemeral directory.

    The sample bytes are never executed or persisted beyond the request.
    """
    opts = options or {}
    safe_name = sanitize_filename(filename)

    run_type = bool(opts.get("type", True))
    run_size = bool(opts.get("size", True))
    run_hashes = bool(opts.get("hashes", True))
    run_pe = bool(opts.get("pe", True))
    run_ioc = bool(opts.get("ioc", True))
    run_yara = bool(opts.get("yara", True))
    run_packing = bool(opts.get("packing", True))
    run_vt = bool(opts.get("vt", False))
    run_ai = bool(opts.get("ai", False))
    run_strings = bool(opts.get("strings", False))

    custom_yara_dir = (opts.get("yara_rules_dir") or "").strip()
    yara_dir_valid = True
    if custom_yara_dir:
        candidate = Path(custom_yara_dir)
        if candidate.is_dir():
            yara_rules_dir = str(candidate)
        else:
            yara_dir_valid = False
            yara_rules_dir = str(DEFAULT_YARA_DIR)
    else:
        yara_rules_dir = str(DEFAULT_YARA_DIR)

    effective_vt_key = (vt_key or os.environ.get("VT_API_KEY") or "").strip()
    effective_gemini_key = (
        gemini_key or os.environ.get("GEMINI_API_KEY") or ""
    ).strip()

    with tempfile.TemporaryDirectory(prefix="maltrace_") as tmp_dir:
        sample_path = Path(tmp_dir) / safe_name
        sample_path.write_bytes(data)

        analyzer = StaticAnalyzer(
            sample_path,
            api_key=effective_vt_key if run_vt else "",
            yara_rules_dir_path=yara_rules_dir,
        )

        result: dict[str, Any] = {
            "file": safe_name,
            "yara_rules_dir": yara_rules_dir,
            "yara_dir_valid": yara_dir_valid,
            "warnings": [],
        }

        if not yara_dir_valid:
            result["warnings"].append(
                f"Custom YARA directory '{custom_yara_dir}' not found; used default rules."
            )

        if run_type or run_ai:
            result["type"] = analyzer.get_file_type()
        if run_size or run_ai:
            result["size"] = analyzer.get_file_size()
        if run_hashes or run_vt or run_ai:
            result["hashes"] = analyzer.get_file_hashes()
        if run_ioc or run_ai:
            result["indicators"] = analyzer.extract_iocs()
        if run_pe or run_ai:
            result["pe"] = analyzer.pe_analysis()
        if run_yara or run_ai:
            result["yara"] = analyzer.yara_analysis()
        if run_packing or run_ai:
            result["packing"] = analyzer.packing_detection()

        if run_vt:
            if effective_vt_key:
                sha256_hash = result["hashes"]["sha256"]
                result["vt"] = analyzer.virus_total_analysis(sha256_hash)
            else:
                result["vt"] = {
                    "status": "error",
                    "error": "VirusTotal API key is not configured.",
                }

        if run_strings:
            all_strings = sorted(analyzer.extract_all_strings())
            result["strings_total"] = len(all_strings)
            result["strings"] = all_strings[:MAX_STRINGS_PREVIEW]

        if run_ai:
            if effective_gemini_key:
                model = (opts.get("gemini_model") or "").strip() or None
                fallback_raw = (opts.get("gemini_fallback_models") or "").strip()
                fallback_models = (
                    [m.strip() for m in fallback_raw.split(",") if m.strip()]
                    if fallback_raw
                    else None
                )
                try:
                    gemini_client = GeminiClient(
                        api_key=effective_gemini_key,
                        model=model,
                        fallback_models=fallback_models,
                    )
                    ai_input = AIInputBuilder(analysis_results=result).build_input()
                    try_multi = not (model is not None and fallback_models is None)
                    result["ai"] = gemini_client.analyze(
                        gemini_client.build_prompt(ai_input),
                        try_multi_models=try_multi,
                    )
                except Exception as exc:
                    result["ai_error"] = str(exc)
            else:
                result["ai_error"] = "Gemini API key is not configured."

        return result


class MalTraceRequestHandler(BaseHTTPRequestHandler):
    """Serve static frontend assets and MalTrace JSON analysis endpoints."""

    server_version = "MalTraceWeb/0.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Keep console output clean and never log request headers.
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes | None:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            self._send_json(
                HTTPStatus.LENGTH_REQUIRED,
                {"error": "Content-Length header is required."},
            )
            return None
        try:
            length = int(raw_length)
        except ValueError:
            self._send_json(
                HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header."}
            )
            return None

        if length <= 0:
            self._send_json(
                HTTPStatus.BAD_REQUEST, {"error": "Request body cannot be empty."}
            )
            return None
        if length > MAX_UPLOAD_BYTES:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {
                    "error": f"File exceeds maximum allowed size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB."
                },
            )
            return None
        return self.rfile.read(length)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        if path == "/api/config":
            self._send_json(
                HTTPStatus.OK,
                {
                    "vt_configured": bool(os.environ.get("VT_API_KEY")),
                    "gemini_configured": bool(os.environ.get("GEMINI_API_KEY")),
                    "default_gemini_model": GeminiClient.DEFAULT_MODEL,
                    "fallback_gemini_models": GeminiClient.FALLBACK_MODELS,
                    "max_upload_bytes": MAX_UPLOAD_BYTES,
                },
            )
            return

        if path == "/":
            target = STATIC_DIR / "index.html"
            self._serve_static_file(target)
            return

        if path.startswith("/static/"):
            rel_path = unquote(path[len("/static/") :]).lstrip("/")
            static_root = STATIC_DIR.resolve()
            candidate = (static_root / rel_path).resolve()
            if not candidate.is_relative_to(static_root) or not candidate.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Asset not found."})
                return
            self._serve_static_file(candidate)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def _serve_static_file(self, file_path: Path) -> None:
        if not file_path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found."})
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type == "application/javascript":
            content_type = f"{content_type}; charset=utf-8"
        self._send_bytes(HTTPStatus.OK, file_path.read_bytes(), content_type)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/analyze":
            body = self._read_body()
            if body is None:
                return
            params = parse_qs(parsed.query)
            raw_name = unquote(self.headers.get("X-Filename", "sample.bin"))
            vt_key = self.headers.get("X-VT-Key", "")
            gemini_key = self.headers.get("X-Gemini-Key", "")

            options = {
                "type": _parse_bool(params, "type", True),
                "size": _parse_bool(params, "size", True),
                "hashes": _parse_bool(params, "hashes", True),
                "pe": _parse_bool(params, "pe", True),
                "ioc": _parse_bool(params, "ioc", True),
                "yara": _parse_bool(params, "yara", True),
                "packing": _parse_bool(params, "packing", True),
                "vt": _parse_bool(params, "vt", False),
                "ai": _parse_bool(params, "ai", False),
                "strings": _parse_bool(params, "strings", False),
                "gemini_model": params.get("gemini_model", [""])[0],
                "gemini_fallback_models": params.get("gemini_fallback_models", [""])[0],
                "yara_rules_dir": params.get("yara_rules_dir", [""])[0],
            }

            try:
                result = analyze_bytes(
                    data=body,
                    filename=raw_name,
                    options=options,
                    vt_key=vt_key,
                    gemini_key=gemini_key,
                )
            except Exception as exc:
                self._send_json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": f"Analysis failed: {exc}"},
                )
                return

            self._send_json(HTTPStatus.OK, result)
            return

        if path == "/api/report/html":
            body = self._read_body()
            if body is None:
                return
            try:
                payload = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body."})
                return

            if not isinstance(payload, dict) or not isinstance(payload.get("ai"), dict):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Payload must contain an 'ai' object."},
                )
                return

            safe_name = sanitize_filename(payload.get("filename"))
            with tempfile.TemporaryDirectory(prefix="maltrace_report_") as tmp_dir:
                report_path = Path(tmp_dir) / f"{safe_name}-ai-report.html"
                AIReport(payload["ai"], safe_name).generate(report_path)
                html_bytes = report_path.read_bytes()

            self._send_bytes(
                HTTPStatus.OK,
                html_bytes,
                "text/html; charset=utf-8",
                extra_headers={
                    "Content-Disposition": f'attachment; filename="{safe_name}-ai-report.html"',
                    "Cache-Control": "no-store",
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    """Create and configure a ThreadingHTTPServer instance."""
    load_dotenv()
    return ThreadingHTTPServer((host, port), MalTraceRequestHandler)


def serve(
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
) -> None:
    """Start the MalTrace web workbench server until interrupted."""
    server = create_server(host=host, port=port)
    actual_host, actual_port = server.server_address[:2]
    url = f"http://{actual_host}:{actual_port}"
    print(f"MalTrace Web Workbench running at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down MalTrace Web Workbench...")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="maltrace-web",
        description="MalTrace Interactive Static Analysis Web Workbench",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host address to bind (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Port to listen on (default: 8765)",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open the browser",
    )
    args = parser.parse_args()
    serve(host=args.host, port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
