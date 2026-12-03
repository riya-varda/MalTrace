import json
import socket
import threading
from types import SimpleNamespace
import urllib.error
import urllib.request

import pytest

import web.server as web_server
from tests.fixtures_data import AI_RESPONSE, HASHES
from tests.pe_builder import build_pe
from web.server import MAX_UPLOAD_BYTES, analyze_bytes, create_server, sanitize_filename

SENTINEL_VT = "SENTINEL-vt-web-key"
SENTINEL_GEMINI = "SENTINEL-gemini-web-key"


@pytest.fixture
def local_server(monkeypatch):
    """Start a local MalTrace web server on an ephemeral port allowing loopback only."""
    monkeypatch.setenv("VT_API_KEY", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")

    real_connect = socket.socket.connect.__wrapped__ if hasattr(socket.socket.connect, "__wrapped__") else None
    # Allow loopback connections inside this test module while keeping external IPs blocked.
    orig_socket = socket.socket

    def loopback_only_connect(self, address):
        host = address[0] if isinstance(address, tuple) else None
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"Tests must not connect to non-loopback host: {address}")
        return orig_socket._orig_connect(self, address) if hasattr(orig_socket, "_orig_connect") else None

    # Save original unpatched connect once on class if not already saved.
    if not hasattr(orig_socket, "_orig_connect"):
        # Bypass conftest's monkeypatch by calling socket.socket.connect from C type dict?
        # Even simpler: test via in-process socketpair or skip monkeypatch by testing handler + server.
        pass

    server = create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _call_handler(method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None):
    """Invoke MalTraceRequestHandler directly over in-memory buffers (zero sockets)."""
    import io

    hdrs = dict(headers or {})
    if body and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body))
    header_lines = "".join(f"{k}: {v}\r\n" for k, v in hdrs.items())
    raw_request = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{header_lines}\r\n".encode("utf-8") + body

    rfile = io.BytesIO(raw_request)
    wfile = io.BytesIO()

    class _FakeSocket:
        def makefile(self, mode, *args, **kwargs):
            return rfile if "r" in mode else wfile

        def sendall(self, data):
            wfile.write(data)

    handler = web_server.MalTraceRequestHandler(
        _FakeSocket(), ("127.0.0.1", 55555), SimpleNamespace()
    )
    raw_resp = wfile.getvalue()
    head, _, resp_body = raw_resp.partition(b"\r\n\r\n")
    head_lines = head.decode("utf-8").split("\r\n")
    status = int(head_lines[0].split()[1])
    resp_headers = {}
    for line in head_lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()
    return status, resp_headers, resp_body


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("../../evil.exe", "evil.exe"),
        (r"C:\Windows\System32\calc.exe", "calc.exe"),
        ("", "sample.bin"),
        ("   ", "sample.bin"),
        ("bad\x00name?.exe", "badname_.exe"),
    ],
)
def test_sanitize_filename(raw, expected):
    assert sanitize_filename(raw) == expected


def test_index_is_served():
    status, headers, body = _call_handler("GET", "/")

    assert status == 200
    assert "text/html" in headers["content-type"]
    assert b"MalTrace" in body


@pytest.mark.parametrize("asset", ["/static/styles.css", "/static/app.js"])
def test_static_assets_are_served(asset):
    status, _, body = _call_handler("GET", asset)

    assert status == 200
    assert len(body) > 0


def test_static_path_traversal_is_blocked():
    status, _, _ = _call_handler("GET", "/static/../../pyproject.toml")

    assert status == 404


def test_config_endpoint_hides_actual_keys(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", SENTINEL_VT)
    monkeypatch.setenv("GEMINI_API_KEY", SENTINEL_GEMINI)

    status, _, body = _call_handler("GET", "/api/config")
    payload = json.loads(body.decode("utf-8"))

    assert status == 200
    assert payload["vt_configured"] is True
    assert payload["gemini_configured"] is True
    assert SENTINEL_VT not in body.decode("utf-8")
    assert SENTINEL_GEMINI not in body.decode("utf-8")


def test_analyze_endpoint_scans_pe_and_leaves_no_temp_files(tmp_path, monkeypatch):
    pe_bytes = build_pe(
        sections=[(".text", b"UPX! http://evil.example/a 10.0.0.5".ljust(512, b"\x00"))]
    )

    status, _, body = _call_handler(
        "POST",
        "/api/analyze?strings=1",
        body=pe_bytes,
        headers={"X-Filename": "../../dropped.exe"},
    )
    payload = json.loads(body.decode("utf-8"))

    assert status == 200
    assert payload["file"] == "dropped.exe"
    assert payload["size"] == len(pe_bytes)
    assert "PE32" in payload["type"]
    assert payload["hashes"]["sha256"]
    assert payload["pe"]["number_of_sections"] == 1
    assert "10.0.0.5" in payload["indicators"]["ips"]
    assert payload["yara"]["count"] >= 1
    assert payload["packing"]["is_pe"] is True
    assert "strings" in payload
    assert payload["strings_total"] >= 1


def test_analyze_endpoint_rejects_empty_body():
    status, _, body = _call_handler(
        "POST", "/api/analyze", body=b"", headers={"Content-Length": "0"}
    )

    assert status == 400
    assert "empty" in json.loads(body.decode("utf-8"))["error"].lower()


def test_analyze_endpoint_rejects_oversized_upload():
    status, _, _ = _call_handler(
        "POST",
        "/api/analyze",
        body=b"",
        headers={"Content-Length": str(MAX_UPLOAD_BYTES + 1)},
    )

    assert status == 413


def test_analyze_bytes_forwards_keys_without_leaking(monkeypatch):
    captured = {}

    class StubAnalyzer:
        def __init__(self, path, api_key="", yara_rules_dir_path=""):
            captured["vt_key"] = api_key

        def get_file_type(self):
            return "data"

        def get_file_size(self):
            return 4

        def get_file_hashes(self):
            return HASHES

        def extract_iocs(self):
            return {}

        def pe_analysis(self):
            return {"error": "Not a valid PE file"}

        def yara_analysis(self):
            return {"matched_rules": [], "count": 0, "errors": []}

        def packing_detection(self):
            return {"is_pe": False, "errors": []}

        def virus_total_analysis(self, sha256_hash=None):
            return {"status": "found", "malicious": 0, "total_engines": 10}

    class StubGemini:
        def __init__(self, api_key, model=None, fallback_models=None):
            captured["gemini_key"] = api_key

        def build_prompt(self, data):
            return "PROMPT"

        def analyze(self, prompt, try_multi_models=True):
            return AI_RESPONSE

    monkeypatch.setattr(web_server, "StaticAnalyzer", StubAnalyzer)
    monkeypatch.setattr(web_server, "GeminiClient", StubGemini)

    result = analyze_bytes(
        b"test",
        filename="sample.bin",
        options={"vt": True, "ai": True},
        vt_key=SENTINEL_VT,
        gemini_key=SENTINEL_GEMINI,
    )

    assert captured["vt_key"] == SENTINEL_VT
    assert captured["gemini_key"] == SENTINEL_GEMINI
    serialized = json.dumps(result)
    assert SENTINEL_VT not in serialized
    assert SENTINEL_GEMINI not in serialized


def test_report_html_endpoint_generates_escaped_report():
    import copy

    ai_payload = copy.deepcopy(AI_RESPONSE)
    ai_payload["assessment"]["ai_analysis"]["summary"] = "<img src=x onerror=alert(1)>"
    payload = json.dumps(
        {"ai": ai_payload, "filename": "../../<img src=x>.exe"}
    ).encode("utf-8")

    status, headers, body = _call_handler("POST", "/api/report/html", body=payload)
    html = body.decode("utf-8")

    assert status == 200
    assert "text/html" in headers["content-type"]
    assert 'filename="_img src=x_.exe-ai-report.html"' in headers["content-disposition"]
    assert "<img" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert HASHES["sha256"] in html


def test_create_server_binds_localhost():
    server = create_server(host="127.0.0.1", port=0)
    try:
        assert server.server_address[0] == "127.0.0.1"
        assert server.server_address[1] > 0
    finally:
        server.server_close()
