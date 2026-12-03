import json
from types import SimpleNamespace

import pytest
import requests
import vt

import core.analyzer as analyzer_module
import core.vt_client as vt_client_module
from core import StaticAnalyzer
from core.vt_client import VirusTotalClient

SHA256 = "a" * 64
SENTINEL_KEY = "SENTINEL-vt-key-0123456789"


class _StubApi:
    def __init__(self, owner):
        self._owner = owner

    def get_object(self, path):
        self._owner.requested_path = path
        if self._owner.error is not None:
            raise self._owner.error
        return SimpleNamespace(last_analysis_stats=self._owner.stats)

    def close(self):
        self._owner.closed += 1


class StubVirusTotalClient:
    connectivity = True
    api_key_valid = True
    stats = None
    error = None
    instances = []

    def __init__(self, api_key):
        self.api_key = api_key
        self.closed = 0
        self.requested_path = None
        self.client = _StubApi(self)
        StubVirusTotalClient.instances.append(self)

    def check_connectivity(self):
        return StubVirusTotalClient.connectivity

    def check_api_key(self):
        return StubVirusTotalClient.api_key_valid


@pytest.fixture
def vt_stub(monkeypatch):
    StubVirusTotalClient.connectivity = True
    StubVirusTotalClient.api_key_valid = True
    StubVirusTotalClient.stats = {
        "malicious": 1,
        "suspicious": 2,
        "undetected": 70,
        "harmless": 4,
    }
    StubVirusTotalClient.error = None
    StubVirusTotalClient.instances = []
    monkeypatch.setattr(analyzer_module, "VirusTotalClient", StubVirusTotalClient)
    return StubVirusTotalClient


def run_vt_analysis(sample_file, sha256_hash=SHA256):
    analyzer = StaticAnalyzer(sample_file(b"sample-data"), api_key=SENTINEL_KEY)
    return analyzer.virus_total_analysis(sha256_hash)


def test_connectivity_failure_returns_error(vt_stub, sample_file):
    vt_stub.connectivity = False

    assert run_vt_analysis(sample_file) == {
        "status": "error",
        "error": "Cannot connect to VirusTotal API.",
    }


def test_invalid_api_key_returns_error(vt_stub, sample_file):
    vt_stub.api_key_valid = False

    assert run_vt_analysis(sample_file) == {
        "status": "error",
        "error": "Invalid VirusTotal API key.",
    }


def test_client_is_closed_on_connectivity_failure(vt_stub, sample_file):
    vt_stub.connectivity = False

    run_vt_analysis(sample_file)

    assert vt_stub.instances[0].closed == 1


def test_client_is_closed_on_invalid_api_key(vt_stub, sample_file):
    vt_stub.api_key_valid = False

    run_vt_analysis(sample_file)

    assert vt_stub.instances[0].closed == 1


def test_found_result_is_normalised(vt_stub, sample_file):
    result = run_vt_analysis(sample_file)

    assert result == {
        "status": "found",
        "malicious": 1,
        "suspicious": 2,
        "undetected": 70,
        "harmless": 4,
        "total_engines": 77,
        "permalink": f"https://virustotal.com/gui/file/{SHA256}",
    }
    assert vt_stub.instances[0].requested_path == f"/files/{SHA256}"
    assert vt_stub.instances[0].closed == 1


def test_missing_stat_keys_default_to_zero(vt_stub, sample_file):
    vt_stub.stats = {"malicious": 2, "undetected": 1}

    result = run_vt_analysis(sample_file)

    assert result["suspicious"] == 0
    assert result["harmless"] == 0
    assert result["total_engines"] == 3


def test_empty_stats_default_to_zero(vt_stub, sample_file):
    vt_stub.stats = {}

    result = run_vt_analysis(sample_file)

    assert result["total_engines"] == 0
    assert result["malicious"] == 0


def test_missing_stats_field_is_reported_as_error(vt_stub, sample_file):
    vt_stub.stats = None

    result = run_vt_analysis(sample_file)

    assert result["status"] == "error"


def test_not_found_api_error(vt_stub, sample_file):
    vt_stub.error = vt.error.APIError("NotFound", "File not found")

    assert run_vt_analysis(sample_file) == {
        "status": "not_found",
        "error": "File not found in VirusTotal database.",
    }


def test_lowercase_not_found_message_is_recognised(vt_stub, sample_file):
    vt_stub.error = vt.error.APIError("BadRequest", "resource not found")

    assert run_vt_analysis(sample_file)["status"] == "not_found"


def test_other_api_errors_are_returned(vt_stub, sample_file):
    vt_stub.error = vt.error.APIError("Forbidden", "not allowed")

    result = run_vt_analysis(sample_file)

    assert result["status"] == "error"
    assert result["error"].startswith("VirusTotal Error ")
    assert "Forbidden" in result["error"]


def test_unexpected_exceptions_are_captured(vt_stub, sample_file):
    vt_stub.error = RuntimeError("boom")

    assert run_vt_analysis(sample_file) == {"status": "error", "error": "boom"}
    assert vt_stub.instances[0].closed == 1


def test_missing_hash_is_rejected(vt_stub, sample_file):
    result = run_vt_analysis(sample_file, sha256_hash=None)

    assert result["status"] == "error"
    assert vt_stub.instances == []


def test_api_key_is_never_returned(vt_stub, sample_file):
    assert SENTINEL_KEY not in json.dumps(run_vt_analysis(sample_file))

    vt_stub.error = RuntimeError("quota exceeded")
    assert SENTINEL_KEY not in json.dumps(run_vt_analysis(sample_file))


@pytest.fixture
def vt_module(monkeypatch):
    state = SimpleNamespace(
        api_key=None, path=None, error=None, response=None, closed=False
    )

    class FakeVtClient:
        def __init__(self, api_key):
            state.api_key = api_key

        def get_object(self, path):
            state.path = path
            if state.error is not None:
                raise state.error
            return state.response

        def close(self):
            state.closed = True

    monkeypatch.setattr(vt_client_module.vt, "Client", FakeVtClient)
    return state


def test_client_forwards_api_key(vt_module):
    client = VirusTotalClient(SENTINEL_KEY)

    assert vt_module.api_key == SENTINEL_KEY
    assert client.api_key == SENTINEL_KEY


def test_check_connectivity_success(vt_module, monkeypatch):
    calls = []

    def fake_get(url, headers=None, timeout=None):
        calls.append(SimpleNamespace(url=url, headers=headers, timeout=timeout))
        return SimpleNamespace(status_code=200)

    monkeypatch.setattr(vt_client_module.requests, "get", fake_get)

    assert VirusTotalClient(SENTINEL_KEY).check_connectivity() is True
    assert len(calls) == 1
    assert calls[0].url == "https://www.virustotal.com/api/v3/ip_addresses/1.1.1.1"
    assert calls[0].headers == {"x-apikey": SENTINEL_KEY}
    assert calls[0].timeout == 10


def test_check_connectivity_rejects_error_status(vt_module, monkeypatch):
    monkeypatch.setattr(
        vt_client_module.requests,
        "get",
        lambda *args, **kwargs: SimpleNamespace(status_code=401),
    )

    assert VirusTotalClient(SENTINEL_KEY).check_connectivity() is False


def test_check_connectivity_swallows_request_errors(vt_module, monkeypatch):
    def raise_timeout(*args, **kwargs):
        raise requests.Timeout("slow")

    monkeypatch.setattr(vt_client_module.requests, "get", raise_timeout)

    assert VirusTotalClient(SENTINEL_KEY).check_connectivity() is False


def test_check_api_key_success(vt_module):
    vt_module.response = SimpleNamespace(id="me")

    assert VirusTotalClient(SENTINEL_KEY).check_api_key() is True
    assert vt_module.path == "/me"


def test_check_api_key_rejects_api_error(vt_module):
    vt_module.error = vt.error.APIError("Forbidden", "wrong key")

    assert VirusTotalClient(SENTINEL_KEY).check_api_key() is False


def test_check_api_key_handles_connection_errors(vt_module):
    vt_module.error = ConnectionError("network down")

    assert VirusTotalClient(SENTINEL_KEY).check_api_key() is False
