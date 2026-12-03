import json

from core import StaticAnalyzer

SENTINEL_KEY = "SENTINEL-vt-key-0123456789"


def test_static_analysis_without_api_key(pe_file):
    result = StaticAnalyzer(pe_file()).static_analysis()

    assert set(result) == {
        "file",
        "size",
        "type",
        "hashes",
        "indicators",
        "pe",
        "packing",
        "yara",
    }
    assert "vt" not in result
    assert result["yara"]["errors"] == []
    assert result["packing"]["is_pe"] is True
    assert result["size"] > 0
    assert result["type"]


def test_static_analysis_queries_vt_with_sha256(pe_file, monkeypatch):
    analyzer = StaticAnalyzer(pe_file(), api_key=SENTINEL_KEY)
    requested_hashes = []

    def fake_vt(sha256_hash=None):
        requested_hashes.append(sha256_hash)
        return {"status": "found"}

    monkeypatch.setattr(analyzer, "virus_total_analysis", fake_vt)

    result = analyzer.static_analysis()

    assert result["vt"] == {"status": "found"}
    assert requested_hashes == [result["hashes"]["sha256"]]


def test_static_analysis_skips_vt_without_key(pe_file):
    analyzer = StaticAnalyzer(pe_file(), api_key=None)

    assert "vt" not in analyzer.static_analysis()


def test_static_analysis_without_yara_rules(pe_file):
    result = StaticAnalyzer(pe_file(), yara_rules_dir_path="").static_analysis()

    assert "yara" not in result
    assert "packing" in result


def test_static_analysis_tolerates_non_pe(sample_file):
    result = StaticAnalyzer(sample_file(b"not a PE")).static_analysis()

    assert result["pe"] == {"error": "Not a valid PE file"}
    assert result["packing"]["is_pe"] is False
    assert result["hashes"]["sha256"]
    assert result["indicators"] == {}


def test_static_analysis_preserves_path_as_given(tmp_path, monkeypatch):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"MZ" + b"\x00" * 10)
    monkeypatch.chdir(tmp_path)

    result = StaticAnalyzer("sample.bin").static_analysis()

    assert result["file"] == "sample.bin"


def test_static_analysis_includes_vt_error_results(pe_file, monkeypatch):
    analyzer = StaticAnalyzer(pe_file(), api_key=SENTINEL_KEY)
    monkeypatch.setattr(
        analyzer,
        "virus_total_analysis",
        lambda sha256_hash=None: {"status": "error", "error": "boom"},
    )

    assert analyzer.static_analysis()["vt"] == {"status": "error", "error": "boom"}


def test_api_key_is_not_embedded_in_results(pe_file, monkeypatch):
    analyzer = StaticAnalyzer(pe_file(), api_key=SENTINEL_KEY)
    monkeypatch.setattr(
        analyzer,
        "virus_total_analysis",
        lambda sha256_hash=None: {"status": "error", "error": "boom"},
    )

    result = analyzer.static_analysis()

    assert SENTINEL_KEY not in json.dumps(result, default=str)


def test_static_analysis_surfaces_yara_errors_without_raising(pe_file, tmp_path):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "broken.yar").write_text("rule Broken { condition: }", encoding="utf-8")

    result = StaticAnalyzer(pe_file(), yara_rules_dir_path=rules_dir).static_analysis()

    assert result["yara"]["errors"]
    assert result["yara"]["count"] == 0
    assert "packing" in result
    assert "pe" in result


def test_static_analysis_survives_vt_network_errors(pe_file, monkeypatch):
    import core.analyzer as analyzer_module

    class FailingClient:
        def __init__(self, api_key):
            self.client = None

        def check_connectivity(self):
            return True

        def check_api_key(self):
            raise ConnectionError("network down")

        def close(self):
            pass

    monkeypatch.setattr(analyzer_module, "VirusTotalClient", FailingClient)
    analyzer = StaticAnalyzer(pe_file(), api_key=SENTINEL_KEY)

    result = analyzer.static_analysis()

    assert result["vt"]["status"] == "error"
    assert "network down" in result["vt"]["error"]
