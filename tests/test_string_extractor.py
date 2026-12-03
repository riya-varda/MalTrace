import pytest

from core import StaticAnalyzer
from core.string_extractor import StringExtractor


def test_ascii_strings_respect_default_min_length(sample_file):
    path = sample_file(b"AAA\x00BBBB\x00CCCCCCCCCC")

    assert set(StringExtractor(path).extract_file_strings()) == {"BBBB", "CCCCCCCCCC"}


def test_min_length_is_configurable(sample_file):
    path = sample_file(b"AAA\x00BBBB\x00CCCCCCCCCC")

    assert set(StringExtractor(path, min_length=8).extract_file_strings()) == {
        "CCCCCCCCCC"
    }


def test_utf16le_strings_are_decoded(sample_file):
    text = "http://evil.example/payload"
    path = sample_file(text.encode("utf-16-le"))

    assert text in StringExtractor(path).extract_file_strings()


def test_duplicate_strings_are_collapsed(sample_file):
    path = sample_file(b"REPEAT\x00REPEAT\x00REPEAT\x00")

    strings = StringExtractor(path).extract_file_strings()

    assert strings.count("REPEAT") == 1


def test_binary_noise_yields_no_strings(sample_file):
    path = sample_file(bytes(range(0x20)) * 10)

    assert StringExtractor(path).extract_file_strings() == []


def test_empty_file_yields_no_strings_and_no_iocs(sample_file):
    extractor = StringExtractor(sample_file(b""))

    assert extractor.extract_file_strings() == []
    assert extractor.extract_target_patterns() == {}


def test_pathlib_path_is_accepted(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"HELLO")

    assert StringExtractor(path).extract_file_strings() == ["HELLO"]


IOC_SAMPLE = "\n".join(
    [
        "http://malicious.example/gate.php",
        "https://c2.example:8443/beacon",
        "192.168.56.101",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SYSTEM\CurrentControlSet\Services",
        r"C:\Users\Public\dropper.exe",
        "analyst@example.com",
        "powershell -enc SQBFAFgA",
    ]
).encode("ascii")

EXPECTED_IOCS = {
    "ips": ["192.168.56.101"],
    "urls": [
        "http://malicious.example/gate.php",
        "https://c2.example:8443/beacon",
    ],
    "registry_keys": [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SYSTEM\CurrentControlSet\Services",
    ],
    "file_paths": [r"C:\Users\Public\dropper.exe"],
    "powershell_commands": ["powershell -enc SQBFAFgA"],
    "emails": ["analyst@example.com"],
}


def test_all_ioc_categories_are_extracted(sample_file):
    path = sample_file(IOC_SAMPLE)

    assert StringExtractor(path).extract_target_patterns() == EXPECTED_IOCS


def test_iocs_are_deduplicated_and_sorted(sample_file):
    path = sample_file(
        b"http://b.example/x\x00http://a.example/y\x00http://a.example/y"
    )

    result = StringExtractor(path).extract_target_patterns()

    assert result["urls"] == ["http://a.example/y", "http://b.example/x"]


def test_clean_text_yields_no_categories(sample_file):
    path = sample_file(b"just some ordinary text without indicators")

    assert StringExtractor(path).extract_target_patterns() == {}


def test_iocs_are_extracted_from_utf16le_strings(sample_file):
    url = "https://evil.example/beacon"
    path = sample_file(url.encode("utf-16-le"))

    assert StringExtractor(path).extract_target_patterns()["urls"] == [url]


def test_registry_keys_are_case_insensitive(sample_file):
    path = sample_file(b"hkcu\\software\\test")

    assert StringExtractor(path).extract_target_patterns()["registry_keys"] == [
        "hkcu\\software\\test"
    ]


def test_analyzer_extract_iocs(sample_file):
    path = sample_file(b"http://evil.example/x")

    assert StaticAnalyzer(path).extract_iocs()["urls"] == ["http://evil.example/x"]


def test_analyzer_extract_all_strings(sample_file):
    path = sample_file(b"\x00MALWARE_STRING\x00")

    assert "MALWARE_STRING" in StaticAnalyzer(path).extract_all_strings()


def test_invalid_ip_octets_are_rejected(sample_file):
    path = sample_file(b"target 999.999.999.999 reached")

    assert "ips" not in StringExtractor(path).extract_target_patterns()


def test_url_query_without_path_is_preserved(sample_file):
    path = sample_file(b"http://example.com?q=1")

    assert StringExtractor(path).extract_target_patterns()["urls"] == [
        "http://example.com?q=1"
    ]


def test_trailing_punctuation_is_not_part_of_url(sample_file):
    path = sample_file(b"See http://example.com/path, then continue")

    assert StringExtractor(path).extract_target_patterns()["urls"] == [
        "http://example.com/path"
    ]


def test_powershell_executable_is_detected(sample_file):
    path = sample_file(b"powershell.exe -enc SQBFAFgA")

    assert StringExtractor(path).extract_target_patterns().get("powershell_commands")


def test_non_integer_min_length_is_rejected(sample_file):
    with pytest.raises((TypeError, ValueError)):
        StringExtractor(sample_file(b"data"), min_length="4}|.*")


def test_bool_min_length_is_rejected(sample_file):
    with pytest.raises(TypeError):
        StringExtractor(sample_file(b"data"), min_length=True)


def test_zero_min_length_is_rejected(sample_file):
    with pytest.raises(ValueError):
        StringExtractor(sample_file(b"data"), min_length=0)
