import copy
import os

import pytest

from ai import AIInputBuilder

ANALYSIS_RESULTS = {
    "file": "samples/suspicious.exe",
    "size": 4096,
    "hashes": {
        "md5": "1" * 32,
        "sha1": "2" * 40,
        "sha256": "3" * 64,
    },
    "vt": {
        "status": "found",
        "malicious": 2,
        "suspicious": 1,
        "undetected": 60,
        "harmless": 4,
        "total_engines": 67,
    },
    "pe": {
        "entry_point": "0x1000",
        "image_base": "0x400000",
        "machine": "0x14c",
        "number_of_sections": 1,
        "timestamp": 0,
        "sections": [{"name": ".text", "entropy": 6.5}],
        "imports": [{"dll": "KERNEL32.dll", "functions": ["CreateFileW"]}],
        "exports": [],
        "resources": [],
        "overlay_size": 0,
    },
    "yara": {
        "count": 1,
        "matched_rules": [
            {
                "rule": "Test_Rule",
                "tags": ["test"],
                "meta": {"severity": "High", "description": "desc"},
                "namespace": "default",
                "matched_strings": ["MARKER"],
                "matched_strings_summary": [{"string": "MARKER", "count": 2}],
            }
        ],
        "errors": [],
    },
    "indicators": {"urls": ["http://evil.example/x"]},
    "packing": {
        "is_pe": True,
        "score": 40.0,
        "level": "Medium",
        "total_sections": 1,
        "high_entropy_sections": [{"name": ".text", "entropy": 8.0}],
        "yara_matched": [],
    },
}

EXPECTED_INPUT = {
    "file": {
        "name": "suspicious.exe",
        "size": 4096,
        "hashes": {
            "md5": "1" * 32,
            "sha1": "2" * 40,
            "sha256": "3" * 64,
        },
    },
    "virus_total": {
        "status": "found",
        "detection_status": "malicious",
        "detections": {
            "malicious": 2,
            "suspicious": 1,
            "undetected": 60,
            "harmless": 4,
            "total_engines": 67,
        },
    },
    "pe": {
        "entry_point": "0x1000",
        "image_base": "0x400000",
        "machine": "0x14c",
        "number_of_sections": 1,
        "timestamp": 0,
        "sections": [{"name": ".text", "entropy": 6.5}],
        "imports": [{"dll": "KERNEL32.dll", "functions": ["CreateFileW"]}],
        "exports": [],
        "resources": [],
        "overlay_size": 0,
    },
    "yara": {
        "count": 1,
        "matched_rules": [
            {
                "rule": "Test_Rule",
                "severity": "High",
                "description": "desc",
                "tags": ["test"],
                "namespace": "default",
                "matched_strings": [{"string": "MARKER", "count": 2}],
            }
        ],
    },
    "iocs": {"urls": ["http://evil.example/x"]},
    "packing": {
        "is_pe": True,
        "score": 40.0,
        "level": "Medium",
        "total_sections": 1,
        "high_entropy_sections": [{"name": ".text", "entropy": 8.0}],
        "yara_matched": [],
    },
}


def test_full_pipeline_snapshot():
    assert AIInputBuilder(ANALYSIS_RESULTS).build_input() == EXPECTED_INPUT


def test_empty_results_defaults():
    assert AIInputBuilder({}).build_input() == {
        "file": {
            "name": "",
            "size": 0,
            "hashes": {"md5": "", "sha1": "", "sha256": ""},
        },
        "virus_total": {"vt": None},
        "pe": {"pe": None},
        "yara": {"yara": None},
        "iocs": {},
        "packing": {"packing": None},
    }


@pytest.mark.parametrize(
    ("vt", "expected_status"),
    [
        ({"status": "found", "malicious": 1, "suspicious": 0}, "malicious"),
        ({"status": "found", "malicious": 0, "suspicious": 3}, "suspicious"),
        ({"status": "found", "malicious": 0, "suspicious": 0}, "undetected"),
        ({"status": "found"}, "undetected"),
    ],
)
def test_virus_total_detection_status(vt, expected_status):
    result = AIInputBuilder({"vt": vt}).build_input()

    assert result["virus_total"]["status"] == "found"
    assert result["virus_total"]["detection_status"] == expected_status


def test_virus_total_error_status_passthrough():
    result = AIInputBuilder(
        {"vt": {"status": "error", "error": "quota exceeded"}}
    ).build_input()

    assert result["virus_total"] == {"status": "error", "error": "quota exceeded"}


def test_virus_total_error_without_message_uses_default():
    result = AIInputBuilder({"vt": {"status": "not_found"}}).build_input()

    assert result["virus_total"] == {"status": "not_found", "error": "N/A"}


def test_pe_error_passthrough():
    result = AIInputBuilder({"pe": {"error": "Not a valid PE file"}}).build_input()

    assert result["pe"] == {"error": "Not a valid PE file"}


def test_pe_partial_data_uses_defaults():
    result = AIInputBuilder({"pe": {"entry_point": "0x1000"}}).build_input()

    assert result["pe"] == {
        "entry_point": "0x1000",
        "image_base": None,
        "machine": None,
        "number_of_sections": None,
        "timestamp": None,
        "sections": [],
        "imports": [],
        "exports": [],
        "resources": [],
        "overlay_size": 0,
    }


@pytest.mark.parametrize("pe", [None, {}])
def test_pe_absent(pe):
    assert AIInputBuilder({"pe": pe}).build_input()["pe"] == {"pe": None}


def test_yara_mapping():
    result = AIInputBuilder({"yara": ANALYSIS_RESULTS["yara"]}).build_input()

    assert result["yara"] == EXPECTED_INPUT["yara"]


def test_yara_rule_without_meta_is_mapped():
    yara = {
        "count": 1,
        "matched_rules": [
            {
                "rule": "Bare_Rule",
                "tags": [],
                "namespace": "default",
            }
        ],
    }

    result = AIInputBuilder({"yara": yara}).build_input()

    assert result["yara"]["matched_rules"] == [
        {
            "rule": "Bare_Rule",
            "severity": None,
            "description": None,
            "tags": [],
            "namespace": "default",
            "matched_strings": [],
        }
    ]


@pytest.mark.parametrize("yara", [None, {}])
def test_yara_absent(yara):
    assert AIInputBuilder({"yara": yara}).build_input()["yara"] == {"yara": None}


def test_packing_defaults_for_non_pe_levels():
    result = AIInputBuilder(
        {"packing": {"is_pe": False, "errors": [{"error": "Not a valid PE file"}]}}
    ).build_input()

    assert result["packing"] == {
        "is_pe": False,
        "score": 0,
        "level": None,
        "total_sections": 0,
        "high_entropy_sections": [],
        "yara_matched": [],
    }


@pytest.mark.parametrize("packing", [None, {}])
def test_packing_absent(packing):
    assert AIInputBuilder({"packing": packing}).build_input()["packing"] == {
        "packing": None
    }


def test_posix_path_is_reduced_to_basename():
    result = AIInputBuilder({"file": "samples/evil.exe"}).build_input()

    assert result["file"]["name"] == "evil.exe"


@pytest.mark.skipif(os.name != "nt", reason="Windows path semantics")
def test_windows_path_is_reduced_to_basename():
    result = AIInputBuilder({"file": r"C:\samples\evil.exe"}).build_input()

    assert result["file"]["name"] == "evil.exe"


def test_file_absent():
    result = AIInputBuilder({"file": None}).build_input()

    assert result["file"]["name"] == ""
    assert result["file"]["size"] == 0
    assert result["file"]["hashes"] == {"md5": "", "sha1": "", "sha256": ""}


def test_input_is_not_mutated():
    results = copy.deepcopy(ANALYSIS_RESULTS)
    snapshot = copy.deepcopy(results)

    AIInputBuilder(results).build_input()

    assert results == snapshot


def test_iocs_are_passed_verbatim():
    result = AIInputBuilder({"indicators": {"ips": ["10.0.0.1"]}}).build_input()

    assert result["iocs"] == {"ips": ["10.0.0.1"]}
