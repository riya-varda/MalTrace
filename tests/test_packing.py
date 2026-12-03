import pytest

from core import StaticAnalyzer
from core import analyzer as analyzer_module

HIGH_ENTROPY_DATA = bytes(range(256)) * 2


class FakeSection:
    def __init__(self, entropy, name: bytes = b".text\x00\x00\x00"):
        self.Name = name
        self._entropy = entropy

    def get_entropy(self):
        if isinstance(self._entropy, Exception):
            raise self._entropy
        return self._entropy


class FakePE:
    def __init__(self, sections=None):
        self.sections = sections or []

    def get_overlay(self):
        return None


class FakeOptionalHeader:
    AddressOfEntryPoint = 0x1000
    ImageBase = 0x400000


class FakeFileHeader:
    Machine = 0x14C
    TimeDateStamp = 0


class FakeImportEntry:
    def __init__(self, dll: bytes):
        self.dll = dll
        self.imports = []


class FakePEWithImport(FakePE):
    OPTIONAL_HEADER = FakeOptionalHeader()
    FILE_HEADER = FakeFileHeader()
    DIRECTORY_ENTRY_IMPORT = [FakeImportEntry(b"\xff\xfe\x00")]


def install_fake_pe(monkeypatch, sections):
    monkeypatch.setattr(
        analyzer_module.pefile, "PE", lambda *args, **kwargs: FakePE(sections)
    )


def test_pe_analysis_of_generated_pe(pe_file):
    result = StaticAnalyzer(pe_file()).pe_analysis()

    assert result["entry_point"] == "0x1000"
    assert result["image_base"] == "0x400000"
    assert result["machine"] == "0x14c"
    assert result["number_of_sections"] == 1
    assert result["timestamp"] == 0
    assert result["sections"] == [
        {
            "name": ".text",
            "virtual_address": "0x1000",
            "virtual_size": "0x200",
            "raw_size": "0x200",
            "entropy": 8.0,
        }
    ]
    assert result["imports"] == []
    assert result["exports"] == []
    assert result["resources"] == []
    assert result["overlay_size"] == 0


def test_pe_analysis_reports_overlay(pe_file):
    result = StaticAnalyzer(pe_file(overlay=b"\xaa" * 64)).pe_analysis()

    assert result["overlay_size"] == 64


@pytest.mark.integration
def test_generated_pe_is_identified_as_pe32(pe_file):
    assert "PE32" in StaticAnalyzer(pe_file()).get_file_type()


@pytest.mark.parametrize("content", [b"plain text, not a PE", b""])
def test_pe_analysis_rejects_non_pe_files(sample_file, content):
    result = StaticAnalyzer(sample_file(content)).pe_analysis()

    assert result == {"error": "Not a valid PE file"}


def test_packing_detection_low_entropy_pe(pe_file):
    result = StaticAnalyzer(pe_file(sections=[(".text", b"\x00" * 512)])).packing_detection()

    assert result["is_pe"] is True
    assert result["score"] == 0.0
    assert result["level"] == "Low"
    assert result["total_sections"] == 1
    assert result["high_entropy_sections"] == []
    assert result["yara_matched"] == []
    assert result["errors"] == []


def test_packing_detection_single_high_entropy_section(pe_file):
    result = StaticAnalyzer(
        pe_file(sections=[(".text", HIGH_ENTROPY_DATA)])
    ).packing_detection()

    assert result["score"] == 30.0
    assert result["level"] == "Low"
    assert result["high_entropy_sections"] == [{"name": ".text", "entropy": 8.0}]


def test_packing_detection_two_high_entropy_sections(pe_file):
    result = StaticAnalyzer(
        pe_file(
            sections=[(".text", HIGH_ENTROPY_DATA), (".data", HIGH_ENTROPY_DATA)]
        )
    ).packing_detection()

    assert result["score"] == 40.0
    assert result["level"] == "Medium"
    assert result["total_sections"] == 2
    assert len(result["high_entropy_sections"]) == 2


def test_packing_detection_counts_packed_yara_rule(pe_file):
    result = StaticAnalyzer(
        pe_file(sections=[(".text", b"UPX!" + HIGH_ENTROPY_DATA[4:])])
    ).packing_detection()

    assert result["score"] == 60.0
    assert result["level"] == "High"
    assert [match["rule"] for match in result["yara_matched"]] == [
        "Possible_Packed_Executable"
    ]
    assert result["yara_matched"][0]["meta"]["severity"] == "Medium"


def test_packing_detection_non_pe_shape(sample_file):
    result = StaticAnalyzer(sample_file(b"not a PE")).packing_detection()

    assert result == {"is_pe": False, "errors": [{"error": "Not a valid PE file"}]}


@pytest.mark.parametrize(
    ("entropies", "score", "level"),
    [
        ([6.9, 6.9, 6.9], 0.0, "Low"),
        ([7.0], 0.0, "Low"),
        ([7.01], 20.0, "Low"),
        ([7.6], 30.0, "Low"),
        ([7.6, 7.2], 40.0, "Medium"),
    ],
)
def test_entropy_scoring_thresholds(monkeypatch, sample_file, entropies, score, level):
    install_fake_pe(monkeypatch, [FakeSection(value) for value in entropies])

    result = StaticAnalyzer(sample_file(b"benign")).packing_detection()

    assert result["score"] == score
    assert result["level"] == level


def test_entropy_errors_are_reported(monkeypatch, sample_file):
    install_fake_pe(monkeypatch, [FakeSection(ValueError("entropy failed"))])

    result = StaticAnalyzer(sample_file(b"benign")).packing_detection()

    assert result["is_pe"] is True
    assert result["errors"] == [{"error": "entropy failed"}]


def test_packing_detection_uses_custom_rule_directory(tmp_path, pe_file):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "packed_pe.yar").write_text(
        'rule Custom_Pack { strings: $marker = "CUSTOM_PACK_MARKER" condition: $marker }',
        encoding="utf-8",
    )
    path = pe_file(sections=[(".data", b"CUSTOM_PACK_MARKER".ljust(512, b"\x00"))])

    result = StaticAnalyzer(path, yara_rules_dir_path=rules_dir).packing_detection()

    assert result["yara_matched"]
    assert result["yara_matched"][0]["rule"] == "Custom_Pack"


def test_packing_detection_can_reach_critical(pe_file):
    path = pe_file(
        sections=[
            (".text", b"UPX!" + HIGH_ENTROPY_DATA[4:]),
            (".data", HIGH_ENTROPY_DATA),
            (".rsrc", HIGH_ENTROPY_DATA),
        ]
    )

    result = StaticAnalyzer(path).packing_detection()

    assert result["score"] == 70.0
    assert result["level"] == "Critical"


def test_pe_analysis_survives_undecodable_import_names(monkeypatch, sample_file):
    path = sample_file(b"MZ", name="fake.exe")
    monkeypatch.setattr(
        analyzer_module.pefile, "PE", lambda *args, **kwargs: FakePEWithImport()
    )

    result = StaticAnalyzer(path).pe_analysis()

    assert "error" not in result
    assert result["imports"] == [{"dll": "", "functions": []}]
