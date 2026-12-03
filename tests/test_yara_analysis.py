from pathlib import Path

import yara

import core as core_package
from core import StaticAnalyzer

PACKAGED_RULES_DIR = Path(core_package.__file__).resolve().parent / "rules"

MATCH_RULE = """
rule Test_Match : test_tag {
    meta:
        description = "unit test rule"
        severity = "High"
    strings:
        $marker = "MALWARE_TEST" ascii
    condition:
        $marker
}
"""


def make_rules_dir(tmp_path, rules):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    for name, content in rules.items():
        (rules_dir / name).write_text(content, encoding="utf-8")
    return rules_dir


def test_match_structure_and_summary(tmp_path, sample_file):
    rules_dir = make_rules_dir(tmp_path, {"match.yar": MATCH_RULE})
    path = sample_file(b"prefix MALWARE_TEST suffix MALWARE_TEST")

    result = StaticAnalyzer(path, yara_rules_dir_path=rules_dir).yara_analysis()

    assert result["count"] == 1
    assert result["errors"] == []
    match = result["matched_rules"][0]
    assert match["rule"] == "Test_Match"
    assert match["tags"] == ["test_tag"]
    assert match["namespace"] == "default"
    assert match["meta"]["description"] == "unit test rule"
    assert match["meta"]["severity"] == "High"
    assert match["matched_strings"] == ["MALWARE_TEST", "MALWARE_TEST"]
    assert match["matched_strings_summary"] == [{"string": "MALWARE_TEST", "count": 2}]


def test_no_match_returns_empty_result(tmp_path, sample_file):
    rules_dir = make_rules_dir(tmp_path, {"match.yar": MATCH_RULE})

    result = StaticAnalyzer(
        sample_file(b"nothing interesting"), yara_rules_dir_path=rules_dir
    ).yara_analysis()

    assert result == {"matched_rules": [], "count": 0, "errors": []}


def test_wide_string_matches_utf16le_sample(tmp_path, sample_file):
    rules_dir = make_rules_dir(
        tmp_path,
        {
            "wide.yar": 'rule Wide_Match { strings: $w = "WIDE_MARKER" wide condition: $w }'
        },
    )
    path = sample_file("x WIDE_MARKER y".encode("utf-16-le"))

    result = StaticAnalyzer(path, yara_rules_dir_path=rules_dir).yara_analysis()

    assert result["count"] == 1
    assert result["matched_rules"][0]["rule"] == "Wide_Match"


def test_syntax_error_does_not_block_other_rules(tmp_path, sample_file):
    rules_dir = make_rules_dir(
        tmp_path,
        {
            "broken.yar": 'rule Broken { strings: $a = "x" condition: }',
            "good.yar": MATCH_RULE,
        },
    )
    path = sample_file(b"MALWARE_TEST")

    result = StaticAnalyzer(path, yara_rules_dir_path=rules_dir).yara_analysis()

    assert result["count"] == 1
    assert len(result["errors"]) == 1
    assert result["errors"][0].startswith("Syntax error in ")
    assert "broken.yar" in result["errors"][0]


def test_unreadable_rule_file_is_reported(tmp_path, sample_file):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "binary.yar").write_bytes(b"\xff\xfe\x00garbage")

    result = StaticAnalyzer(
        sample_file(b"data"), yara_rules_dir_path=rules_dir
    ).yara_analysis()

    assert result["count"] == 0
    assert len(result["errors"]) == 1
    assert "binary.yar" in result["errors"][0]


def test_empty_rules_directory_yields_empty_result(tmp_path, sample_file):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()

    result = StaticAnalyzer(
        sample_file(b"data"), yara_rules_dir_path=rules_dir
    ).yara_analysis()

    assert result == {"matched_rules": [], "count": 0, "errors": []}


def test_rules_path_that_is_a_file_yields_empty_result(tmp_path, sample_file):
    rules_path = tmp_path / "rules.yar"
    rules_path.write_text(MATCH_RULE, encoding="utf-8")

    result = StaticAnalyzer(
        sample_file(b"MALWARE_TEST"), yara_rules_dir_path=rules_path
    ).yara_analysis()

    assert result == {"matched_rules": [], "count": 0, "errors": []}


def test_directory_named_like_a_rule_is_reported(tmp_path, sample_file):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "nested.yar").mkdir()

    result = StaticAnalyzer(
        sample_file(b"data"), yara_rules_dir_path=rules_dir
    ).yara_analysis()

    assert result["count"] == 0
    assert len(result["errors"]) == 1
    assert "nested.yar" in result["errors"][0]


def test_missing_rules_directory_is_reported(tmp_path, sample_file):
    result = StaticAnalyzer(
        sample_file(b"data"), yara_rules_dir_path=tmp_path / "missing"
    ).yara_analysis()

    assert result["errors"] or "error" in result


def test_default_rules_directory_is_the_packaged_one(sample_file):
    analyzer = StaticAnalyzer(sample_file(b"clean"))

    assert Path(analyzer.yara_rules_dir_path).resolve() == PACKAGED_RULES_DIR


def test_packaged_rules_compile_and_run_cleanly(sample_file):
    rule_files = sorted(PACKAGED_RULES_DIR.glob("*.yar"))
    assert len(rule_files) == 7

    for rule_file in rule_files:
        yara.compile(filepath=str(rule_file))

    result = StaticAnalyzer(sample_file(b"clean sample")).yara_analysis()

    assert result["errors"] == []
    assert result["count"] == 0
