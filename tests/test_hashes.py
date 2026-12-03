import hashlib

import pytest

from core import StaticAnalyzer

HELLO_WORLD_DIGESTS = {
    "md5": "5eb63bbbe01eeed093cb22bb8f5acdc3",
    "sha1": "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed",
    "sha256": "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
}

EMPTY_FILE_DIGESTS = {
    "md5": "d41d8cd98f00b204e9800998ecf8427e",
    "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}


def test_hashes_of_known_content(sample_file):
    analyzer = StaticAnalyzer(sample_file(b"hello world", name="hello.txt"))

    assert analyzer.get_file_hashes() == HELLO_WORLD_DIGESTS


def test_hashes_of_empty_file(sample_file):
    analyzer = StaticAnalyzer(sample_file(b"", name="empty.bin"))

    assert analyzer.get_file_hashes() == EMPTY_FILE_DIGESTS


@pytest.mark.parametrize("size", [1, 8191, 8192, 8193, 16384, 16385])
def test_hashes_across_chunk_boundaries(sample_file, size):
    data = bytes((index * 37 + 11) % 256 for index in range(size))
    analyzer = StaticAnalyzer(sample_file(data, name=f"chunk-{size}.bin"))

    assert analyzer.get_file_hashes() == {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def test_hashes_of_all_byte_values(sample_file):
    data = bytes(range(256)) * 64
    analyzer = StaticAnalyzer(sample_file(data, name="bytes.bin"))

    assert analyzer.get_file_hashes()["sha256"] == hashlib.sha256(data).hexdigest()


def test_hashes_use_lowercase_hex(sample_file):
    digests = StaticAnalyzer(sample_file(b"\x00\x01\x02", name="bin.bin")).get_file_hashes()

    for digest in digests.values():
        assert digest == digest.lower()
        assert set(digest) <= set("0123456789abcdef")


def test_hashes_after_file_removal_raise(tmp_path):
    path = tmp_path / "gone.bin"
    path.write_bytes(b"temporary")
    analyzer = StaticAnalyzer(path)
    path.unlink()

    with pytest.raises(FileNotFoundError):
        analyzer.get_file_hashes()


def test_unicode_and_spaced_filename(tmp_path):
    path = tmp_path / "sämple with spaces.bin"
    path.write_bytes(b"binary\x00content")

    assert StaticAnalyzer(path).get_file_hashes()["sha256"] == hashlib.sha256(
        b"binary\x00content"
    ).hexdigest()


def test_file_size(sample_file):
    analyzer = StaticAnalyzer(sample_file(b"x" * 1234, name="sized.bin"))

    assert analyzer.get_file_size() == 1234


def test_missing_file_raises():
    with pytest.raises(FileNotFoundError, match="File not found"):
        StaticAnalyzer("does-not-exist.bin")


def test_directory_path_raises(tmp_path):
    with pytest.raises(FileNotFoundError, match="File not found"):
        StaticAnalyzer(tmp_path)
