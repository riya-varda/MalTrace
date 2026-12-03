import hashlib
from pathlib import Path

import core.analyzer as analyzer_module
import core.string_extractor as string_extractor_module
from core import StaticAnalyzer
from core.string_extractor import StringExtractor


class RecordingFile:
    def __init__(self, data: bytes = b""):
        self._data = data
        self._offset = 0
        self.sizes = []

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def read(self, size=-1):
        self.sizes.append(size)
        if size is None or size < 0:
            chunk = self._data[self._offset:]
        else:
            chunk = self._data[self._offset:self._offset + size]
        self._offset += len(chunk)
        return chunk


def test_string_extractor_uses_bounded_reads(monkeypatch, tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"placeholder")
    recorded = RecordingFile(b"ABCD")
    monkeypatch.setattr(
        string_extractor_module, "open", lambda *args, **kwargs: recorded, raising=False
    )

    strings = StringExtractor(path).extract_file_strings()

    assert strings == ["ABCD"]
    assert recorded.sizes
    assert all(size is not None and size > 0 for size in recorded.sizes)


def test_string_extractor_preserves_strings_across_chunk_boundaries(sample_file):
    ascii_token = b"BOUNDARY_ASCII_TOKEN"
    utf16_token = "BOUNDARY_UTF16_TOKEN".encode("utf-16-le")
    payload = b"\x00" * 10 + ascii_token + b"\x00\x00" + utf16_token + b"\x00\x00"
    path = sample_file(payload)

    strings = set(StringExtractor(path, chunk_size=8).extract_file_strings())

    assert "BOUNDARY_ASCII_TOKEN" in strings
    assert "BOUNDARY_UTF16_TOKEN" in strings


def test_hashing_uses_bounded_chunks(monkeypatch, tmp_path):
    data = b"x" * 20000
    path = tmp_path / "sample.bin"
    path.write_bytes(b"placeholder")
    recorded = RecordingFile(data)
    monkeypatch.setattr(
        analyzer_module, "open", lambda *args, **kwargs: recorded, raising=False
    )

    digests = StaticAnalyzer(path).get_file_hashes()

    assert recorded.sizes == [8192] * 4
    assert digests["sha256"] == hashlib.sha256(data).hexdigest()


def test_static_analysis_creates_no_files(pe_file):
    cwd = Path.cwd()

    def snapshot():
        return {path.name for path in cwd.iterdir() if path.name != "__pycache__"}

    before = snapshot()
    StaticAnalyzer(pe_file()).static_analysis()

    assert snapshot() == before
