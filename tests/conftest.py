import importlib.util
import os
import socket
from pathlib import Path

import pytest

from tests.pe_builder import build_pe


def _register_bundled_libmagic():
    """Put python-magic-bin's bundled libmagic.dll on PATH on Windows."""
    spec = importlib.util.find_spec("magic")
    if spec is None:
        return
    for location in spec.submodule_search_locations or []:
        dll_dir = Path(location) / "libmagic"
        if (dll_dir / "libmagic.dll").is_file():
            os.environ["PATH"] = str(dll_dir) + os.pathsep + os.environ.get("PATH", "")
            return


_register_bundled_libmagic()


@pytest.fixture(autouse=True)
def block_network(monkeypatch):
    """Make accidental network access fail loudly instead of hanging the suite."""

    def deny(*args, **kwargs):
        raise AssertionError("Tests must not perform network I/O")

    monkeypatch.setattr(socket, "create_connection", deny)
    monkeypatch.setattr(socket.socket, "connect", deny)


@pytest.fixture
def sample_file(tmp_path):
    """Write raw bytes to a temporary file and return its path."""

    def write(data: bytes, name: str = "sample.bin"):
        path = tmp_path / name
        path.write_bytes(data)
        return path

    return write


@pytest.fixture
def pe_file(tmp_path):
    """Write a generated minimal PE32 image and return its path."""

    def write(sections=None, overlay: bytes = b"", name: str = "sample.exe"):
        path = tmp_path / name
        path.write_bytes(build_pe(sections=sections, overlay=overlay))
        return path

    return write
