"""Core static analysis components for MalTrace."""

import importlib.util
import os
from pathlib import Path
import sys


def _register_bundled_libmagic() -> None:
    """Expose python-magic-bin's bundled libmagic.dll on Windows if present."""
    if sys.platform != "win32":
        return
    spec = importlib.util.find_spec("magic")
    if spec is None:
        return
    for location in spec.submodule_search_locations or []:
        dll_dir = Path(location) / "libmagic"
        if (dll_dir / "libmagic.dll").is_file():
            current_path = os.environ.get("PATH", "")
            if str(dll_dir) not in current_path.split(os.pathsep):
                os.environ["PATH"] = str(dll_dir) + os.pathsep + current_path
            return


_register_bundled_libmagic()

from .analyzer import StaticAnalyzer  # noqa: E402
from .string_extractor import StringExtractor  # noqa: E402

__all__ = ["StaticAnalyzer", "StringExtractor"]
