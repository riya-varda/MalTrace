"""Bounded-memory string and IOC extractor for binary samples."""

from pathlib import Path
import re


class StringExtractor:
    """Extract ASCII/UTF-16LE strings and IOC patterns from a binary file."""

    CHUNK_SIZE = 65536
    MAX_CARRYOVER_BYTES = 1048576

    _IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

    def __init__(
        self,
        filepath: str | Path,
        min_length: int = 4,
        chunk_size: int = CHUNK_SIZE,
    ):
        """Initialize a StringExtractor instance.

        Args:
            filepath: Path to the file for string extraction.
            min_length: Minimum string length to extract (must be an int >= 1).
            chunk_size: Maximum bytes read per I/O call (must be an int >= 1).
        """
        if isinstance(min_length, bool) or not isinstance(min_length, int):
            raise TypeError("min_length must be an integer")
        if min_length < 1:
            raise ValueError("min_length must be at least 1")
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int):
            raise TypeError("chunk_size must be an integer")
        if chunk_size < 1:
            raise ValueError("chunk_size must be at least 1")

        self.filepath = str(filepath)
        self.min_length = min_length
        self.chunk_size = chunk_size

        self.ascii_regex = re.compile(
            rf"[\x20-\x7E]{{{self.min_length},}}".encode("ascii")
        )
        self.unicode_regex = re.compile(
            rf"(?:[\x20-\x7E]\x00){{{self.min_length},}}".encode("ascii")
        )
        self._ascii_tail_regex = re.compile(rb"[\x20-\x7E]+$")
        self._unicode_tail_regex = re.compile(rb"(?:[\x20-\x7E]\x00)*[\x20-\x7E]?$")

        self.target_patterns = {
            "ips": re.compile(
                rf"\b(?:{self._IPV4_OCTET}\.){{3}}{self._IPV4_OCTET}\b"
            ),
            "urls": re.compile(
                r'https?://[a-zA-Z0-9.-]+(?::\d+)?(?:[/?#][^\s"\'\x00]*)?'
            ),
            "registry_keys": re.compile(
                r"(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[a-zA-Z0-9_\\]+",
                re.IGNORECASE,
            ),
            "file_paths": re.compile(r'[a-zA-Z]:\\[^\s"\'\x00]+'),
            "powershell_commands": re.compile(
                r'(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+[-\w\s./:=+"\'\\]+'
            ),
            "emails": re.compile(
                r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
            ),
        }

    @staticmethod
    def _clean_url(url: str) -> str:
        """Trim trailing prose punctuation without breaking balanced brackets."""
        while url:
            if url[-1] in ".,;:!?'\"<>":
                url = url[:-1]
            elif url.endswith(")") and url.count(")") > url.count("("):
                url = url[:-1]
            elif url.endswith("]") and url.count("]") > url.count("["):
                url = url[:-1]
            else:
                break
        return url

    def extract_file_strings(self) -> list[str]:
        """Extract unique ASCII and UTF-16LE strings using bounded reads."""
        found: set[str] = set()
        ascii_tail = b""
        unicode_tail = b""

        with open(self.filepath, "rb") as file:
            while True:
                chunk = file.read(self.chunk_size)
                if not chunk:
                    break

                ascii_buf = ascii_tail + chunk
                tail_match = self._ascii_tail_regex.search(ascii_buf)
                if tail_match and len(tail_match.group(0)) < self.MAX_CARRYOVER_BYTES:
                    split_at = tail_match.start()
                    ascii_scan = ascii_buf[:split_at]
                    ascii_tail = ascii_buf[split_at:]
                else:
                    ascii_scan = ascii_buf
                    ascii_tail = b""

                for match in self.ascii_regex.findall(ascii_scan):
                    found.add(match.decode("ascii", errors="ignore"))

                unicode_buf = unicode_tail + chunk
                u_tail_match = self._unicode_tail_regex.search(unicode_buf)
                if (
                    u_tail_match
                    and u_tail_match.group(0)
                    and len(u_tail_match.group(0)) < self.MAX_CARRYOVER_BYTES
                ):
                    u_split_at = u_tail_match.start()
                    unicode_scan = unicode_buf[:u_split_at]
                    unicode_tail = unicode_buf[u_split_at:]
                else:
                    unicode_scan = unicode_buf
                    unicode_tail = b""

                for match in self.unicode_regex.findall(unicode_scan):
                    found.add(match.decode("utf-16le", errors="ignore"))

        if ascii_tail:
            for match in self.ascii_regex.findall(ascii_tail):
                found.add(match.decode("ascii", errors="ignore"))

        if unicode_tail:
            for match in self.unicode_regex.findall(unicode_tail):
                found.add(match.decode("utf-16le", errors="ignore"))

        return list(found)

    def extract_target_patterns(self) -> dict[str, list[str]]:
        """Scan extracted strings for categorized IOC patterns."""
        strings = self.extract_file_strings()
        results: dict[str, set[str]] = {
            key: set() for key in self.target_patterns
        }

        for text in strings:
            for category, pattern in self.target_patterns.items():
                for match in pattern.findall(text):
                    value = match[0] if isinstance(match, tuple) else match
                    if category == "urls":
                        value = self._clean_url(value)
                    elif category == "powershell_commands":
                        value = value.strip()
                    if value:
                        results[category].add(value)

        return {
            category: sorted(values)
            for category, values in results.items()
            if values
        }
