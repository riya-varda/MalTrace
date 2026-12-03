"""Deterministic data shared by the P3 tests."""

HASHES = {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64}

FINDING = {
    "title": "Finding Title",
    "category": "UNIQUE_CATEGORY",
    "severity": "high",
    "confidence": "medium",
    "evidence": [{"source": "pe", "detail": "VirtualAllocEx imported"}],
    "interpretation": "UNIQUE_INTERPRETATION",
    "limitations": "Imports do not prove execution.",
}

SECTION_ASSESSMENTS = {
    "virustotal": "VT assessment text",
    "pe": "PE assessment text",
    "yara": "YARA assessment text",
    "packing": "Packing assessment text",
    "iocs": "IOC assessment text",
}

AI_ANALYSIS = {
    "verdict": "malicious",
    "confidence": "high",
    "summary": "Multiple independent indicators support a malicious assessment.",
    "filename": "sample.exe",
}

ASSESSMENT = {
    "ai_analysis": AI_ANALYSIS,
    "file_info": {"size": 4096, "hashes": HASHES},
    "findings": [FINDING],
    "section_assessments": SECTION_ASSESSMENTS,
    "limitations": ["Static analysis cannot observe runtime behavior."],
    "recommendations": ["Analyze in an isolated VM."],
}

AI_RESPONSE = {"model": "gemini-test", "assessment": ASSESSMENT}

VT_FOUND = {
    "status": "found",
    "malicious": 2,
    "suspicious": 0,
    "undetected": 72,
    "harmless": 0,
    "total_engines": 74,
    "permalink": "https://virustotal.com/gui/file/abc",
}

IOCS = {
    "ips": ["10.0.0.1", "10.0.0.2"],
    "urls": [f"http://example{index}.test/x" for index in range(7)],
}

PE_DATA = {
    "entry_point": "0x1000",
    "image_base": "0x400000",
    "machine": "0x14c",
    "number_of_sections": 2,
    "timestamp": 1700000000,
    "overlay_size": 0,
    "sections": [
        {
            "name": ".text",
            "virtual_address": "0x1000",
            "virtual_size": "0x200",
            "raw_size": "0x200",
            "entropy": 6.5,
        },
        {
            "name": ".packed",
            "virtual_address": "0x2000",
            "virtual_size": "0x200",
            "raw_size": "0x200",
            "entropy": 7.9,
        },
    ],
    "imports": [
        {"dll": "KERNEL32.dll", "functions": [f"func{index}" for index in range(12)]}
    ],
    "exports": ["ExportedFunc"],
    "resources": [
        {"type": "RT_MANIFEST", "id": "0x1", "language": "0x409", "size": 128}
    ],
}

YARA_MATCHED = {
    "count": 1,
    "errors": [],
    "matched_rules": [
        {
            "rule": "Suspicious_Network_API",
            "tags": ["network", "c2"],
            "meta": {"severity": "High", "description": "desc"},
            "namespace": "default",
            "matched_strings": ["http://evil.example"],
            "matched_strings_summary": [
                {"string": "http://evil.example", "count": 3}
            ],
        }
    ],
}

YARA_NO_MATCH = {"count": 0, "errors": [], "matched_rules": []}

PACKING_DATA = {
    "is_pe": True,
    "score": 40.0,
    "level": "Medium",
    "total_sections": 2,
    "high_entropy_sections": [{"name": ".packed", "entropy": 7.9}],
    "yara_matched": [
        {
            "rule": "Possible_Packed_Executable",
            "tags": ["packing"],
            "meta": {"severity": "Medium"},
            "namespace": "default",
        }
    ],
    "errors": [],
}
