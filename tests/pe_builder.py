"""Build minimal, valid PE32 images for tests.

The repository intentionally does not commit executable samples, so tests that
need a real PE build one from scratch. The generated image contains only the
headers and the requested sections: no imports, exports, resources or
signatures.
"""

import struct

DOS_HEADER_SIZE = 0x40
FILE_HEADER_SIZE = 20
OPTIONAL_HEADER_SIZE = 0xE0
SECTION_HEADER_SIZE = 40
FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
IMAGE_BASE = 0x400000

IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
IMAGE_FILE_32BIT_MACHINE = 0x0100

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _optional_header(size_of_image: int, size_of_headers: int) -> bytes:
    header = bytearray(OPTIONAL_HEADER_SIZE)
    struct.pack_into("<H", header, 0, 0x10B)  # PE32 magic
    struct.pack_into("<B", header, 2, 6)  # MajorLinkerVersion
    struct.pack_into("<B", header, 3, 0)  # MinorLinkerVersion
    struct.pack_into("<I", header, 16, SECTION_ALIGNMENT)  # AddressOfEntryPoint
    struct.pack_into("<I", header, 20, SECTION_ALIGNMENT)  # BaseOfCode
    struct.pack_into("<I", header, 24, SECTION_ALIGNMENT * 2)  # BaseOfData
    struct.pack_into("<I", header, 28, IMAGE_BASE)  # ImageBase
    struct.pack_into("<I", header, 32, SECTION_ALIGNMENT)  # SectionAlignment
    struct.pack_into("<I", header, 36, FILE_ALIGNMENT)  # FileAlignment
    struct.pack_into("<H", header, 40, 6)  # MajorOperatingSystemVersion
    struct.pack_into("<H", header, 48, 6)  # MajorSubsystemVersion
    struct.pack_into("<I", header, 56, size_of_image)  # SizeOfImage
    struct.pack_into("<I", header, 60, size_of_headers)  # SizeOfHeaders
    struct.pack_into("<H", header, 68, 3)  # Subsystem: console
    struct.pack_into("<I", header, 72, 0x100000)  # SizeOfStackReserve
    struct.pack_into("<I", header, 76, 0x1000)  # SizeOfStackCommit
    struct.pack_into("<I", header, 80, 0x100000)  # SizeOfHeapReserve
    struct.pack_into("<I", header, 84, 0x1000)  # SizeOfHeapCommit
    struct.pack_into("<I", header, 92, 16)  # NumberOfRvaAndSizes
    return bytes(header)


def build_pe(sections=None, overlay: bytes = b"") -> bytes:
    """Return a minimal PE32 image as bytes.

    Args:
        sections: iterable of ``(name, data)`` pairs. Defaults to a single
            512-byte ``.text`` section with maximum entropy content.
        overlay: bytes appended after the last section (PE overlay).
    """
    if sections is None:
        sections = [(".text", bytes(range(256)) * 2)]

    section_count = len(sections)
    headers_size = _align(
        DOS_HEADER_SIZE
        + 4
        + FILE_HEADER_SIZE
        + OPTIONAL_HEADER_SIZE
        + SECTION_HEADER_SIZE * section_count,
        FILE_ALIGNMENT,
    )
    size_of_image = _align(SECTION_ALIGNMENT * (section_count + 1), SECTION_ALIGNMENT)

    dos_header = bytearray(DOS_HEADER_SIZE)
    dos_header[0:2] = b"MZ"
    # e_lfarlc: offset of the relocation table. libmagic only classifies a file
    # as PE32 when this standard field is set.
    struct.pack_into("<H", dos_header, 0x18, DOS_HEADER_SIZE)
    struct.pack_into("<I", dos_header, 0x3C, DOS_HEADER_SIZE)

    file_header = struct.pack(
        "<HHIIIHH",
        IMAGE_FILE_MACHINE_I386,
        section_count,
        0,  # TimeDateStamp
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        OPTIONAL_HEADER_SIZE,
        IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE,
    )

    headers = bytearray(headers_size)
    headers[0:DOS_HEADER_SIZE] = dos_header
    headers[DOS_HEADER_SIZE:DOS_HEADER_SIZE + 4] = b"PE\x00\x00"

    offset = DOS_HEADER_SIZE + 4
    headers[offset:offset + FILE_HEADER_SIZE] = file_header
    offset += FILE_HEADER_SIZE
    headers[offset:offset + OPTIONAL_HEADER_SIZE] = _optional_header(
        size_of_image, headers_size
    )
    offset += OPTIONAL_HEADER_SIZE

    raw_data = bytearray()
    for index, (name, data) in enumerate(sections):
        raw_size = _align(len(data), FILE_ALIGNMENT) or FILE_ALIGNMENT
        headers[offset:offset + SECTION_HEADER_SIZE] = struct.pack(
            "<8sIIIIIIHHI",
            name.encode("ascii")[:8].ljust(8, b"\x00"),
            len(data),  # VirtualSize
            SECTION_ALIGNMENT * (index + 1),  # VirtualAddress
            raw_size,  # SizeOfRawData
            headers_size + len(raw_data),  # PointerToRawData
            0,  # PointerToRelocations
            0,  # PointerToLinenumbers
            0,  # NumberOfRelocations
            0,  # NumberOfLinenumbers
            IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        )
        offset += SECTION_HEADER_SIZE
        raw_data += data.ljust(raw_size, b"\x00")

    return bytes(headers) + bytes(raw_data) + overlay
