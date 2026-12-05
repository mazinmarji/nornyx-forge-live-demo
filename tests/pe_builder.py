"""Synthetic Portable Executable images, for reading import tables.

An image here has headers and one section that holds its import and
delay-import descriptors and their module names. Nothing in it runs: it holds
no code, and is built only for `pe_imports.read_imports` to read.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence

from nornyx_forge.pe_imports import AMD64

PE_OFFSET = 0x40
SECTION_RVA = 0x1000
FILE_ALIGNMENT = 0x200
IMAGE_BASE = 0x140000000


def _optional_size(pe32: bool) -> int:
    return 224 if pe32 else 240


def section_header(pe32: bool = False) -> int:
    """The file offset of the one section's header."""
    return PE_OFFSET + 24 + _optional_size(pe32)


def directories(pe32: bool = False) -> int:
    """The file offset of the data directories."""
    return PE_OFFSET + 24 + (96 if pe32 else 112)


def build_image(static: Sequence[str] = (), delayed: Sequence[str] = (), *,
                machine: int = AMD64, pe32: bool = False, relative_delay: bool = True,
                directory_count: int = 16) -> bytes:
    """An image whose import table names `static` and whose delay-import
    table names `delayed`, each in order."""
    base = 0x400000 if pe32 else IMAGE_BASE
    names = sorted(set(static) | set(delayed))
    imports_at = 0
    delay_at = imports_at + 20 * (len(static) + 1) if static else 0
    names_at = delay_at + (32 * (len(delayed) + 1) if delayed else 0)
    name_offsets: dict[str, int] = {}
    blob = bytearray()
    for name in names:
        name_offsets[name] = names_at + len(blob)
        blob += name.encode("latin-1") + b"\0"
    thunk_at = names_at + len(blob)
    body = bytearray(thunk_at + 8)
    for n, name in enumerate(static):
        struct.pack_into("<IIIII", body, imports_at + 20 * n, 0, 0, 0,
                         SECTION_RVA + name_offsets[name], SECTION_RVA + thunk_at)
    for n, name in enumerate(delayed):
        rva = SECTION_RVA + name_offsets[name]
        # The old form holds a 32-bit virtual address, which a 64-bit base
        # does not fit: it is truncated, as a 32-bit field must hold it.
        struct.pack_into("<II", body, delay_at + 32 * n, 1 if relative_delay else 0,
                         rva if relative_delay else (base + rva) & 0xFFFFFFFF)
    body[names_at:names_at + len(blob)] = blob
    raw_size = -(-len(body) // FILE_ALIGNMENT) * FILE_ALIGNMENT
    body += bytes(raw_size - len(body))

    headers = bytearray(FILE_ALIGNMENT)
    struct.pack_into("<HI", headers, 0, 0x5A4D, 0)
    struct.pack_into("<I", headers, 0x3C, PE_OFFSET)
    headers[PE_OFFSET:PE_OFFSET + 4] = b"PE\0\0"
    optional_size = _optional_size(pe32)
    struct.pack_into("<HHIIIHH", headers, PE_OFFSET + 4, machine, 1, 0, 0, 0, optional_size,
                     0x22)
    optional = PE_OFFSET + 24
    if pe32:
        struct.pack_into("<H", headers, optional, 0x10B)
        struct.pack_into("<I", headers, optional + 28, base)
        count_at = optional + 92
    else:
        struct.pack_into("<H", headers, optional, 0x20B)
        struct.pack_into("<Q", headers, optional + 24, base)
        count_at = optional + 108
    struct.pack_into("<II", headers, optional + 32, 0x1000, FILE_ALIGNMENT)
    struct.pack_into("<II", headers, optional + 56, SECTION_RVA + raw_size, FILE_ALIGNMENT)
    struct.pack_into("<I", headers, count_at, directory_count)
    table = directories(pe32)
    if static:
        struct.pack_into("<II", headers, table + 8 * 1, SECTION_RVA + imports_at,
                         20 * (len(static) + 1))
    if delayed and directory_count > 13:
        struct.pack_into("<II", headers, table + 8 * 13, SECTION_RVA + delay_at,
                         32 * (len(delayed) + 1))
    struct.pack_into("<8sIIII", headers, section_header(pe32), b".idata", raw_size,
                     SECTION_RVA, raw_size, FILE_ALIGNMENT)
    return bytes(headers + body)


def patched(data: bytes, offset: int, fmt: str, *values: int) -> bytes:
    out = bytearray(data)
    struct.pack_into(fmt, out, offset, *values)
    return bytes(out)
