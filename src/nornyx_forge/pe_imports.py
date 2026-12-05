"""The modules a Windows image names for the loader: its import tables.

WHAT THIS IS. A reader of one Portable Executable file's bytes that returns
the module names in its import table and in its delay-import table, and the
machine it is built for. It reads bytes only: it opens no file and loads
nothing, so it runs on any platform and is tested on synthetic images.

WHAT IT READS, AND WHERE IT STOPS:
  - the DOS header's offset of the PE signature, the COFF header, the
    optional header (PE32 or PE32+) and the section table;
  - the import directory (data directory 1): one descriptor per module, read
    until the first descriptor whose name is zero. The loader stops there
    too, or earlier; reading on to that point can only name more modules,
    never fewer;
  - the delay-import directory (data directory 13): one descriptor per
    module, read until the first whose name is zero. A descriptor whose
    attributes do not mark it as relative holds a virtual address, which is
    read relative to the image base, as the old format defines.
A directory whose address is zero is absent. Every address must fall inside
a section's bytes in the file, or inside the headers; every name must end
within them and be a plain file name.

ANYTHING ELSE REFUSES. A file that is not an image, a table that runs off its
section, an unterminated or unusable name, or more descriptors than any image
needs: each raises `ImageRefused`. Nothing is guessed, so a module a table
names is never silently dropped.

WHAT IT DOES NOT READ. Export forwarders, which make a module load another
when a forwarded function is first resolved; bound-import data, which names
nothing the import table does not; and any module a process loads by name at
run time. Those are not in an image's import tables.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Callable
from dataclasses import dataclass

#: More descriptors than this in one table is not an image the loader sees.
MAX_DESCRIPTORS = 4096
MAX_NAME = 255

AMD64 = 0x8664
ARM64 = 0xAA64
I386 = 0x014C

_IMPORT = 1
_DELAY_IMPORT = 13
_PE32 = 0x10B
_PE32_PLUS = 0x20B
_NAME = re.compile(r"[A-Za-z0-9 !#$%&'()+,\-.;=@\[\]^_`{}~]+")


class ImageRefused(ValueError):
    """Bytes whose import tables cannot be read completely."""


@dataclass(frozen=True)
class Imports:
    machine: int
    #: Module names in the import table, as written, in table order.
    static: tuple[str, ...]
    #: Module names in the delay-import table, as written, in table order.
    delayed: tuple[str, ...]


@dataclass(frozen=True)
class _Section:
    address: int
    raw_size: int
    raw_offset: int


class _Image:
    def __init__(self, data: bytes) -> None:
        self.data = data
        if self._u16(0) != 0x5A4D:  # "MZ"
            raise ImageRefused("no DOS header")
        pe = self._u32(0x3C)
        if self._bytes(pe, 4) != b"PE\0\0":
            raise ImageRefused("no PE signature")
        self.machine = self._u16(pe + 4)
        sections = self._u16(pe + 6)
        optional_size = self._u16(pe + 20)
        optional = pe + 24
        magic = self._u16(optional)
        if magic == _PE32:
            self.base = self._u32(optional + 28)
            count_at, directories = optional + 92, optional + 96
        elif magic == _PE32_PLUS:
            self.base = self._u64(optional + 24)
            count_at, directories = optional + 108, optional + 112
        else:
            raise ImageRefused(f"unknown optional header magic {magic:#x}")
        if count_at + 4 > optional + optional_size:
            raise ImageRefused("the optional header is too short")
        self.headers = self._u32(optional + 60)
        count = self._u32(count_at)
        self.directory_count = min(count, (optional + optional_size - directories) // 8)
        self.directories = directories
        table = optional + optional_size
        self.sections = tuple(
            _Section(address=self._u32(at + 12), raw_size=self._u32(at + 16),
                     raw_offset=self._u32(at + 20))
            for at in (table + 40 * n for n in range(sections))
        )

    def _bytes(self, offset: int, size: int) -> bytes:
        if offset < 0 or offset + size > len(self.data):
            raise ImageRefused("a header runs past the end of the file")
        return self.data[offset:offset + size]

    def _u16(self, offset: int) -> int:
        return int(struct.unpack_from("<H", self._bytes(offset, 2))[0])

    def _u32(self, offset: int) -> int:
        return int(struct.unpack_from("<I", self._bytes(offset, 4))[0])

    def _u64(self, offset: int) -> int:
        return int(struct.unpack_from("<Q", self._bytes(offset, 8))[0])

    def directory(self, index: int) -> int:
        """A data directory's address, or 0 where the image has none."""
        if index >= self.directory_count:
            return 0
        return self._u32(self.directories + 8 * index)

    def span(self, rva: int) -> tuple[int, int]:
        """The file offset of `rva`, and where the bytes that hold it end."""
        if 0 < rva < min(self.headers, len(self.data)):
            return rva, min(self.headers, len(self.data))
        for s in self.sections:
            if s.address <= rva < s.address + s.raw_size:
                end = min(s.raw_offset + s.raw_size, len(self.data))
                offset = s.raw_offset + (rva - s.address)
                if offset < end:
                    return offset, end
        raise ImageRefused(f"address {rva:#x} is in no section's bytes")

    def record(self, rva: int, size: int) -> bytes:
        offset, end = self.span(rva)
        if offset + size > end:
            raise ImageRefused(f"a {size}-byte record at {rva:#x} runs off its section")
        return self.data[offset:offset + size]

    def name(self, rva: int) -> str:
        offset, end = self.span(rva)
        stop = self.data.find(b"\0", offset, min(end, offset + MAX_NAME + 1))
        if stop < 0:
            raise ImageRefused(f"the name at {rva:#x} is not terminated")
        try:
            text = self.data[offset:stop].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ImageRefused(f"the name at {rva:#x} is not ASCII") from exc
        if not _NAME.fullmatch(text) or text.strip(" .") != text:
            raise ImageRefused(f"the name at {rva:#x} is not a plain file name: {text!r}")
        return text

    def table(self, index: int, size: int, name_field: int,
              relative: Callable[[bytes, int], int] | None = None) -> tuple[str, ...]:
        start = self.directory(index)
        if not start:
            return ()
        names: list[str] = []
        for n in range(MAX_DESCRIPTORS + 1):
            if n == MAX_DESCRIPTORS:
                raise ImageRefused(f"data directory {index} names more than "
                                   f"{MAX_DESCRIPTORS} modules")
            record = self.record(start + size * n, size)
            name = int(struct.unpack_from("<I", record, name_field)[0])
            if not name:
                break
            if relative is not None:
                name = relative(record, name)
            names.append(self.name(name))
        return tuple(names)



def read_imports(data: bytes) -> Imports:
    """The modules `data`'s import and delay-import tables name."""
    image = _Image(data)

    def delay_rva(record: bytes, value: int) -> int:
        if struct.unpack_from("<I", record, 0)[0] & 1:  # dlattrRva
            return value
        rva = value - image.base
        if rva <= 0:
            raise ImageRefused("a delay-import name's address is below the image base")
        return rva

    return Imports(
        machine=image.machine,
        static=image.table(_IMPORT, 20, 12),
        delayed=image.table(_DELAY_IMPORT, 32, 4, delay_rva),
    )


def is_api_set(name: str) -> bool:
    """An API set name, which the loader resolves through its schema to one
    of the system's own modules: one that need not exist as a file."""
    return name.lower().startswith(("api-", "ext-"))
