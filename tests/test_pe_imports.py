"""The import-table reader: what an image names for the loader, or a refusal.

Synthetic images drive it on every platform. On Windows it also reads this
interpreter's own files and the system's, whose tables are known.
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

import pytest
from pe_builder import (
    PE_OFFSET,
    SECTION_RVA,
    build_image,
    directories,
    patched,
    section_header,
)

from nornyx_forge.pe_imports import (
    AMD64,
    ARM64,
    I386,
    MAX_DESCRIPTORS,
    MAX_NAME,
    ImageRefused,
    Imports,
    is_api_set,
    read_imports,
)

WINDOWS = sys.platform == "win32"
windows_only = pytest.mark.skipif(not WINDOWS, reason="Windows is the subject: these read the "
                                  "import tables of this host's own images")


def test_both_tables_are_read_in_order_as_written():
    data = build_image(["helper.dll", "KERNEL32.dll", "api-ms-win-core-synch-l1-2-0.dll"],
                       ["ole32.dll", "USER32.dll"])
    assert read_imports(data) == Imports(
        machine=AMD64,
        static=("helper.dll", "KERNEL32.dll", "api-ms-win-core-synch-l1-2-0.dll"),
        delayed=("ole32.dll", "USER32.dll"))


@pytest.mark.parametrize("machine", [AMD64, ARM64, I386])
def test_the_machine_is_read_as_built(machine):
    assert read_imports(build_image(["a.dll"], machine=machine)).machine == machine


def test_a_32_bit_image_is_read_too():
    assert read_imports(build_image(["a.dll"], ["b.dll"], pe32=True, machine=I386)) == Imports(
        machine=I386, static=("a.dll",), delayed=("b.dll",))


def test_an_old_delay_descriptor_holds_a_virtual_address():
    data = build_image([], ["late.dll"], pe32=True, relative_delay=False)
    assert read_imports(data).delayed == ("late.dll",)


def test_an_old_delay_descriptor_in_a_64_bit_image_is_refused():
    """Its 32-bit field cannot hold an address above a 64-bit image base."""
    with pytest.raises(ImageRefused, match="below the image base"):
        read_imports(build_image([], ["late.dll"], relative_delay=False))


def test_an_old_delay_descriptor_below_the_image_base_is_refused():
    data = build_image([], ["late.dll"], pe32=True, relative_delay=False)
    delay = SECTION_RVA  # with no static imports, the delay table starts the section
    offset = 0x200 + (delay - SECTION_RVA) + 4
    with pytest.raises(ImageRefused, match="below the image base"):
        read_imports(patched(data, offset, "<I", 0x1000))


def test_an_image_without_tables_names_nothing():
    assert read_imports(build_image()) == Imports(machine=AMD64, static=(), delayed=())


def test_an_image_with_only_delayed_imports_has_no_static_ones():
    assert read_imports(build_image([], ["b.dll"])).static == ()


def test_a_directory_past_the_count_the_header_declares_is_absent():
    data = build_image(["a.dll"], ["b.dll"], directory_count=2)
    assert read_imports(data) == Imports(machine=AMD64, static=("a.dll",), delayed=())


def test_a_directory_count_past_the_optional_header_is_read_only_within_it():
    data = build_image(["a.dll"])
    count_at = PE_OFFSET + 24 + 108
    assert read_imports(patched(data, count_at, "<I", 0xFFFF)).static == ("a.dll",)


def test_the_table_ends_at_the_first_descriptor_without_a_name():
    data = build_image(["a.dll", "b.dll"])
    second_name = 0x200 + 20 + 12
    assert read_imports(patched(data, second_name, "<I", 0)).static == ("a.dll",)


def test_a_descriptor_without_a_thunk_still_names_its_module():
    """Reading on to the first nameless descriptor names more, never fewer."""
    data = build_image(["a.dll", "b.dll"])
    assert read_imports(patched(data, 0x200 + 20 + 16, "<I", 0)).static == ("a.dll", "b.dll")


def test_one_module_named_twice_is_listed_twice_as_written():
    assert read_imports(build_image(["a.dll", "A.DLL"])).static == ("a.dll", "A.DLL")


def test_more_descriptors_than_any_image_needs_are_refused():
    data = build_image(["a.dll"] * (MAX_DESCRIPTORS + 1))
    with pytest.raises(ImageRefused, match="more than"):
        read_imports(data)


@pytest.mark.parametrize("name, reason", [
    ("a" * (MAX_NAME + 1), "not terminated"),
    ("..\\evil.dll", "not a plain file name"),
    ("sub/evil.dll", "not a plain file name"),
    ("C:evil.dll", "not a plain file name"),
    ("evil.dll.", "not a plain file name"),
    (" evil.dll", "not a plain file name"),
    ("evil\x01.dll", "not a plain file name"),
    ("\xe9vil.dll", "not ASCII"),
])
def test_a_name_that_is_not_a_plain_file_name_is_refused(name, reason):
    with pytest.raises(ImageRefused, match=reason):
        read_imports(build_image([name]))


def test_the_longest_plain_name_is_read():
    name = "a" * (MAX_NAME - 4) + ".dll"
    assert read_imports(build_image([name])).static == (name,)


@pytest.mark.parametrize("damage, reason", [
    (lambda d: patched(d, 0, "<H", 0x4D5A), "no DOS header"),
    (lambda d: patched(d, PE_OFFSET, "<I", 0x00004550 ^ 1), "no PE signature"),
    (lambda d: patched(d, 0x3C, "<I", 1 << 30), "past the end of the file"),
    (lambda d: patched(d, PE_OFFSET + 24, "<H", 0x107), "unknown optional header magic"),
    (lambda d: patched(d, PE_OFFSET + 20, "<H", 64), "optional header is too short"),
    (lambda d: patched(d, directories() + 8, "<I", 0x9000), "in no section's bytes"),
    (lambda d: patched(d, directories() + 8, "<I", SECTION_RVA + 0x200 - 8),
     "runs off its section"),
    (lambda d: d[:0x200 + 8], "runs off its section"),
    (lambda d: d[:0x30], "past the end of the file"),
    (lambda d: b"", "past the end of the file"),
])
def test_damaged_bytes_are_refused_not_guessed(damage, reason):
    with pytest.raises(ImageRefused, match=reason):
        read_imports(damage(build_image(["a.dll", "b.dll"], ["c.dll"])))


def test_a_name_that_runs_off_its_section_is_refused():
    data = build_image(["a.dll"])
    name_rva = struct.unpack_from("<I", data, 0x200 + 12)[0]
    raw = name_rva - SECTION_RVA + 3  # the section ends inside the name
    with pytest.raises(ImageRefused, match="not terminated"):
        read_imports(patched(data, section_header() + 16, "<I", raw))


def test_a_name_in_the_headers_is_read():
    data = bytearray(build_image(["a.dll"]))
    data[0x100:0x106] = b"h.dll\0"
    struct.pack_into("<I", data, 0x200 + 12, 0x100)
    assert read_imports(bytes(data)).static == ("h.dll",)


@pytest.mark.parametrize("name, expected", [
    ("api-ms-win-core-synch-l1-2-0.dll", True), ("API-MS-WIN-CRT-RUNTIME-L1-1-0.DLL", True),
    ("ext-ms-win-oobe-query-l1-1-0.dll", True), ("kernel32.dll", False),
    ("apihelper.dll", False), ("myapi-ms.dll", False),
])
def test_an_api_set_is_named_by_its_prefix(name, expected):
    assert is_api_set(name) is expected


# --- this host's own images ----------------------------------------------------

def _base(*parts: str) -> Path:
    return Path(sys.base_prefix, *parts)


@windows_only
def test_windows_the_interpreter_imports_its_runtime_library():
    tables = read_imports(_base("python.exe").read_bytes())
    assert tables.machine in (AMD64, ARM64)
    runtime = f"python{sys.version_info[0]}{sys.version_info[1]}.dll"
    assert runtime in {n.lower() for n in tables.static}
    library = read_imports(_base(runtime).read_bytes())
    assert "kernel32.dll" in {n.lower() for n in library.static}


@windows_only
def test_windows_system_modules_are_read_with_both_tables():
    system = Path(os.environ["SystemRoot"], "System32")
    kernel = read_imports((system / "kernel32.dll").read_bytes())
    assert kernel.machine in (AMD64, ARM64)
    assert "ntdll.dll" in {n.lower() for n in kernel.static}
    ole = read_imports((system / "ole32.dll").read_bytes())
    assert ole.static and ole.delayed


@windows_only
def test_windows_every_extension_module_of_this_interpreter_is_read():
    modules = sorted(_base("DLLs").glob("*.pyd"))
    assert modules
    runtime = f"python{sys.version_info[0]}{sys.version_info[1]}.dll"
    for module in modules:
        tables = read_imports(module.read_bytes())
        assert runtime in {n.lower() for n in tables.static}, module.name
    wmi = _base("DLLs", "_wmi.pyd")
    if wmi.exists():  # it delays its COM library until first use
        assert "ole32.dll" in {n.lower() for n in read_imports(wmi.read_bytes()).delayed}
