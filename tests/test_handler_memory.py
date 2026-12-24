"""Handlers read and write integers in guest memory through ApiHandler."""

from speakeasy import Speakeasy
from speakeasy.common import PERM_MEM_READ
from tests.handler_harness import alloc, call, invalid_handle, start_process

PAGE_READWRITE = 0x04
FILE_MAP_ALL_ACCESS = 0xF001F


def test_write_dword_writes_a_negative_value_as_its_low_32_bits(dll_emu: Speakeasy) -> None:
    handler, _ = dll_emu.emu.get_api_handler("kernel32", "GetLastError")
    addr = alloc(dll_emu, b"\xaa" * 8)
    handler.write_dword(addr, -2)
    assert dll_emu.mem_read(addr, 8) == b"\xfe\xff\xff\xff\xaa\xaa\xaa\xaa"
    assert handler.read_dword(addr) == 0xFFFFFFFE


def test_views_of_a_section_share_its_memory_until_the_mapping_closes(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    hmap, _ = call(
        dll_emu, "kernel32", "CreateFileMappingA", [invalid_handle(dll_emu), 0, PAGE_READWRITE, 0, 0x2000, 0]
    )

    def map_view() -> int:
        return call(dll_emu, "kernel32", "MapViewOfFile", [hmap, FILE_MAP_ALL_ACCESS, 0, 0, 0])[0]

    first, second = map_view(), map_view()
    assert first != second
    # Unicorn splits the region of the first view here, and the parts keep the shared memory.
    dll_emu.emu.mem_protect(first, 0x1000, PERM_MEM_READ)
    dll_emu.mem_write(first + 8, b"first")
    dll_emu.mem_write(second + 0x1008, b"second")
    assert dll_emu.mem_read(second + 8, 5) == b"first"
    assert dll_emu.mem_read(first + 0x1008, 6) == b"second"

    for view in (first, second):
        call(dll_emu, "kernel32", "UnmapViewOfFile", [view])
    assert dll_emu.mem_read(map_view() + 8, 5) == b"first"
