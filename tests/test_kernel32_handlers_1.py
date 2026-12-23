"""kernel32 handlers return what Windows returns and write what Windows writes."""

import ntpath
import struct
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from speakeasy import Speakeasy, common
from speakeasy.profiler_events import MemAllocEvent, MemFreeEvent, ModuleLoadEvent
from speakeasy.windows import objman, thread_context
from speakeasy.winenv import arch as e_arch
from speakeasy.winenv.codepage import CP_ACP, CP_UTF8
from speakeasy.winenv.defs.enums import CREATE_TOOLHELP_SNAPSHOT_FLAGS, PAGE_PROTECTION_FLAGS, PROCESS_CREATION_FLAGS
from speakeasy.winenv.defs.nt import ddk
from speakeasy.winenv.defs.nt import ntoskrnl as ntdefs
from speakeasy.winenv.defs.windows import kernel32 as k32defs
from speakeasy.winenv.defs.windows import windows as windefs
from tests.handler_harness import alloc, call, invalid_handle, load_emu, start_process

PAGE_READWRITE = 0x04
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
ALLOCATION_GRANULARITY = 0x10000
FILE_MAP_READ = 0x04
FILE_MAP_ALL_ACCESS = 0xF001F
GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
SEC_IMAGE = 0x1000000
EXPLORER_PATH = "C:\\Windows\\explorer.exe"


@pytest.fixture
def file_emu(config: dict[str, Any], load_test_bin: Callable[[str], bytes], tmp_path: Path) -> Iterator[Speakeasy]:
    host = tmp_path / "data.bin"
    host.write_bytes(b"".join(struct.pack("<I", i) for i in range(0x8000)))
    config["filesystem"]["files"].insert(0, {"mode": "full_path", "emu_path": "c:\\data.bin", "path": str(host)})
    yield from load_emu(config, load_test_bin("dll_test_x86.dll.xz"))


@pytest.fixture
def pe_file_emu(config: dict[str, Any], load_test_bin: Callable[[str], bytes], tmp_path: Path) -> Iterator[Speakeasy]:
    host = tmp_path / "image.dll"
    host.write_bytes(load_test_bin("dll_test_x64.dll.xz"))
    config["filesystem"]["files"].insert(0, {"mode": "full_path", "emu_path": "c:\\image.dll", "path": str(host)})
    yield from load_emu(config, load_test_bin("dll_test_x86.dll.xz"))


@pytest.fixture
def explorer_cmdline_emu(config: dict[str, Any], load_test_bin: Callable[[str], bytes]) -> Iterator[Speakeasy]:
    entry = next(p for p in config["processes"] if p["path"] == EXPLORER_PATH)
    entry["command_line"] = "explorer.exe /factory"
    yield from load_emu(config, load_test_bin("dll_test_x86.dll.xz"))


def test_map_view_of_unknown_mapping_fails(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    rv, _ = call(dll_emu, "kernel32", "MapViewOfFile", [0x9999, FILE_MAP_READ, 0, 0, 0])
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_HANDLE


def test_map_view_of_pagefile_section_maps_the_whole_section(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    hmap, _ = call(
        dll_emu, "kernel32", "CreateFileMappingA", [invalid_handle(dll_emu), 0, PAGE_READWRITE, 0, 0x10000, 0]
    )
    view, _ = call(dll_emu, "kernel32", "MapViewOfFile", [hmap, FILE_MAP_ALL_ACCESS, 0, 0, 0])
    assert view
    dll_emu.mem_write(view + 0xF000, b"end")
    assert dll_emu.mem_read(view + 0xF000, 3) == b"end"


@pytest.mark.parametrize(("base", "mapped"), [(0, True), (0x30000000, True), (0x30001000, False)])
def test_map_view_of_file_ex_maps_at_the_requested_base(dll_emu: Speakeasy, base: int, mapped: bool) -> None:
    start_process(dll_emu)
    hmap, _ = call(
        dll_emu, "kernel32", "CreateFileMappingA", [invalid_handle(dll_emu), 0, PAGE_READWRITE, 0, 0x1000, 0]
    )
    view, _ = call(dll_emu, "kernel32", "MapViewOfFileEx", [hmap, FILE_MAP_ALL_ACCESS, 0, 0, 4, base])
    if not mapped:
        assert view == 0
        assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_ADDRESS
        return
    assert view == (base or view) != 0
    dll_emu.mem_write(view, b"data")
    again, _ = call(dll_emu, "kernel32", "MapViewOfFileEx", [hmap, FILE_MAP_ALL_ACCESS, 0, 0, 4, view])
    assert again == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_ADDRESS


def test_unmap_view_of_section_frees_a_view_of_the_current_process(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    hmap, _ = call(
        dll_emu, "kernel32", "CreateFileMappingA", [invalid_handle(dll_emu), 0, PAGE_READWRITE, 0, 0x1000, 0]
    )
    view, _ = call(dll_emu, "kernel32", "MapViewOfFileEx", [hmap, FILE_MAP_ALL_ACCESS, 0, 0, 4, 0x30000000])
    rv, _ = call(dll_emu, "ntdll", "NtUnmapViewOfSection", [0xFFFFFFFF, view + 4])
    assert rv == ddk.STATUS_SUCCESS
    rv, _ = call(dll_emu, "ntdll", "NtUnmapViewOfSection", [0xFFFFFFFF, view])
    assert rv == ddk.STATUS_NOT_MAPPED_VIEW
    again, _ = call(dll_emu, "kernel32", "MapViewOfFileEx", [hmap, FILE_MAP_ALL_ACCESS, 0, 0, 4, view])
    assert again == view


def test_unmap_view_of_section_frees_the_main_image(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    base = dll_emu.emu.get_current_process().base
    rv, _ = call(dll_emu, "ntdll", "ZwUnmapViewOfSection", [0xFFFFFFFF, base])
    assert rv == ddk.STATUS_SUCCESS
    rv, _ = call(dll_emu, "kernel32", "VirtualAlloc", [base, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE])
    assert rv == base


def test_virtual_alloc_at_an_address_in_use_fails(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    base = dll_emu.emu.get_current_process().base
    rv, _ = call(dll_emu, "kernel32", "VirtualAlloc", [base, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE])
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_ADDRESS


@pytest.mark.fast
def test_virtual_alloc_at_a_free_address_uses_that_address(dll_emu: Speakeasy) -> None:
    rv, _ = call(dll_emu, "kernel32", "VirtualAlloc", [0x30000000, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE])
    assert rv == 0x30000000


@pytest.mark.parametrize(
    "api, process", [("VirtualAlloc", []), ("VirtualAllocEx", [0xFFFFFFFF])], ids=["VirtualAlloc", "VirtualAllocEx"]
)
def test_virtual_alloc_reserves_only_free_memory(dll_emu: Speakeasy, api: str, process: list[int]) -> None:
    start_process(dll_emu)

    def alloc_at(address: int, kind: int) -> int:
        rv, _ = call(dll_emu, "kernel32", api, [*process, address, 0x1000, kind, PAGE_READWRITE])
        return rv

    base = alloc_at(0, MEM_COMMIT | MEM_RESERVE)
    assert alloc_at(base, MEM_COMMIT | MEM_RESERVE) == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_ADDRESS
    assert alloc_at(base, MEM_COMMIT) == base
    call(dll_emu, "kernel32", "VirtualFree", [base, 0, MEM_RELEASE])
    assert alloc_at(base, MEM_COMMIT | MEM_RESERVE) == base
    assert alloc_at(base, MEM_COMMIT | MEM_RESERVE) == 0


def test_virtual_alloc_ex_fails_only_at_memory_of_the_target(dll_emu: Speakeasy) -> None:
    hproc, _ = create_suspended_child(dll_emu)

    def alloc_at(process: int, address: int) -> int:
        rv, _ = call(
            dll_emu, "kernel32", "VirtualAllocEx", [process, address, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE]
        )
        return rv

    image = dll_emu.emu.get_current_process().base
    assert alloc_at(0xFFFFFFFF, image) == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_ADDRESS
    # All processes share one address space, so the allocation in the child moves.
    moved = alloc_at(hproc, image)
    assert moved not in (0, image)
    assert alloc_at(hproc, moved) == 0


def test_virtual_alloc_starts_at_the_allocation_granularity_only_without_an_address(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)

    def virtual_alloc(address: int, size: int) -> int:
        return call(dll_emu, "kernel32", "VirtualAlloc", [address, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE])[0]

    first = virtual_alloc(0, 0x1000)
    assert first and first % ALLOCATION_GRANULARITY == 0
    requested = first + ALLOCATION_GRANULARITY + 0x8000
    assert virtual_alloc(requested, 0x1000) == requested
    assert virtual_alloc(0, ALLOCATION_GRANULARITY) == first + 2 * ALLOCATION_GRANULARITY


def test_virtual_alloc_ex_into_a_configured_process_reports_its_command_line(explorer_cmdline_emu: Speakeasy) -> None:
    se = explorer_cmdline_emu
    start_process(se)
    pid = next(p.pid for p in se.emu.get_processes() if p.path == EXPLORER_PATH)
    hproc = call(se, "kernel32", "OpenProcess", [0x1F0FFF, 0, pid])[0]
    assert call(se, "kernel32", "VirtualAllocEx", [hproc, 0, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE])[0]

    processes = se.get_report().processes
    assert [(p.path, p.command_line) for p in processes if p.pid == pid] == [(EXPLORER_PATH, "explorer.exe /factory")]


def test_map_view_of_file_starts_at_the_offset(file_emu: Speakeasy) -> None:
    start_process(file_emu)
    name = alloc(file_emu, b"c:\\data.bin\x00")
    hfile, _ = call(file_emu, "kernel32", "CreateFileA", [name, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0])
    hmap, _ = call(file_emu, "kernel32", "CreateFileMappingA", [hfile, 0, 0x02, 0, 0, 0])
    view, _ = call(file_emu, "kernel32", "MapViewOfFile", [hmap, FILE_MAP_READ, 0, 0x10000, 0])
    assert file_emu.mem_read(view, 4) == struct.pack("<I", 0x4000)


def test_map_view_of_file_ignores_the_file_pointer(file_emu: Speakeasy) -> None:
    start_process(file_emu)
    name = alloc(file_emu, b"c:\\data.bin\x00")
    hfile, _ = call(file_emu, "kernel32", "CreateFileA", [name, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0])
    buf = alloc(file_emu, b"\xcc" * 4)
    read = alloc(file_emu, b"\xcc" * 4)
    assert call(file_emu, "kernel32", "ReadFile", [hfile, buf, 4, read, 0])[0]
    hmap, _ = call(file_emu, "kernel32", "CreateFileMappingA", [hfile, 0, 0x02, 0, 0, 0])
    for _ in range(2):
        view, _ = call(file_emu, "kernel32", "MapViewOfFile", [hmap, FILE_MAP_READ, 0, 0, 0])
        assert file_emu.mem_read(view, 8) == struct.pack("<II", 0, 1)
    assert call(file_emu, "kernel32", "ReadFile", [hfile, buf, 4, read, 0])[0]
    assert file_emu.mem_read(buf, 4) == struct.pack("<I", 1)


@pytest.mark.parametrize(
    "alloc_api, alloc_argv, realloc_api, realloc_argv",
    [
        ("HeapAlloc", lambda h: [h, 0, 0x3000], "HeapReAlloc", lambda h, p: [h, 0, p, 0x10]),
        ("LocalAlloc", lambda h: [0, 0x3000], "LocalReAlloc", lambda h, p: [p, 0x10, 0]),
    ],
)
def test_shrinking_realloc_copies_only_the_new_size(
    dll_emu: Speakeasy,
    alloc_api: str,
    alloc_argv: Callable[[int], list[int]],
    realloc_api: str,
    realloc_argv: Callable[[int, int], list[int]],
) -> None:
    start_process(dll_emu)
    heap, _ = call(dll_emu, "kernel32", "GetProcessHeap", [])
    old, _ = call(dll_emu, "kernel32", alloc_api, alloc_argv(heap))
    dll_emu.mem_write(old, bytes(range(256)) * 0x30)
    neighbor, _ = call(dll_emu, "kernel32", alloc_api, alloc_argv(heap))
    dll_emu.mem_write(neighbor, b"\xee" * 0x3000)
    new, _ = call(dll_emu, "kernel32", realloc_api, realloc_argv(heap, old))
    assert new
    assert dll_emu.mem_read(new, 0x10) == bytes(range(0x10))
    assert dll_emu.mem_read(neighbor, 0x3000) == b"\xee" * 0x3000


def test_heap_allocations_larger_than_the_x86_address_space_return_null(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    heap, _ = call(dll_emu, "kernel32", "GetProcessHeap", [])
    block, _ = call(dll_emu, "kernel32", "HeapAlloc", [heap, 0, 0x10])
    assert call(dll_emu, "kernel32", "HeapAlloc", [heap, 0, 0x90000000])[0] == 0
    assert call(dll_emu, "kernel32", "HeapReAlloc", [heap, 0, block, 0x90000000])[0] == 0
    assert call(dll_emu, "kernel32", "LocalAlloc", [0, 0x90000000])[0] == 0
    assert call(dll_emu, "kernel32", "GlobalAlloc", [0, 0x90000000])[0] == 0
    assert call(dll_emu, "kernel32", "VirtualAlloc", [0, 0x90000000, 0x3000, 0x04])[0] == 0


@pytest.mark.parametrize(
    "api, path, cw",
    [
        ("GetSystemDirectoryA", "C:\\Windows\\system32", 1),
        ("GetSystemDirectoryW", "C:\\Windows\\system32", 2),
        ("GetWindowsDirectoryA", "C:\\Windows", 1),
        ("GetWindowsDirectoryW", "C:\\Windows", 2),
        ("GetSystemWindowsDirectoryA", "C:\\Windows", 1),
        ("GetSystemWindowsDirectoryW", "C:\\Windows", 2),
    ],
)
def test_system_directory_returns_length_without_nul(dll_emu: Speakeasy, api: str, path: str, cw: int) -> None:
    start_process(dll_emu)
    encoding = "utf-16le" if cw == 2 else "latin-1"
    rv, _ = call(dll_emu, "kernel32", api, [0, 0])
    assert rv == len(path) + 1
    buf = alloc(dll_emu, b"\xcc" * 520)
    rv, _ = call(dll_emu, "kernel32", api, [buf, 260])
    assert rv == len(path)
    assert dll_emu.mem_read(buf, (len(path) + 1) * cw) == (path + "\0").encode(encoding)


CP_UTF7 = 65000


@pytest.mark.parametrize("text", ["abc", "café"])
def test_wide_char_to_multi_byte_returns_bytes_written(dll_emu: Speakeasy, text: str) -> None:
    start_process(dll_emu)
    expected = (text + "\0").encode("utf-8")
    src = alloc(dll_emu, (text + "\0").encode("utf-16le"))
    need, _ = call(dll_emu, "kernel32", "WideCharToMultiByte", [CP_UTF8, 0, src, 0xFFFFFFFF, 0, 0, 0, 0])
    assert need == len(expected)
    dst = alloc(dll_emu, b"\xcc" * 260)
    rv, _ = call(dll_emu, "kernel32", "WideCharToMultiByte", [CP_UTF8, 0, src, 0xFFFFFFFF, dst, 260, 0, 0])
    assert rv == len(expected)
    assert dll_emu.mem_read(dst, len(expected) + 1) == expected + b"\xcc"


@pytest.mark.parametrize("size", [2, 3])
def test_wide_char_to_multi_byte_fills_a_small_buffer_and_fails(dll_emu: Speakeasy, size: int) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, "abc\0".encode("utf-16le"))
    dst = alloc(dll_emu, b"\xcc" * 8)
    rv, _ = call(dll_emu, "kernel32", "WideCharToMultiByte", [CP_UTF8, 0, src, 0xFFFFFFFF, dst, size, 0, 0])
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INSUFFICIENT_BUFFER
    assert dll_emu.mem_read(dst, 8) == b"abc"[:size] + b"\xcc" * (8 - size)


@pytest.mark.parametrize("text, used_default", [("abc", 0), ("a\u4e00c", 1)])
def test_wide_char_to_multi_byte_writes_lp_used_default_char(dll_emu: Speakeasy, text: str, used_default: int) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, (text + "\0").encode("utf-16le"))
    used = alloc(dll_emu, b"\xcc" * 4)
    rv, _ = call(dll_emu, "kernel32", "WideCharToMultiByte", [CP_ACP, 0, src, 0xFFFFFFFF, 0, 0, 0, used])
    assert rv == 4
    assert dll_emu.mem_read(used, 4) == used_default.to_bytes(4, "little")


@pytest.mark.parametrize("code_page", [CP_UTF7, CP_UTF8])
def test_wide_char_to_multi_byte_fails_with_lp_used_default_char_for_utf(dll_emu: Speakeasy, code_page: int) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, "abc\0".encode("utf-16le"))
    used = alloc(dll_emu, b"\xcc" * 4)
    rv, _ = call(dll_emu, "kernel32", "WideCharToMultiByte", [code_page, 0, src, 0xFFFFFFFF, 0, 0, 0, used])
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_PARAMETER
    assert dll_emu.mem_read(used, 4) == b"\xcc" * 4


@pytest.mark.parametrize("count, text", [(5, "hello"), (5, "café")])
def test_multi_byte_to_wide_char_counts_only_the_given_bytes(dll_emu: Speakeasy, count: int, text: str) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, (text + " world\0").encode("utf-8"))
    need, _ = call(dll_emu, "kernel32", "MultiByteToWideChar", [CP_UTF8, 0, src, count, 0, 0])
    assert need == len(text)
    dst = alloc(dll_emu, b"\xcc" * 64)
    rv, _ = call(dll_emu, "kernel32", "MultiByteToWideChar", [CP_UTF8, 0, src, count, dst, need])
    assert rv == len(text)
    assert dll_emu.mem_read(dst, 2 * len(text) + 2) == text.encode("utf-16le") + b"\xcc\xcc"


@pytest.mark.parametrize("count", [5, 0xFFFFFFFF])
def test_multi_byte_to_wide_char_fills_a_small_buffer_and_fails(dll_emu: Speakeasy, count: int) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, b"hello\0")
    dst = alloc(dll_emu, b"\xcc" * 16)
    rv, _ = call(dll_emu, "kernel32", "MultiByteToWideChar", [CP_UTF8, 0, src, count, dst, 3])
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INSUFFICIENT_BUFFER
    assert dll_emu.mem_read(dst, 16) == "hel".encode("utf-16le") + b"\xcc" * 10


def encode(text: str, cw: int) -> bytes:
    return text.encode("utf-16le" if cw == 2 else "latin-1")


@pytest.mark.parametrize("api, cw", [("ExpandEnvironmentStringsA", 1), ("ExpandEnvironmentStringsW", 2)])
@pytest.mark.parametrize(
    "src, expanded",
    [
        ("%windir%\\x.exe", "C:\\Windows\\x.exe"),
        ("%WINDIR%\\%ComSpec%", "C:\\Windows\\C:\\Windows\\system32\\cmd.exe"),
        ("no vars", "no vars"),
    ],
)
def test_expand_environment_strings_returns_size_with_nul(
    dll_emu: Speakeasy, api: str, cw: int, src: str, expanded: str
) -> None:
    lp_src = alloc(dll_emu, encode(src + "\0", cw))
    need, _ = call(dll_emu, "kernel32", api, [lp_src, 0, 0])
    assert need == len(expanded) + 1
    dst = alloc(dll_emu, b"\xcc" * 0x100)
    rv, _ = call(dll_emu, "kernel32", api, [lp_src, dst, 4])
    assert rv == need
    assert dll_emu.mem_read(dst, 0x100) == b"\xcc" * 0x100
    rv, displays = call(dll_emu, "kernel32", api, [lp_src, dst, need])
    assert rv == need
    assert displays["lpDst"] == expanded
    assert dll_emu.mem_read(dst, need * cw + 1) == encode(expanded + "\0", cw) + b"\xcc"


@pytest.mark.parametrize(
    "api, cw",
    [("GetEnvironmentStrings", 1), ("GetEnvironmentStringsA", 1), ("GetEnvironmentStringsW", 2)],
)
def test_environment_strings_is_a_double_nul_terminated_block(dll_emu: Speakeasy, api: str, cw: int) -> None:
    env = dll_emu.emu.get_env()
    block = encode("".join(f"{k}={v}\0" for k, v in env.items()) + "\0", cw)
    ptr, _ = call(dll_emu, "kernel32", api, [])
    assert dll_emu.mem_read(ptr, len(block)) == block


def test_free_environment_strings_frees_only_an_environment_block(dll_emu: Speakeasy) -> None:
    other = alloc(dll_emu, b"\xcc" * 0x10)
    assert call(dll_emu, "kernel32", "FreeEnvironmentStringsW", [other + 4])[0]
    assert not dll_emu.emu.get_address_map(other).free

    block, _ = call(dll_emu, "kernel32", "GetEnvironmentStringsW", [])
    assert call(dll_emu, "kernel32", "FreeEnvironmentStringsW", [block])[0]
    mm = dll_emu.emu.get_address_map(block)
    assert mm is None or mm.free


@pytest.mark.parametrize("cw", [1, 2])
def test_lstrcat_ends_with_a_full_nul(dll_emu: Speakeasy, cw: int) -> None:
    api = "lstrcatW" if cw == 2 else "lstrcatA"
    dst = alloc(dll_emu, encode("A\0", cw) + b"\xcc" * 16)
    src = alloc(dll_emu, encode("BC\0", cw))
    rv, _ = call(dll_emu, "kernel32", api, [dst, src])
    assert rv == dst
    assert dll_emu.mem_read(dst, 4 * cw + 1) == encode("ABC\0", cw) + b"\xcc"


@pytest.mark.parametrize(
    "api, extra, expected",
    [("lstrcpy", [], "BCD"), ("lstrcpyn", [3], "BC"), ("lstrcat", [], "ABCD")],
)
def test_lstr_exports_without_suffix_write_ansi(dll_emu: Speakeasy, api: str, extra: list[int], expected: str) -> None:
    dst = alloc(dll_emu, b"A\0" + b"\xcc" * 16)
    src = alloc(dll_emu, b"BCD\0")
    rv, _ = call(dll_emu, "kernel32", api, [dst, src, *extra])
    assert rv == dst
    assert dll_emu.mem_read(dst, len(expected) + 2) == expected.encode() + b"\0\xcc"


@pytest.mark.parametrize("api, s1", [("lstrcmp", b"abc\0X"), ("lstrcmpi", b"ABC\0X")])
def test_lstrcmp_exports_without_suffix_read_ansi(dll_emu: Speakeasy, api: str, s1: bytes) -> None:
    rv, _ = call(dll_emu, "kernel32", api, [alloc(dll_emu, s1), alloc(dll_emu, b"abc\0Y")])
    assert rv == 0


@pytest.mark.parametrize("api, cw", [("lstrcmpA", 1), ("lstrcmpW", 2), ("lstrcmpiA", 1), ("lstrcmpiW", 2)])
@pytest.mark.parametrize("null1, null2, expected", [(True, True, 0), (True, False, -1), (False, True, 1)])
def test_lstrcmp_sorts_a_null_string_first(
    dll_emu: Speakeasy, api: str, cw: int, null1: bool, null2: bool, expected: int
) -> None:
    s = alloc(dll_emu, encode("before\0", cw))
    rv, _ = call(dll_emu, "kernel32", api, [0 if null1 else s, 0 if null2 else s])
    assert rv == expected


def test_lstrlen_w_counts_a_lone_surrogate(dll_emu: Speakeasy) -> None:
    s = alloc(dll_emu, encode("C:\\a", 2) + b"\x00\xd8" + encode(".txt\0", 2))
    rv, _ = call(dll_emu, "kernel32", "lstrlenW", [s])
    assert rv == 9


def test_terminate_process_returns_true(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    app = alloc(dll_emu, b"c:\\Windows\\system32\\cmd.exe\x00")
    si = alloc(dll_emu, b"\x00" * 0x44)
    pi = alloc(dll_emu, b"\x00" * 0x10)
    ok, _ = call(dll_emu, "kernel32", "CreateProcessA", [app, 0, 0, 0, 0, 0, 0, 0, si, pi])
    assert ok
    hproc = struct.unpack("<I", dll_emu.mem_read(pi, 4))[0]
    rv, _ = call(dll_emu, "kernel32", "TerminateProcess", [hproc, 0])
    assert rv is True


@pytest.mark.parametrize("cmdline", [b'"" "C:\\Windows\\system32\\sample" myarg1', b"   "])
def test_create_process_without_program_name_fails(dll_emu: Speakeasy, cmdline: bytes) -> None:
    start_process(dll_emu)
    cmd = alloc(dll_emu, cmdline + b"\x00")
    si = alloc(dll_emu, b"\x00" * 0x44)
    pi = alloc(dll_emu, b"\xcc" * 0x10)
    ok, _ = call(dll_emu, "kernel32", "CreateProcessA", [0, cmd, 0, 0, 0, 0, 0, 0, si, pi])
    assert ok == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_FILE_NOT_FOUND
    assert dll_emu.mem_read(pi, 0x10) == b"\xcc" * 0x10
    assert dll_emu.emu.child_processes == []


@pytest.mark.parametrize(
    "app, cmdline, error",
    [
        (b"c:\\programdata\\mydir\\", None, windefs.ERROR_ACCESS_DENIED),
        (None, b'"c:\\programdata\\mydir\\sub dir\\" -x', windefs.ERROR_FILE_NOT_FOUND),
    ],
)
def test_create_process_of_a_directory_fails(
    dll_emu: Speakeasy, app: bytes | None, cmdline: bytes | None, error: int
) -> None:
    assert dll_emu.emu is not None
    start_process(dll_emu)
    app_addr = alloc(dll_emu, app + b"\x00") if app else 0
    cmd_addr = alloc(dll_emu, cmdline + b"\x00") if cmdline else 0
    si = alloc(dll_emu, b"\x00" * 0x44)
    pi = alloc(dll_emu, b"\xcc" * 0x10)
    ok, _ = call(dll_emu, "kernel32", "CreateProcessA", [app_addr, cmd_addr, 0, 0, 0, 0, 0, 0, si, pi])
    assert ok == 0
    assert dll_emu.emu.get_last_error() == error
    assert dll_emu.mem_read(pi, 0x10) == b"\xcc" * 0x10
    assert dll_emu.emu.child_processes == []


def test_create_process_of_a_file_whose_host_file_is_missing_fails(
    config: dict[str, Any], load_test_bin: Callable[[str], bytes], tmp_path: Path
) -> None:
    missing = str(tmp_path / "missing.exe")
    config["filesystem"]["files"].insert(0, {"mode": "full_path", "emu_path": "c:\\child.exe", "path": missing})
    for se in load_emu(config, load_test_bin("dll_test_x86.dll.xz")):
        start_process(se)
        app = alloc(se, b"c:\\child.exe\x00")
        si = alloc(se, b"\x00" * 0x44)
        pi = alloc(se, b"\x00" * 0x10)
        ok, _ = call(se, "kernel32", "CreateProcessA", [app, 0, 0, 0, 0, 0, 0, 0, si, pi])
        assert ok == 0
        assert se.emu.get_last_error() == windefs.ERROR_FILE_NOT_FOUND
        assert se.emu.child_processes == []


def test_win_exec_without_program_name_fails(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    cmd = alloc(dll_emu, b'"" arg\x00')
    rv, _ = call(dll_emu, "kernel32", "WinExec", [cmd, 0])
    assert rv == windefs.ERROR_FILE_NOT_FOUND


def create_suspended_child(
    se: Speakeasy,
    path: bytes = b"c:\\Windows\\system32\\cmd.exe",
    dll: str = "kernel32",
    api: str = "CreateProcessA",
) -> tuple[int, int]:
    start_process(se)
    app = alloc(se, path + b"\x00")
    si = alloc(se, b"\x00" * 0x44)
    pi = alloc(se, b"\x00" * 0x10)
    argv = [app, 0, 0, 0, 0, PROCESS_CREATION_FLAGS.CREATE_SUSPENDED, 0, 0, si, pi]
    if dll == "advapi32":
        argv.insert(0, 0)
    ok, _ = call(se, dll, api, argv)
    assert ok
    hproc, hthread = struct.unpack("<II", se.mem_read(pi, 8))
    return hproc, hthread


def get_thread_context(se: Speakeasy, hthread: int) -> int:
    """Get the address of a CONTEXT with the integer registers of a thread."""
    context = alloc(se, struct.pack("<I", thread_context.CONTEXT_i386 | thread_context.CONTEXT_INTEGER) + bytes(0x2C8))
    assert call(se, "kernel32", "GetThreadContext", [hthread, context])[0]
    return context


def get_entry(se: Speakeasy, hthread: int) -> int:
    """Get the start address that Eax gives in the context of a new thread, as an injector reads it."""
    (eax,) = struct.unpack("<I", se.mem_read(get_thread_context(se, hthread) + 0xB0, 4))
    return eax


def put_code_at_entry(se: Speakeasy, hthread: int) -> None:
    """Put code at the start address of a suspended child, and do not mark the child as modified."""
    se.mem_write(get_entry(se, hthread), b"\x90" * 4)


def test_resume_thread_leaves_an_unmodified_child_for_child_emulation(dll_emu: Speakeasy) -> None:
    _, hthread = create_suspended_child(dll_emu)
    put_code_at_entry(dll_emu, hthread)
    queued = len(dll_emu.emu.run_queue)
    rv, _ = call(dll_emu, "kernel32", "ResumeThread", [hthread])
    assert rv == 1
    assert len(dll_emu.emu.run_queue) == queued
    assert len(dll_emu.emu.child_processes) == 1


@pytest.mark.parametrize("dll, api", [("kernel32", "CreateProcessA"), ("advapi32", "CreateProcessAsUserA")])
def test_resume_thread_runs_code_written_at_the_entry_of_the_child(dll_emu: Speakeasy, dll: str, api: str) -> None:
    hproc, hthread = create_suspended_child(dll_emu, dll=dll, api=api)
    child = dll_emu.emu.child_processes[0]
    entry = get_entry(dll_emu, hthread)
    data = alloc(dll_emu, b"\x90" * 4)
    ok, _ = call(dll_emu, "kernel32", "WriteProcessMemory", [hproc, entry, data, 4, 0])
    assert ok
    assert call(dll_emu, "kernel32", "ResumeThread", [hthread])[0] == 1
    run = dll_emu.emu.run_queue[-1]
    assert (run.start_addr, run.process_context, run.name) == (entry, child, "cmd.exe")
    assert dll_emu.emu.child_processes == []


def test_resume_thread_does_not_run_the_headers_of_a_program_without_code(dll_emu: Speakeasy) -> None:
    # cmd.exe has no PE image in the emulated file system, so its image has headers and no code
    hproc, hthread = create_suspended_child(dll_emu)
    data = alloc(dll_emu, b"\x90" * 4)
    ok, _ = call(dll_emu, "kernel32", "WriteProcessMemory", [hproc, data + 0x100, data, 4, 0])
    assert ok
    queued = len(dll_emu.emu.run_queue)
    assert call(dll_emu, "kernel32", "ResumeThread", [hthread])[0] == 1
    assert len(dll_emu.emu.run_queue) == queued
    assert len(dll_emu.emu.child_processes) == 1


def test_resume_thread_leaves_a_modified_child_without_a_start_address_for_child_emulation(
    dll_emu: Speakeasy, load_test_bin: Callable[[str], bytes]
) -> None:
    dll_emu.emu.fileman.add_existing_file("c:\\child.exe", load_test_bin("child_x86.exe.xz"))
    hproc, hthread = create_suspended_child(dll_emu, b"c:\\child.exe")
    data = alloc(dll_emu, b"\x90" * 4)
    ok, _ = call(dll_emu, "kernel32", "WriteProcessMemory", [hproc, data + 0x100, data, 4, 0])
    assert ok
    queued = len(dll_emu.emu.run_queue)
    call(dll_emu, "kernel32", "ResumeThread", [hthread])
    assert len(dll_emu.emu.run_queue) == queued
    assert [p.path for p in dll_emu.emu.child_processes] == ["c:\\child.exe"]


def write_with_nt_write_virtual_memory(se: Speakeasy, hproc: int, hthread: int) -> None:
    data = alloc(se, b"\x90" * 4)
    rv, _ = call(se, "ntdll", "NtWriteVirtualMemory", [hproc, data + 0x100, data, 4, 0])
    assert rv == 0


def set_context_with(dll: str, api: str) -> Callable[[Speakeasy, int, int], None]:
    def change(se: Speakeasy, hproc: int, hthread: int) -> None:
        rv, _ = call(se, dll, api, [hthread, get_thread_context(se, hthread)])
        assert rv == (0 if dll == "ntdll" else 1)

    return change


def map_view_with_nt_map_view_of_section(se: Speakeasy, hproc: int, hthread: int) -> None:
    phnd = alloc(se, b"\x00" * 4)
    size = alloc(se, struct.pack("<Q", 0x1000))
    rv, _ = call(se, "ntdll", "NtCreateSection", [phnd, 0xF001F, 0, size, 0x40, 0x8000000, 0])
    assert rv == 0
    (hsect,) = struct.unpack("<I", se.mem_read(phnd, 4))
    base = alloc(se, b"\x00" * 4)
    view_size = alloc(se, b"\x00" * 4)
    rv, _ = call(se, "ntdll", "NtMapViewOfSection", [hsect, hproc, base, 0, 0, 0, view_size, 1, 0, 0x40])
    assert rv == 0


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(write_with_nt_write_virtual_memory, id="NtWriteVirtualMemory"),
        pytest.param(set_context_with("ntdll", "NtSetContextThread"), id="NtSetContextThread"),
        pytest.param(set_context_with("kernel32", "Wow64SetThreadContext"), id="Wow64SetThreadContext"),
        pytest.param(map_view_with_nt_map_view_of_section, id="NtMapViewOfSection"),
    ],
)
def test_resume_thread_starts_a_child_after_an_ntdll_change(
    dll_emu: Speakeasy, change: Callable[[Speakeasy, int, int], None]
) -> None:
    hproc, hthread = create_suspended_child(dll_emu)
    child = dll_emu.emu.child_processes[0]
    put_code_at_entry(dll_emu, hthread)
    change(dll_emu, hproc, hthread)
    queued = len(dll_emu.emu.run_queue)
    call(dll_emu, "kernel32", "ResumeThread", [hthread])
    assert len(dll_emu.emu.run_queue) == queued + 1
    assert dll_emu.emu.run_queue[-1].process_context is child


def test_nt_resume_process_starts_a_suspended_thread_of_the_process(dll_emu: Speakeasy) -> None:
    hproc, _ = create_suspended_child(dll_emu)
    child = dll_emu.emu.child_processes[0]
    code = alloc(dll_emu, b"\xc3")
    flags = ddk.THREAD_CREATE_FLAGS_CREATE_SUSPENDED
    rv, _ = call(
        dll_emu, "ntdll", "NtCreateThreadEx", [alloc(dll_emu, bytes(4)), 0, 0, hproc, code, 0, flags, 0, 0, 0, 0]
    )
    assert rv == ddk.STATUS_SUCCESS
    queued = len(dll_emu.emu.run_queue)
    assert call(dll_emu, "ntdll", "NtResumeProcess", [hproc])[0] == ddk.STATUS_SUCCESS
    assert [(r.start_addr, r.process_context) for r in dll_emu.emu.run_queue[queued:]] == [(code, child)]
    assert dll_emu.emu.child_processes == [child]


def test_nt_suspend_process_holds_the_threads_of_the_process_until_resume(dll_emu: Speakeasy) -> None:
    hproc, hthread = create_suspended_child(dll_emu)
    child = dll_emu.emu.child_processes[0]
    code = alloc(dll_emu, b"\xc3")
    rv, _ = call(dll_emu, "ntdll", "NtCreateThreadEx", [alloc(dll_emu, bytes(4)), 0, 0, hproc, code, 0, 0, 0, 0, 0, 0])
    assert rv == ddk.STATUS_SUCCESS
    queued = len(dll_emu.emu.run_queue) - 1
    assert call(dll_emu, "ntdll", "NtSuspendProcess", [hproc])[0] == ddk.STATUS_SUCCESS
    assert len(dll_emu.emu.run_queue) == queued
    assert call(dll_emu, "kernel32", "ResumeThread", [hthread])[0] == 2
    assert call(dll_emu, "ntdll", "NtResumeProcess", [hproc])[0] == ddk.STATUS_SUCCESS
    assert [(r.start_addr, r.process_context) for r in dll_emu.emu.run_queue[queued:]] == [(code, child)]


def test_map_view_into_the_current_process_does_not_start_a_child(dll_emu: Speakeasy) -> None:
    _, hthread = create_suspended_child(dll_emu)
    put_code_at_entry(dll_emu, hthread)
    map_view_with_nt_map_view_of_section(dll_emu, 0xFFFFFFFF, hthread)
    queued = len(dll_emu.emu.run_queue)
    call(dll_emu, "kernel32", "ResumeThread", [hthread])
    assert len(dll_emu.emu.run_queue) == queued


PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


@pytest.mark.parametrize(
    "flags, walks",
    [
        (CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPALL, ["Process32First", "Thread32First", "Module32First"]),
        (0x8 | 0x10, ["Module32First"]),
        (0x80000000 | 0x2, ["Process32First"]),
        (0x2 | 0x4, ["Process32FirstW", "Thread32First"]),
        (0x1 | 0x4 | 0x8, ["Thread32First", "Module32FirstW"]),
    ],
)
def test_toolhelp_snapshot_holds_every_requested_list(dll_emu: Speakeasy, flags: int, walks: list[str]) -> None:
    start_process(dll_emu)
    hsnap, _ = call(dll_emu, "kernel32", "CreateToolhelp32Snapshot", [flags, 0])
    for walk in walks:
        entry = alloc(dll_emu, b"\x00" * 0x400)
        rv, _ = call(dll_emu, "kernel32", walk, [hsnap, entry])
        assert rv, walk


def list_processes(se: Speakeasy) -> dict[int, str]:
    hsnap, _ = call(se, "kernel32", "CreateToolhelp32Snapshot", [CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPPROCESS, 0])
    entry = k32defs.PROCESSENTRY32(se.get_ptr_size(), 1)
    entry.dwSize = entry.sizeof()
    addr = alloc(se, entry.get_bytes())
    names = {}
    walk = "Process32First"
    while call(se, "kernel32", walk, [hsnap, addr])[0]:
        entry = se.mem_cast(entry, addr)
        names[entry.th32ProcessID] = bytes(entry.szExeFile).split(b"\x00")[0].decode()
        walk = "Process32Next"
    return names


@pytest.mark.parametrize(
    "first, step, width", [("Process32First", "Process32Next", 1), ("Process32FirstW", "Process32NextW", 2)]
)
def test_process32_fills_every_field(dll_emu: Speakeasy, first: str, step: str, width: int) -> None:
    start_process(dll_emu)
    hsnap, _ = call(
        dll_emu, "kernel32", "CreateToolhelp32Snapshot", [CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPPROCESS, 0]
    )
    entry = k32defs.PROCESSENTRY32(dll_emu.get_ptr_size(), width)
    size = entry.sizeof()
    addr = alloc(dll_emu, b"\x00" * size)
    parents = []
    for walk in (first, step):
        dll_emu.mem_write(addr, struct.pack("<I", size) + b"\xcc" * (size - 4))
        assert call(dll_emu, "kernel32", walk, [hsnap, addr])[0] == 1
        entry = dll_emu.mem_cast(entry, addr)
        assert entry.dwSize == size
        assert (entry.cntUsage, entry.th32DefaultHeapID, entry.th32ModuleID) == (0, 0, 0)
        assert (entry.pcPriClassBase, entry.dwFlags) == (8, 0)
        assert entry.cntThreads >= 1
        assert b"\xcc" not in bytes(entry.szExeFile)
        parents.append(entry.th32ParentProcessID)
    # System, then smss, whose parent is System
    assert parents == [0, 4]


def test_process32_lists_a_new_process_by_its_image_name(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    proc = dll_emu.emu.create_process(path="C:\\Windows\\system32\\calc.exe")
    assert list_processes(dll_emu)[proc.pid] == "calc.exe"


def test_close_handle_closes_a_toolhelp_snapshot(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    hsnap, _ = call(
        dll_emu, "kernel32", "CreateToolhelp32Snapshot", [CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPPROCESS, 0]
    )
    assert call(dll_emu, "kernel32", "CloseHandle", [hsnap])[0] == 1
    assert call(dll_emu, "kernel32", "CloseHandle", [hsnap])[0] == 0
    entry = alloc(dll_emu, struct.pack("<I", 0x128) + b"\x00" * 0x124)
    assert call(dll_emu, "kernel32", "Process32First", [hsnap, entry])[0] == 0


def switch_to_new_thread(se: Speakeasy) -> None:
    emu = se.emu
    assert emu.curr_process is not None and emu.om is not None
    t = objman.Thread(emu, stack_base=emu.stack_base, stack_commit=0x1000)
    emu.om.objects.update({t.address: t})
    emu.curr_process.threads.append(t)
    emu.curr_thread = t
    emu.init_teb(t, emu.curr_process.peb)


def test_tls_index_is_valid_in_every_thread(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    first, _ = call(dll_emu, "kernel32", "TlsAlloc", [])
    switch_to_new_thread(dll_emu)
    second, _ = call(dll_emu, "kernel32", "TlsAlloc", [])
    assert second != first
    rv, _ = call(dll_emu, "kernel32", "TlsSetValue", [first, 0x1234])
    assert rv == 1
    value, _ = call(dll_emu, "kernel32", "TlsGetValue", [first])
    assert value == 0x1234
    switch_to_new_thread(dll_emu)
    value, _ = call(dll_emu, "kernel32", "TlsGetValue", [second])
    assert value == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_SUCCESS


def test_each_process_allocates_its_own_tls_and_fls_indexes(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    parent = emu.get_current_process()

    def alloc_indexes() -> tuple[int, int]:
        return call(dll_emu, "kernel32", "TlsAlloc", [])[0], call(dll_emu, "kernel32", "FlsAlloc", [0])[0]

    assert [alloc_indexes() for _ in range(2)] == [(0, 0), (1, 1)]

    emu.set_current_process(objman.Process(emu))
    assert alloc_indexes() == (0, 0)

    emu.set_current_process(parent)
    assert alloc_indexes() == (2, 2)


@pytest.mark.parametrize("index", [5, 63, 64, 1087])
def test_tls_accepts_an_index_that_tls_alloc_did_not_return(dll_emu: Speakeasy, index: int) -> None:
    start_process(dll_emu)
    dll_emu.emu.set_last_error(0xDEAD)
    assert call(dll_emu, "kernel32", "TlsGetValue", [index])[0] == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_SUCCESS
    assert call(dll_emu, "kernel32", "TlsSetValue", [index, 0x1234])[0] == 1
    dll_emu.emu.set_last_error(0xDEAD)
    assert call(dll_emu, "kernel32", "TlsGetValue", [index])[0] == 0x1234
    assert dll_emu.emu.get_last_error() == windefs.ERROR_SUCCESS


NORM_IGNORECASE = 0x1
LCMAP_UPPERCASE = 0x200
LCMAP_SORTKEY = 0x400


def lcmap_argv(api: str, src: int, cch_src: int, dst: int, cch_dst: int, flags: int = 0) -> list[int]:
    if api == "LCMapStringEx":
        return [0, flags, src, cch_src, dst, cch_dst, 0, 0, 0]
    return [0x409, flags, src, cch_src, dst, cch_dst]


@pytest.mark.parametrize("api, cw", [("LCMapStringA", 1), ("LCMapStringW", 2), ("LCMapStringEx", 2)])
def test_lcmap_string_reads_a_nul_terminated_source(dll_emu: Speakeasy, api: str, cw: int) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, encode("hello\0", cw))
    need, _ = call(dll_emu, "kernel32", api, lcmap_argv(api, src, 0xFFFFFFFF, 0, 0))
    assert need == 6
    dst = alloc(dll_emu, b"\xcc" * 32)
    rv, _ = call(dll_emu, "kernel32", api, lcmap_argv(api, src, 0xFFFFFFFF, dst, 2))
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INSUFFICIENT_BUFFER
    assert dll_emu.mem_read(dst, 32) == b"\xcc" * 32
    rv, _ = call(dll_emu, "kernel32", api, lcmap_argv(api, src, 0xFFFFFFFF, dst, 16))
    assert rv == 6
    assert dll_emu.mem_read(dst, 6 * cw + 1) == encode("hello\0", cw) + b"\xcc"


@pytest.mark.parametrize("api, cw", [("LCMapStringA", 1), ("LCMapStringW", 2), ("LCMapStringEx", 2)])
@pytest.mark.parametrize("flags", [NORM_IGNORECASE, NORM_IGNORECASE | LCMAP_UPPERCASE])
def test_lcmap_string_rejects_ignorecase_without_sortkey(dll_emu: Speakeasy, api: str, cw: int, flags: int) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, encode("hello\0", cw))
    dst = alloc(dll_emu, b"\xcc" * 32)
    rv, _ = call(dll_emu, "kernel32", api, lcmap_argv(api, src, 6, dst, 16, flags))
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_FLAGS
    assert dll_emu.mem_read(dst, 32) == b"\xcc" * 32


@pytest.mark.parametrize("api, cw", [("LCMapStringA", 1), ("LCMapStringW", 2), ("LCMapStringEx", 2)])
@pytest.mark.parametrize("flags", [NORM_IGNORECASE | LCMAP_SORTKEY, LCMAP_UPPERCASE])
def test_lcmap_string_accepts_valid_flags(dll_emu: Speakeasy, api: str, cw: int, flags: int) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, encode("hello\0", cw))
    dst = alloc(dll_emu, b"\xcc" * 32)
    rv, _ = call(dll_emu, "kernel32", api, lcmap_argv(api, src, 6, dst, 16, flags))
    assert rv == 6
    assert dll_emu.mem_read(dst, 6 * cw + 1) == encode("hello\0", cw) + b"\xcc"


def test_lcmap_string_checks_the_source_before_the_flags(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    src = alloc(dll_emu, encode("hello\0", 2))
    dst = alloc(dll_emu, b"\xcc" * 32)
    rv, _ = call(dll_emu, "kernel32", "LCMapStringW", lcmap_argv("LCMapStringW", 0, 0, dst, 16, NORM_IGNORECASE))
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_PARAMETER
    rv, _ = call(dll_emu, "kernel32", "LCMapStringW", lcmap_argv("LCMapStringW", src, 6, 0, 0, NORM_IGNORECASE))
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_FLAGS


@pytest.mark.parametrize("api, cw", [("GetStringTypeA", 1), ("GetStringTypeW", 2)])
def test_get_string_type_reads_a_nul_terminated_source(dll_emu: Speakeasy, api: str, cw: int) -> None:
    src = alloc(dll_emu, encode("a1\0", cw))
    out = alloc(dll_emu, b"\xcc" * 16)
    argv = [1, src, 0xFFFFFFFF, out]
    if api == "GetStringTypeA":
        argv = [0x409, *argv]
    rv, _ = call(dll_emu, "kernel32", api, argv)
    assert rv == 1
    assert dll_emu.mem_read(out, 8) == struct.pack("<HHH", 0x382, 0x284, 0x20) + b"\xcc\xcc"


GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS = 0x4
GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT = 0x2


def test_get_module_handle_ex_from_address_finds_the_image(dll_emu: Speakeasy) -> None:
    base = dll_emu.emu.modules[0].base
    out = alloc(dll_emu, b"\x00" * 4)
    flags = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT
    rv, displays = call(dll_emu, "kernel32", "GetModuleHandleExA", [flags, base + 0x1000, out])
    assert rv
    assert dll_emu.mem_read(out, 4) == struct.pack("<I", base)
    assert displays["lpModuleName"] == hex(base + 0x1000)


@pytest.mark.parametrize("api, cw", [("GetModuleFileNameA", 1), ("GetModuleFileNameW", 2)])
def test_get_module_file_name_without_a_current_module(dll_emu: Speakeasy, api: str, cw: int) -> None:
    assert dll_emu.emu.get_current_module() is None
    name = alloc(dll_emu, b"kernel32.dll\x00")
    hmod, _ = call(dll_emu, "kernel32", "GetModuleHandleA", [name])
    buf = alloc(dll_emu, b"\xcc" * 0x400)
    rv, displays = call(dll_emu, "kernel32", api, [hmod, buf, 0x200])
    path = displays["lpFilename"]
    assert path.lower().endswith("kernel32.dll")
    assert rv == len(path)
    assert dll_emu.mem_read(buf, (rv + 1) * cw) == encode(path + "\0", cw)


def test_get_module_handle_finds_the_image_by_its_full_path(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    buf = alloc(dll_emu, b"\xcc" * 0x400)
    call(dll_emu, "kernel32", "GetModuleFileNameW", [0, buf, 0x200])
    rv, _ = call(dll_emu, "kernel32", "GetModuleHandleW", [buf])
    assert rv == call(dll_emu, "kernel32", "GetModuleHandleW", [0])[0]


def test_get_module_handle_finds_a_system_module_by_its_full_path(dll_emu: Speakeasy) -> None:
    kernel32 = call(dll_emu, "kernel32", "GetModuleHandleA", [alloc(dll_emu, b"kernel32\x00")])[0]
    buf = alloc(dll_emu, b"\xcc" * 0x400)
    _, displays = call(dll_emu, "kernel32", "GetModuleFileNameA", [kernel32, buf, 0x200])
    path = displays["lpFilename"]
    assert call(dll_emu, "kernel32", "GetModuleHandleA", [buf])[0] == kernel32
    upper = alloc(dll_emu, path.upper().encode() + b"\x00")
    assert call(dll_emu, "kernel32", "GetModuleHandleA", [upper])[0] == kernel32
    no_ext = alloc(dll_emu, path[: -len(".dll")].encode() + b"\x00")
    assert call(dll_emu, "kernel32", "GetModuleHandleA", [no_ext])[0] == kernel32
    other = alloc(dll_emu, b"C:\\other\\kernel32.dll\x00")
    assert call(dll_emu, "kernel32", "GetModuleHandleA", [other])[0] == 0


@pytest.mark.parametrize("api, cw", [("GetModuleFileNameA", 1), ("GetModuleFileNameW", 2)])
@pytest.mark.parametrize("room", ["no_nul", "small"])
def test_get_module_file_name_truncates_in_characters(dll_emu: Speakeasy, api: str, cw: int, room: str) -> None:
    start_process(dll_emu)
    buf = alloc(dll_emu, b"\xcc" * 0x400)
    rv, displays = call(dll_emu, "kernel32", api, [0, buf, 0x200])
    path = displays["lpFilename"]
    n = len(path) if room == "no_nul" else 5
    buf = alloc(dll_emu, b"\xcc" * 0x400)
    rv, _ = call(dll_emu, "kernel32", api, [0, buf, n])
    assert rv == n
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INSUFFICIENT_BUFFER
    assert dll_emu.mem_read(buf, n * cw + 1) == encode(path[: n - 1] + "\0", cw) + b"\xcc"


@pytest.mark.parametrize("api, cw", [("GetFullPathNameA", 1), ("GetFullPathNameW", 2)])
@pytest.mark.parametrize(
    "path, part",
    [("C:\\dir\\file.txt", "file.txt"), ("C:\\dir\\file", "file"), ("C:\\a\\a", "a"), ("C:\\dir\\", None)],
)
def test_get_full_path_name_sizes_and_file_part(
    dll_emu: Speakeasy, api: str, cw: int, path: str, part: str | None
) -> None:
    src = alloc(dll_emu, encode(path + "\0", cw))
    need, _ = call(dll_emu, "kernel32", api, [src, 0, 0, 0])
    assert need == len(path) + 1
    buf = alloc(dll_emu, b"\xcc" * 0x100)
    file_part = alloc(dll_emu, b"\xef\xbe\xad\xde")
    rv, _ = call(dll_emu, "kernel32", api, [src, len(path), buf, file_part])
    assert rv == need
    assert dll_emu.mem_read(buf, 0x100) == b"\xcc" * 0x100
    rv, _ = call(dll_emu, "kernel32", api, [src, need, buf, file_part])
    assert rv == len(path)
    assert dll_emu.mem_read(buf, need * cw) == encode(path + "\0", cw)
    ptr = struct.unpack("<I", dll_emu.mem_read(file_part, 4))[0]
    if part is None:
        assert ptr == 0
    else:
        assert ptr == buf + (len(path) - len(part)) * cw


@pytest.mark.parametrize("byte", [0x81, 0xE0])
def test_code_page_1252_has_no_lead_bytes(dll_emu: Speakeasy, byte: int) -> None:
    acp, _ = call(dll_emu, "kernel32", "GetACP", [])
    assert acp == 1252
    rv, _ = call(dll_emu, "kernel32", "IsDBCSLeadByte", [byte])
    assert not rv


@pytest.mark.parametrize(
    "perms, protect",
    [
        (common.PERM_MEM_READ, PAGE_PROTECTION_FLAGS.PAGE_READONLY),
        (common.PERM_MEM_RW, PAGE_PROTECTION_FLAGS.PAGE_READWRITE),
        (common.PERM_MEM_RX, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ),
        (common.PERM_MEM_EXEC, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE),
        (common.PERM_MEM_RWX, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READWRITE),
        (common.PERM_MEM_NONE, PAGE_PROTECTION_FLAGS.PAGE_NOACCESS),
    ],
)
def test_virtual_query_reports_the_page_protection(dll_emu: Speakeasy, perms: int, protect: int) -> None:
    addr = dll_emu.emu.mem_map(0x1000, perms=perms)
    mbi = alloc(dll_emu, b"\x00" * 28)
    rv, _ = call(dll_emu, "kernel32", "VirtualQuery", [addr, mbi, 28])
    assert rv == 28
    assert struct.unpack("<I", dll_emu.mem_read(mbi + 20, 4))[0] == protect


@pytest.mark.parametrize(
    "offset, base, size, protect",
    [
        (0x10, 0x0, 0x1000, PAGE_PROTECTION_FLAGS.PAGE_READONLY),
        (0x1010, 0x1000, 0x1000, PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READ),
        (0x3010, 0x3000, 0x1000, PAGE_PROTECTION_FLAGS.PAGE_READWRITE),
        (0x5010, 0x4000, 0x3000, PAGE_PROTECTION_FLAGS.PAGE_READONLY),
    ],
)
def test_virtual_query_reports_the_section_of_a_loaded_image(
    dll_emu: Speakeasy, offset: int, base: int, size: int, protect: int
) -> None:
    image = 0x10000000
    mbi = alloc(dll_emu, b"\x00" * 28)
    assert call(dll_emu, "kernel32", "VirtualQuery", [image + offset, mbi, 28])[0] == 28
    base_address, allocation_base, _, region_size, _, protect_field, _ = struct.unpack("<7I", dll_emu.mem_read(mbi, 28))
    assert (base_address, allocation_base, region_size, protect_field) == (image + base, image, size, protect)


def test_virtual_query_reports_free_memory_up_to_the_next_allocation(dll_emu: Speakeasy) -> None:
    gap = 0x60000000
    assert all(dll_emu.emu.get_address_map(a) is None for a in range(gap, gap + 0x10000, 0x1000))
    dll_emu.emu.mem_map(0x1000, base=gap + 0x10000)
    mbi = alloc(dll_emu, b"\x00" * 28)
    assert call(dll_emu, "kernel32", "VirtualQuery", [gap + 0x2010, mbi, 28])[0] == 28
    base_address, allocation_base, _, region_size, state, protect, _ = struct.unpack("<7I", dll_emu.mem_read(mbi, 28))
    assert (base_address, allocation_base, region_size) == (gap + 0x2000, 0, 0xE000)
    assert (state, protect) == (windefs.MEM_FREE, PAGE_PROTECTION_FLAGS.PAGE_NOACCESS)


def test_virtual_query_reports_reserved_memory(dll_emu: Speakeasy) -> None:
    base = dll_emu.emu.mem_reserve(0x3000, base=0x60000000)
    mbi = alloc(dll_emu, b"\x00" * 28)
    assert call(dll_emu, "kernel32", "VirtualQuery", [base + 0x1010, mbi, 28])[0] == 28
    base_address, allocation_base, _, region_size, state, _, _ = struct.unpack("<7I", dll_emu.mem_read(mbi, 28))
    assert (base_address, allocation_base, region_size, state) == (base + 0x1000, base, 0x2000, MEM_RESERVE)


def test_virtual_query_reports_committed_reserved_memory(dll_emu: Speakeasy) -> None:
    base = dll_emu.emu.mem_reserve(0x1000, base=0x60000000)
    dll_emu.emu.mem_map_reserve(base)
    mbi = alloc(dll_emu, b"\x00" * 28)
    assert call(dll_emu, "kernel32", "VirtualQuery", [base + 0x10, mbi, 28])[0] == 28
    base_address, _, allocation_protect, _, state, protect, _ = struct.unpack("<7I", dll_emu.mem_read(mbi, 28))
    assert (base_address, state) == (base, windefs.MEM_COMMIT)
    assert allocation_protect == protect == PAGE_PROTECTION_FLAGS.PAGE_EXECUTE_READWRITE


def test_virtual_query_rejects_addresses_above_the_application_range(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    mbi = alloc(dll_emu, b"\x00" * 28)
    assert call(dll_emu, "kernel32", "VirtualQuery", [0x7FFF0000, mbi, 28])[0] == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_PARAMETER


@pytest.mark.parametrize("current", ["pseudo", "real"])
def test_virtual_query_ex_on_the_current_process_matches_virtual_query(dll_emu: Speakeasy, current: str) -> None:
    start_process(dll_emu)
    if current == "pseudo":
        handle = 0xFFFFFFFF
    else:
        pid = call(dll_emu, "kernel32", "GetCurrentProcessId", [])[0]
        handle = call(dll_emu, "kernel32", "OpenProcess", [0x1F0FFF, 0, pid])[0]
    image = 0x10000000
    for addr in (image, image + 0x1010):
        expected = alloc(dll_emu, b"\xcc" * 28)
        assert call(dll_emu, "kernel32", "VirtualQuery", [addr, expected, 28])[0] == 28
        mbi = alloc(dll_emu, b"\xcc" * 28)
        assert call(dll_emu, "kernel32", "VirtualQueryEx", [handle, addr, mbi, 28])[0] == 28
        assert dll_emu.mem_read(mbi, 28) == dll_emu.mem_read(expected, 28)


@pytest.mark.parametrize("name, width", [("GetStartupInfoA", 1), ("GetStartupInfoW", 2)])
def test_get_startup_info_writes_the_desktop_and_title_once(dll_emu: Speakeasy, name: str, width: int) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    proc = emu.get_current_process()
    pointers = []
    for _ in range(2):
        si = k32defs.STARTUPINFO(dll_emu.get_ptr_size())
        addr = alloc(dll_emu, b"\xcc" * si.sizeof())
        call(dll_emu, "kernel32", name, [addr])
        si = dll_emu.mem_cast(si, addr)
        pointers.append((si.lpDesktop, si.lpTitle))
    assert pointers[0] == pointers[1]
    desktop, title = pointers[0]
    assert desktop and title
    assert emu.read_mem_string(desktop, width) == proc.get_desktop_name()
    assert emu.read_mem_string(title, width) == (proc.title or proc.path)


Y2K_FILETIME = 125911584000000000


@pytest.mark.parametrize(
    "fields, filetime",
    [
        ((2000, 1, 6, 1, 0, 0, 0, 0), Y2K_FILETIME),
        ((2024, 2, 4, 29, 13, 45, 30, 250), 133536879302500000),
    ],
)
def test_system_time_to_file_time_converts_the_input(
    dll_emu: Speakeasy, fields: tuple[int, ...], filetime: int
) -> None:
    st = alloc(dll_emu, struct.pack("<8H", *fields))
    ft = alloc(dll_emu, b"\x00" * 8)
    rv, _ = call(dll_emu, "kernel32", "SystemTimeToFileTime", [st, ft])
    assert rv
    assert struct.unpack("<Q", dll_emu.mem_read(ft, 8))[0] == filetime


@pytest.mark.parametrize("fields", [(2000, 13, 0, 1, 0, 0, 0, 0), (1600, 12, 0, 31, 0, 0, 0, 0)])
def test_system_time_to_file_time_rejects_a_bad_date(dll_emu: Speakeasy, fields: tuple[int, ...]) -> None:
    start_process(dll_emu)
    st = alloc(dll_emu, struct.pack("<8H", *fields))
    ft = alloc(dll_emu, b"\xcc" * 8)
    rv, _ = call(dll_emu, "kernel32", "SystemTimeToFileTime", [st, ft])
    assert not rv
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_PARAMETER
    assert dll_emu.mem_read(ft, 8) == b"\xcc" * 8


@pytest.mark.parametrize(
    "bias, utc, local",
    [
        (None, (2026, 10, 0, 25, 10, 9, 9, 206), (2026, 10, 0, 25, 10, 9, 9, 206)),
        (60, (2026, 10, 0, 25, 10, 9, 9, 206), (2026, 10, 0, 25, 9, 9, 9, 206)),
        (60, (2026, 10, 0, 25, 0, 30, 0, 0), (2026, 10, 6, 24, 23, 30, 0, 0)),
        (-120, (2026, 12, 4, 31, 23, 0, 0, 0), (2027, 1, 5, 1, 1, 0, 0, 0)),
    ],
)
def test_system_time_to_tz_specific_local_time_applies_the_bias(
    dll_emu: Speakeasy, bias: int | None, utc: tuple[int, ...], local: tuple[int, ...]
) -> None:
    tzi = 0 if bias is None else alloc(dll_emu, struct.pack("<i", bias) + b"\x00" * 168)
    st = alloc(dll_emu, struct.pack("<8H", *utc))
    out = alloc(dll_emu, b"\xcc" * 16)
    rv, _ = call(dll_emu, "kernel32", "SystemTimeToTzSpecificLocalTime", [tzi, st, out])
    assert rv == 1
    assert struct.unpack("<8H", dll_emu.mem_read(out, 16)) == local

    back = alloc(dll_emu, b"\xcc" * 16)
    rv, _ = call(dll_emu, "kernel32", "TzSpecificLocalTimeToSystemTime", [tzi, out, back])
    assert rv == 1
    assert struct.unpack("<8H", dll_emu.mem_read(back, 16)) == utc


@pytest.mark.parametrize(
    "filetime, fields",
    [
        (Y2K_FILETIME, (2000, 1, 6, 1, 0, 0, 0, 0)),
        (133536879302500000, (2024, 2, 4, 29, 13, 45, 30, 250)),
        (Y2K_FILETIME + 9_999_999, (2000, 1, 6, 1, 0, 0, 0, 999)),
        (Y2K_FILETIME + 599_999_999, (2000, 1, 6, 1, 0, 0, 59, 999)),
        (0, (1601, 1, 1, 1, 0, 0, 0, 0)),
    ],
)
def test_file_time_to_system_time_counts_weekdays_from_sunday(
    dll_emu: Speakeasy, filetime: int, fields: tuple[int, ...]
) -> None:
    ft = alloc(dll_emu, struct.pack("<Q", filetime))
    st = alloc(dll_emu, b"\x00" * 16)
    rv, _ = call(dll_emu, "kernel32", "FileTimeToSystemTime", [ft, st])
    assert rv
    assert struct.unpack("<8H", dll_emu.mem_read(st, 16)) == fields


@pytest.mark.parametrize(
    "api, argv",
    [
        ("WriteProcessMemory", lambda buf: [0x9999, buf, buf, 4, 0]),
        ("ReadProcessMemory", lambda buf: [0x9999, buf, buf, 4, 0]),
        ("CreateRemoteThread", lambda buf: [0x9999, 0, 0, buf, 0, 0, 0]),
        ("VirtualProtectEx", lambda buf: [0x9999, buf, 4, PAGE_PROTECTION_FLAGS.PAGE_READWRITE, buf]),
    ],
)
def test_unknown_process_handle_is_invalid(dll_emu: Speakeasy, api: str, argv: Callable[[int], list[int]]) -> None:
    start_process(dll_emu)
    buf = alloc(dll_emu, b"\x00" * 16)
    rv, _ = call(dll_emu, "kernel32", api, argv(buf))
    assert not rv
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_HANDLE


@pytest.mark.parametrize("api", ["OpenMutexA", "OpenMutexW"])
def test_open_mutex_without_a_name_fails(dll_emu: Speakeasy, api: str) -> None:
    start_process(dll_emu)
    rv, _ = call(dll_emu, "kernel32", api, [0x1F0001, 0, 0])
    assert rv == 0
    assert dll_emu.emu.get_last_error() == windefs.ERROR_INVALID_PARAMETER


@pytest.mark.parametrize("cw", ["A", "W"])
def test_open_event_opens_a_named_event(dll_emu: Speakeasy, cw: str) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    name = alloc(dll_emu, "Global\\evt\x00".encode("utf-16le" if cw == "W" else "latin-1"))
    created, _ = call(dll_emu, "kernel32", f"CreateEvent{cw}", [0, 1, 0, name])

    assert call(dll_emu, "kernel32", f"OpenEvent{cw}", [0x1F0003, 0, 0])[0] == 0
    assert emu.get_last_error() == windefs.ERROR_INVALID_PARAMETER

    emu.set_last_error(windefs.ERROR_SUCCESS)
    opened, _ = call(dll_emu, "kernel32", f"OpenEvent{cw}", [0x1F0003, 0, name])
    assert emu.get_object_from_handle(opened) is emu.get_object_from_handle(created)
    assert emu.get_last_error() == windefs.ERROR_SUCCESS


@pytest.mark.parametrize("feature, present", [(10, 1), (42, 0)])
def test_is_processor_feature_present_knows_unlisted_features(dll_emu: Speakeasy, feature: int, present: int) -> None:
    rv, _ = call(dll_emu, "kernel32", "IsProcessorFeaturePresent", [feature])
    assert rv == present


def test_get_tick_count64_sets_the_high_half_on_x86(dll_emu: Speakeasy) -> None:
    emu = dll_emu.emu
    k32, _ = emu.get_api_handler("kernel32", "GetTickCount64")
    k32.tick_counter = 0x1_0000_0000
    emu.reg_write(e_arch.X86_REG_EDX, 0xDEADBEEF)
    rv, _ = call(dll_emu, "kernel32", "GetTickCount64", [])
    assert rv == 20
    assert emu.reg_read(e_arch.X86_REG_EDX) == 1


VER_MINORVERSION = 0x1
VER_MAJORVERSION = 0x2
VER_SERVICEPACKMAJOR = 0x20
VER_EQUAL = 1
VER_GREATER_EQUAL = 3
ERROR_OLD_WIN_VERSION = 1150


def ver_set_condition_mask(se: Speakeasy, mask: int, type_mask: int, condition: int) -> int:
    emu = se.emu
    emu.reg_write(e_arch.X86_REG_EDX, 0xDEADBEEF)
    rv, _ = call(se, "kernel32", "VerSetConditionMask", [mask & 0xFFFFFFFF, mask >> 32, type_mask, condition])
    return emu.reg_read(e_arch.X86_REG_EDX) << 32 | rv


def test_ver_set_condition_mask_puts_the_condition_in_the_slot_of_the_type(dll_emu: Speakeasy) -> None:
    mask = ver_set_condition_mask(dll_emu, 0, VER_MAJORVERSION, VER_GREATER_EQUAL)
    assert mask == VER_GREATER_EQUAL << 3
    mask = ver_set_condition_mask(dll_emu, mask, VER_MINORVERSION, VER_GREATER_EQUAL | 0xF8)
    assert mask == VER_GREATER_EQUAL << 3 | VER_GREATER_EQUAL
    assert ver_set_condition_mask(dll_emu, mask, VER_SERVICEPACKMAJOR, VER_EQUAL) == mask | VER_EQUAL << 15
    assert ver_set_condition_mask(dll_emu, 0x1_0000_0000, 0, VER_EQUAL) == 0x1_0000_0000


def test_ver_set_condition_mask_on_x64(dll64_emu: Speakeasy) -> None:
    assert call(dll64_emu, "kernel32", "VerSetConditionMask", [0, VER_MAJORVERSION, VER_EQUAL, 0])[0] == VER_EQUAL << 3


@pytest.mark.parametrize(
    "major, minor, sp_major, type_mask, rv",
    [
        (10, 0, 0, VER_MAJORVERSION, 0),
        (6, 1, 0, VER_MAJORVERSION | VER_MINORVERSION, 1),
        (5, 2, 0, VER_MAJORVERSION | VER_MINORVERSION, 1),
        (6, 2, 0, VER_MAJORVERSION | VER_MINORVERSION, 0),
        (6, 1, 1, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, 1),
        (6, 1, 2, VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, 0),
    ],
)
def test_verify_version_info_compares_with_the_emulated_version(
    dll_emu: Speakeasy, major: int, minor: int, sp_major: int, type_mask: int, rv: int
) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    mask = 0
    for bit in (VER_MAJORVERSION, VER_MINORVERSION, VER_SERVICEPACKMAJOR):
        if type_mask & bit:
            mask = ver_set_condition_mask(dll_emu, mask, bit, VER_GREATER_EQUAL)
    info = ntdefs.RTL_OSVERSIONINFOEXW(dll_emu.get_ptr_size())
    info.dwOSVersionInfoSize = info.sizeof()
    info.dwMajorVersion = major
    info.dwMinorVersion = minor
    info.wServicePackMajor = sp_major
    emu.set_last_error(0)
    assert (
        call(dll_emu, "kernel32", "VerifyVersionInfoW", [alloc(dll_emu, info.get_bytes()), type_mask, mask, 0])[0] == rv
    )
    assert emu.get_last_error() == (0 if rv else ERROR_OLD_WIN_VERSION)


@pytest.mark.parametrize("name, width", [("GetVersionExA", 1), ("GetVersionExW", 2)])
@pytest.mark.parametrize("ex", [False, True])
def test_get_version_ex_fills_the_struct_of_the_given_size(dll_emu: Speakeasy, name: str, width: int, ex: bool) -> None:
    ptr_size = dll_emu.get_ptr_size()
    info = (k32defs.OSVERSIONINFOEX if ex else k32defs.OSVERSIONINFO)(ptr_size, width)
    info.dwOSVersionInfoSize = info.sizeof()
    addr = alloc(dll_emu, info.get_bytes() + b"\xcc" * 0x10)
    assert call(dll_emu, "kernel32", name, [addr])[0] == 1
    info.cast(dll_emu.mem_read(addr, info.sizeof()))
    assert (info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber) == (6, 1, 7601)
    if ex:
        assert (info.wServicePackMajor, info.wProductType) == (1, 1)
    assert dll_emu.mem_read(addr + info.sizeof(), 0x10) == b"\xcc" * 0x10


def test_process_id_to_session_id_gives_the_container_the_configured_session(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    proc = emu.get_current_process()
    out = alloc(dll_emu, b"\xcc" * 4)
    assert call(dll_emu, "kernel32", "ProcessIdToSessionId", [proc.id, out])[0] is True
    assert struct.unpack("<I", dll_emu.mem_read(out, 4))[0] == 1


@pytest.mark.parametrize("pid, has_out", [(0xFFFF0, True), (None, False)])
def test_process_id_to_session_id_failure_sets_the_last_error(
    dll_emu: Speakeasy, pid: int | None, has_out: bool
) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    emu.set_last_error(0)
    out = alloc(dll_emu, b"\xcc" * 4) if has_out else 0
    pid = emu.get_current_process().id if pid is None else pid
    assert call(dll_emu, "kernel32", "ProcessIdToSessionId", [pid, out])[0] is False
    assert emu.get_last_error() == windefs.ERROR_INVALID_PARAMETER


def test_fls_get_value2_reads_the_slot_without_setting_the_last_error(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    index, _ = call(dll_emu, "kernel32", "FlsAlloc", [0])
    assert call(dll_emu, "kernel32", "FlsSetValue", [index, 0x12345678])[0]
    emu.set_last_error(0x57)
    assert call(dll_emu, "kernel32", "FlsGetValue2", [index])[0] == 0x12345678
    assert call(dll_emu, "kernel32", "FlsGetValue2", [index + 100])[0] == 0
    assert emu.get_last_error() == 0x57


def test_fls_index_is_valid_in_every_thread(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    assert emu.curr_process is not None
    first = emu.get_current_thread()
    indexes = [call(dll_emu, "kernel32", "FlsAlloc", [0])[0] for _ in range(2)]
    assert indexes[0] != indexes[1]
    assert call(dll_emu, "kernel32", "FlsSetValue", [indexes[1], 0x1111])[0]

    second = objman.Thread(emu, stack_base=emu.stack_base, stack_commit=0x1000)
    emu.set_current_thread(second)
    emu.init_teb(second, emu.curr_process.peb)
    assert call(dll_emu, "kernel32", "FlsGetValue", [indexes[1]])[0] == 0
    assert call(dll_emu, "kernel32", "FlsSetValue", [indexes[1], 0x2222])[0]
    assert call(dll_emu, "kernel32", "FlsGetValue", [indexes[1]])[0] == 0x2222
    assert call(dll_emu, "kernel32", "FlsGetValue2", [indexes[1]])[0] == 0x2222
    assert not call(dll_emu, "kernel32", "FlsSetValue", [indexes[1] + 100, 0x3333])[0]

    emu.set_current_thread(first)
    emu.init_teb(first, emu.curr_process.peb)
    assert call(dll_emu, "kernel32", "FlsGetValue", [indexes[1]])[0] == 0x1111


@pytest.mark.parametrize("fixture, ptr", [("dll_emu", 4), ("dll64_emu", 8)])
@pytest.mark.parametrize("walk, cw", [("Module32First", 1), ("Module32FirstW", 2)])
def test_module32_first_fills_the_module_entry(
    request: pytest.FixtureRequest, fixture: str, ptr: int, walk: str, cw: int
) -> None:
    se: Speakeasy = request.getfixturevalue(fixture)
    start_process(se)
    emu = se.emu
    module = emu.get_peb_modules()[0]
    hsnap, _ = call(se, "kernel32", "CreateToolhelp32Snapshot", [0x8, 0])
    entry = alloc(se, b"\xcc" * 0x800)
    assert call(se, "kernel32", walk, [hsnap, entry])[0]

    def read_ptr(offset: int) -> int:
        return int.from_bytes(se.mem_read(entry + offset, ptr), "little")

    def read_str(offset: int, chars: int) -> str:
        raw = se.mem_read(entry + offset, chars * cw)
        text = raw.decode("utf-16le" if cw == 2 else "latin-1")
        return text[: text.index("\x00")]

    head = 0x14 if ptr == 4 else 0x18
    names = head + 3 * ptr if ptr == 4 else 0x30
    assert read_ptr(head) == module.base
    assert read_ptr(names - ptr) == module.base
    assert read_str(names, 256) == module.name
    assert read_str(names + 256 * cw, 260) == module.emu_path


def test_map_view_of_image_section_keeps_the_input_metadata(pe_file_emu: Speakeasy) -> None:
    start_process(pe_file_emu)
    emu = pe_file_emu.emu
    before = dict(emu.profiler.meta)
    assert before["arch"] == "x86"
    name = alloc(pe_file_emu, b"c:\\image.dll\x00")
    hfile, _ = call(pe_file_emu, "kernel32", "CreateFileA", [name, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0])
    hmap, _ = call(pe_file_emu, "kernel32", "CreateFileMappingA", [hfile, 0, 0x02 | SEC_IMAGE, 0, 0, 0])
    view, _ = call(pe_file_emu, "kernel32", "MapViewOfFile", [hmap, FILE_MAP_READ, 0, 0, 0])
    assert pe_file_emu.mem_read(view, 2) == b"MZ"
    assert emu.profiler.meta == before


def test_load_library_loads_a_dll_that_the_config_maps_from_the_host(
    config: dict[str, Any], load_test_bin: Callable[[str], bytes], tmp_path: Path
) -> None:
    data = load_test_bin("dll_test_x86.dll.xz")
    host = tmp_path / "image.dll"
    host.write_bytes(data)
    config["filesystem"]["files"].insert(0, {"mode": "full_path", "emu_path": "c:\\image.dll", "path": str(host)})
    for se in load_emu(config, data):
        start_process(se)
        rv, _ = call(se, "kernel32", "LoadLibraryA", [alloc(se, b"c:\\image.dll\x00")])
        module = se.emu.get_mod_from_addr(rv)
        assert (module.base, module.emu_path) == (rv, "c:\\image.dll")
        assert se.mem_read(rv, 0x40) == data[:0x40]


@pytest.mark.parametrize("path", [b"c:\\data.bin", b"c:\\windows\\system32\\kernel32.dll"])
def test_create_image_section_of_a_file_that_is_not_a_pe_fails(file_emu: Speakeasy, path: bytes) -> None:
    start_process(file_emu)
    name = alloc(file_emu, path + b"\x00")
    hfile, _ = call(file_emu, "kernel32", "CreateFileA", [name, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0])
    assert hfile != invalid_handle(file_emu)
    hmap, _ = call(file_emu, "kernel32", "CreateFileMappingA", [hfile, 0, 0x02 | SEC_IMAGE, 0, 0, 0])
    assert hmap == 0
    assert file_emu.emu.get_last_error() == windefs.ERROR_BAD_EXE_FORMAT


RSMB = 0x52534D42


def get_smbios_structure_types(table: bytes) -> list[int]:
    types = []
    offset = 0
    while offset < len(table):
        kind, length = table[offset], table[offset + 1]
        types.append(kind)
        end = table.index(b"\x00\x00", offset + length)
        offset = end + 2
    assert offset == len(table)
    return types


def test_get_system_firmware_table_returns_a_raw_smbios_table(dll_emu: Speakeasy) -> None:
    size, _ = call(dll_emu, "kernel32", "GetSystemFirmwareTable", [RSMB, 0, 0, 0])
    buf = alloc(dll_emu, b"\x00" * size)
    assert call(dll_emu, "kernel32", "GetSystemFirmwareTable", [RSMB, 0, buf, size])[0] == size
    data = dll_emu.mem_read(buf, size)
    length = struct.unpack("<I", data[4:8])[0]
    assert length == size - 8
    assert get_smbios_structure_types(data[8:]) == [0, 1, 7, 7, 7, 127]


def test_get_system_firmware_table_with_a_small_buffer_returns_the_size(dll_emu: Speakeasy) -> None:
    size, _ = call(dll_emu, "kernel32", "GetSystemFirmwareTable", [RSMB, 0, 0, 0])
    buf = alloc(dll_emu, b"\xcc" * 8)
    assert call(dll_emu, "kernel32", "GetSystemFirmwareTable", [RSMB, 0, buf, 8])[0] == size
    assert dll_emu.mem_read(buf, 8) == b"\xcc" * 8


@pytest.mark.parametrize("current", ["pseudo", "real"])
def test_terminate_process_on_the_current_process_ends_the_run(dll_emu: Speakeasy, current: str) -> None:
    start_process(dll_emu)
    emu = dll_emu.emu
    if current == "pseudo":
        handle = 0xFFFFFFFF
    else:
        pid = call(dll_emu, "kernel32", "GetCurrentProcessId", [])[0]
        handle = call(dll_emu, "kernel32", "OpenProcess", [0x1F0FFF, 0, pid])[0]
        assert handle

    rv, _ = call(dll_emu, "kernel32", "TerminateProcess", [handle, 3])

    assert rv
    assert emu.is_run_complete


@pytest.mark.parametrize("cw", ["A", "W"])
def test_create_semaphore_returns_a_handle(dll_emu: Speakeasy, cw: str) -> None:
    emu = dll_emu.emu
    start_process(dll_emu)
    encoding = "utf-16le" if cw == "W" else "latin-1"
    name = alloc(dll_emu, "Global\\sem1\x00".encode(encoding))
    missing = alloc(dll_emu, "Global\\sem2\x00".encode(encoding))

    unnamed, _ = call(dll_emu, "kernel32", f"CreateSemaphore{cw}", [0, 0, 0xFFFF, 0])
    assert unnamed
    assert call(dll_emu, "kernel32", "CloseHandle", [unnamed])[0] == 1

    first, _ = call(dll_emu, "kernel32", f"CreateSemaphore{cw}", [0, 1, 1, name])
    assert first
    assert emu.get_last_error() == windefs.ERROR_SUCCESS
    second, _ = call(dll_emu, "kernel32", f"CreateSemaphore{cw}", [0, 1, 1, name])
    assert second
    assert emu.get_last_error() == windefs.ERROR_ALREADY_EXISTS
    assert emu.get_object_from_handle(second) is emu.get_object_from_handle(first)

    opened, _ = call(dll_emu, "kernel32", f"OpenSemaphore{cw}", [0x1F0003, 0, name])
    assert emu.get_object_from_handle(opened) is emu.get_object_from_handle(first)
    assert call(dll_emu, "kernel32", f"OpenSemaphore{cw}", [0x1F0003, 0, missing])[0] == 0
    assert emu.get_last_error() == windefs.ERROR_FILE_NOT_FOUND


@pytest.fixture
def exe_emu(config: dict[str, Any], load_test_bin: Callable[[str], bytes]) -> Iterator[Speakeasy]:
    data = load_test_bin("argv_test_x86.exe.xz")
    se = Speakeasy(config=config)
    try:
        se.run_module(se.load_module(data=data))
        yield se
    finally:
        se.shutdown()


def test_the_main_process_can_open_itself(exe_emu: Speakeasy) -> None:
    pid, _ = call(exe_emu, "kernel32", "GetCurrentProcessId", [])
    assert call(exe_emu, "kernel32", "OpenProcess", [PROCESS_QUERY_LIMITED_INFORMATION, 0, pid])[0]


def test_toolhelp_lists_the_main_process_once(exe_emu: Speakeasy) -> None:
    pid, _ = call(exe_emu, "kernel32", "GetCurrentProcessId", [])
    pids = []
    hsnap, _ = call(
        exe_emu, "kernel32", "CreateToolhelp32Snapshot", [CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPPROCESS, 0]
    )
    entry = k32defs.PROCESSENTRY32(exe_emu.get_ptr_size(), 1)
    entry.dwSize = entry.sizeof()
    addr = alloc(exe_emu, entry.get_bytes())
    walk = "Process32First"
    while call(exe_emu, "kernel32", walk, [hsnap, addr])[0]:
        pids.append(exe_emu.mem_cast(entry, addr).th32ProcessID)
        walk = "Process32Next"
    assert pids.count(pid) == 1


def test_toolhelp_names_the_main_process_image(exe_emu: Speakeasy) -> None:
    pid, _ = call(exe_emu, "kernel32", "GetCurrentProcessId", [])
    name = list_processes(exe_emu)[pid]
    assert name == ntpath.basename(exe_emu.emu.modules[0].emu_path)
    assert name


@pytest.mark.parametrize("arch", ["x86", "x64"])
def test_is_processor_feature_present_agrees_with_cpuid_for_avx(
    config: dict[str, Any], load_test_bin: Callable[[str], bytes], run_test: Callable[..., Any], arch: str
) -> None:
    run = run_test(config, load_test_bin(f"cpu_cases_{arch}.exe.xz")).runs[0]
    assert run.error is None
    assert run.return_value & 0x2, "IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE) agrees with CPUID"
    assert run.return_value & 0x4, "IsProcessorFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE) agrees with CPUID"


def test_virtual_free_records_a_mem_free_event(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    buf, _ = call(dll_emu, "kernel32", "VirtualAlloc", [0, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE])
    assert buf
    rv, _ = call(dll_emu, "kernel32", "VirtualFree", [buf, 0, 0x8000])
    assert rv
    run = dll_emu.emu.curr_run
    assert run is not None
    frees = [e for e in run.events if isinstance(e, MemFreeEvent)]
    assert [(e.base, e.size, e.pid) for e in frees] == [(buf, 0x2000, None)]


def test_load_library_records_a_module_load_event(dll_emu: Speakeasy) -> None:
    start_process(dll_emu)
    name = alloc(dll_emu, b"urlmon.dll\x00")
    base, _ = call(dll_emu, "kernel32", "LoadLibraryA", [name])
    assert base
    run = dll_emu.emu.curr_run
    assert run is not None
    events = [e for e in run.events if isinstance(e, ModuleLoadEvent)]
    loads = [(e.name, e.base) for e in events]
    assert ("urlmon.dll", base) in loads
    assert all(e.name == ntpath.basename(e.path) for e in events)

    # A second load of a loaded module maps nothing, so it adds no event.
    call(dll_emu, "kernel32", "LoadLibraryA", [name])
    assert [(e.name, e.base) for e in run.events if isinstance(e, ModuleLoadEvent)] == loads


def test_a_configured_pid_is_the_pid_of_the_process_everywhere(
    config: dict[str, Any], load_test_bin: Callable[[str], bytes]
) -> None:
    explorer = next(p for p in config["processes"] if p["name"] == "explorer")
    explorer["pid"] = 0x1F4
    for se in load_emu(config, load_test_bin("dll_test_x86.dll.xz")):
        start_process(se)
        assert list_processes(se)[0x1F4] == "explorer.exe"
        hproc, _ = call(se, "kernel32", "OpenProcess", [0x1F0FFF, 0, 0x1F4])
        assert call(se, "kernel32", "GetProcessId", [hproc])[0] == 0x1F4
        out = alloc(se, b"\xcc" * 4)
        assert call(se, "kernel32", "ProcessIdToSessionId", [0x1F4, out])[0] is True
        buf, _ = call(se, "kernel32", "VirtualAllocEx", [hproc, 0, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE])
        mm = se.emu.get_address_map(buf)
        assert mm is not None
        assert mm.tag.startswith("api.VirtualAllocEx.explorer_exe.500.")
        run = se.emu.curr_run
        assert run is not None
        assert [e.pid for e in run.events if isinstance(e, MemAllocEvent)] == [0x1F4]
