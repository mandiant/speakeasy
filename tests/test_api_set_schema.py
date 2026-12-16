"""LoadLibrary of an API set loads the module that the Windows API set schema gives as its host."""

import pytest

from speakeasy import Speakeasy
from tests.handler_harness import alloc, call, start_process

LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800


@pytest.mark.parametrize(
    "api_set, func, host",
    [
        ("api-ms-win-downlevel-kernel32-l1-1-0", "InitializeCriticalSectionEx", "kernelbase"),
        ("ext-ms-win-kernel32-quirks-l1-1-0", "GetTickCount", "kernel32"),
    ],
)
def test_load_library_of_api_set_gives_the_host_module(dll_emu: Speakeasy, api_set: str, func: str, host: str) -> None:
    start_process(dll_emu)
    name = alloc(dll_emu, (api_set + "\0").encode("utf-16le"))
    hmod, _ = call(dll_emu, "kernel32", "LoadLibraryExW", [name, 0, LOAD_LIBRARY_SEARCH_SYSTEM32])
    proc_name = alloc(dll_emu, (func + "\0").encode())
    proc, _ = call(dll_emu, "kernel32", "GetProcAddress", [hmod, proc_name])

    module = dll_emu.emu.get_mod_from_addr(proc)
    assert module is not None
    assert (module.base, module.name) == (hmod, host)
