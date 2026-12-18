"""A debugger that reads the export directory of a synthetic module from memory finds its dynamic entries."""

import pefile
import pytest

from tests.handler_harness import alloc, call, load_emu, start_process

TEST_BINS = {"x86": "dll_test_x86.dll.xz", "x64": "dll_test_x64.dll.xz"}
MANGLED = "?_Xlength_error@std@@YAXPEBD@Z"


@pytest.fixture(params=["x86", "x64"])
def stub_emu(request, config, load_test_bin):
    config["modules"]["stubs"] = True
    config["apis"]["stubs"] = True
    for se in load_emu(config, load_test_bin(TEST_BINS[request.param])):
        start_process(se)
        yield se


def load_library(se, name):
    handle, _ = call(se, "kernel32", "LoadLibraryA", [alloc(se, name.encode() + b"\0")])
    assert handle
    return handle


def get_proc_address(se, handle, name):
    argument = name if isinstance(name, int) else alloc(se, name.encode() + b"\0")
    result, _ = call(se, "kernel32", "GetProcAddress", [handle, argument])
    return result


def mapped_exports(se, base):
    size = pefile.PE(data=se.mem_read(base, 0x1000), fast_load=True).OPTIONAL_HEADER.SizeOfImage
    pe = pefile.PE(data=se.mem_read(base, size), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
    return pe.DIRECTORY_ENTRY_EXPORT


@pytest.mark.parametrize("dll", ["msvcp140.dll", "vendor_without_manifest.dll"])
def test_get_proc_address_names_its_dynamic_entry_in_the_export_directory(stub_emu, dll):
    handle = load_library(stub_emu, dll)
    names = [MANGLED, "Zeta", "Alpha"]
    addresses = {name: get_proc_address(stub_emu, handle, name) for name in names}
    assert all(addresses.values())
    assert get_proc_address(stub_emu, handle, "Alpha") == addresses["Alpha"]

    directory = mapped_exports(stub_emu, handle)
    exported = {s.name.decode(): handle + s.address for s in directory.symbols if s.name}
    assert {name: exported.get(name) for name in names} == addresses
    # A loader finds a name by a binary search, so the name pointers stay in byte order, each name once.
    listed = [s.name for s in directory.symbols if s.name]
    assert listed == sorted(set(listed))


def test_get_proc_address_by_ordinal_puts_the_dynamic_entry_at_its_ordinal(stub_emu):
    handle = load_library(stub_emu, "vendor_without_manifest.dll")
    address = get_proc_address(stub_emu, handle, 7)
    assert address

    directory = mapped_exports(stub_emu, handle)
    assert {s.ordinal: handle + s.address for s in directory.symbols}.get(7) == address


def test_get_proc_address_by_the_listed_ordinal_of_a_dynamic_name_gives_the_same_entry(stub_emu):
    handle = load_library(stub_emu, "vendor_without_manifest.dll")
    address = get_proc_address(stub_emu, handle, "Alpha")

    directory = mapped_exports(stub_emu, handle)
    ordinal = {handle + s.address: s.ordinal for s in directory.symbols}[address]
    assert get_proc_address(stub_emu, handle, ordinal) == address
