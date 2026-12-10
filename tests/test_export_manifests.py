"""Physical export manifests define the names and ordinals of synthetic modules."""

import json
import struct

import pydantic
import pytest

from speakeasy import Speakeasy
from speakeasy.windows.export_manifest import (
    MANIFEST_ROOT,
    ORDINAL_NAMES_ROOT,
    ExportManifest,
    OrdinalNames,
    get_export_manifest,
    get_ordinal_names,
)
from speakeasy.winenv.api.winapi import autoload_api_handlers
from tests.handler_harness import alloc, call
from tests.pe_builder import build_pe

MANIFEST_PATHS = sorted(MANIFEST_ROOT.glob("*/*.json"))
ORDINAL_NAMES_PATHS = sorted(ORDINAL_NAMES_ROOT.glob("*/*.json"))


@pytest.fixture(params=["x86", "amd64"])
def started(request, config):
    config["limits"]["per_run_time"] = 3
    config["apis"]["stubs"] = False
    with Speakeasy(config=config) as se:
        se.run_shellcode(se.load_shellcode(data=b"\xc3", arch=request.param))
        yield se


@pytest.mark.parametrize(
    "module,ordinal,name",
    [
        ("ws2_32", 5, "getpeername"),
        ("ws2_32", 17, "recvfrom"),
        ("ws2_32", 20, "sendto"),
        ("oleaut32", 9, "VariantClear"),
    ],
)
def test_ordinal_import_resolves_to_the_physical_export(started, module, ordinal, name):
    address = started.emu.get_proc(module, f"ordinal_{ordinal}")
    assert address == started.emu.get_proc(module, name)
    assert started.get_symbols()[address] == (module, name)


def test_ordinal_of_a_module_without_known_ordinals_binds_to_no_named_export(config):
    """tapi32 has no manifest and no ordinal names, so speakeasy does not know which export has ordinal 1."""
    data, _ = build_pe(
        32,
        text=lambda base, iat: b"\xff\x15" + struct.pack("<I", base + iat["tapi32.dll", 1]) + b"\xc3",
        imports={"tapi32.dll": [1]},
    )
    with Speakeasy(config=config) as se:
        se.run_module(se.load_module(data=data))
        error = se.get_report().runs[0].error
        tapi32 = se.emu.get_mod_by_name("tapi32")
        assert tapi32.get_exports()
        symbol = se.get_symbols()[call(se, "kernel32", "GetProcAddress", [tapi32.base, 1])[0]]
    assert error.type == "unsupported_api"
    assert error.api_name == "tapi32.ordinal_1"
    assert symbol == ("tapi32", "ordinal_1")


def test_ordinal_import_from_wsock32_uses_the_wsock32_ordinals(config):
    """wsock32 #11 is inet_ntoa and forwards to ws2_32, where #11 is inet_addr."""

    def text(base, iat):
        code = b"\x68" + struct.pack("<I", 0x0100007F)
        code += b"\xff\x15" + struct.pack("<I", base + iat["wsock32.dll", 11])
        return code + b"\xa3" + struct.pack("<I", base + 0x2000) + b"\xc3"

    data, _ = build_pe(32, text=text, data=b"\0" * 4, imports={"wsock32.dll": [11]})
    with Speakeasy(config=config) as se:
        module = se.load_module(data=data)
        se.run_module(module)
        assert se.get_report().runs[0].error is None
        result = int.from_bytes(se.mem_read(module.base + 0x2000, 4), "little")
        assert se.read_mem_string(result, 1) == "127.0.0.1"


def test_get_proc_address_by_ordinal_on_wsock32_uses_the_wsock32_ordinals(started):
    """wsock32 #11 is inet_ntoa and forwards to ws2_32, where #11 is inet_addr."""
    hmod = call(started, "kernel32", "LoadLibraryA", [alloc(started, b"wsock32.dll\0")])[0]
    address = call(started, "kernel32", "GetProcAddress", [hmod, 11])[0]
    assert started.get_symbols()[address] == ("ws2_32", "inet_ntoa")


def test_ordinal_import_from_a_dll_with_a_host_and_no_known_ordinals_binds_to_no_named_export(started):
    """msvcr100 uses the msvcrt handlers, and speakeasy does not know the msvcr100 ordinals."""
    address = started.emu.get_proc("msvcr100", "ordinal_11")
    assert started.get_symbols()[address] == ("msvcrt", "msvcr100.ordinal_11")


def test_generic_handler_names_are_not_exported(started):
    kernel32 = started.emu.get_mod_by_name("kernel32")
    assert kernel32.get_export_by_name("CreateFileA") is not None
    assert kernel32.get_export_by_name("CreateFileW") is not None
    assert kernel32.get_export_by_name("CreateFile") is None


def test_handler_ordinals_match_the_physical_exports():
    mismatches = []
    for _, handler in autoload_api_handlers():
        hooks = [h for attr in dir(handler) if (h := getattr(getattr(handler, attr), "__apihook__", None))]
        for arch in ("x86", "x64"):
            manifest = get_export_manifest(handler.name.lower(), arch)
            ordinal_names = get_ordinal_names(handler.name.lower(), arch)
            if manifest is not None:
                ordinals = {e.name: e.ordinal for e in manifest.exports if e.name}
            elif ordinal_names is not None:
                ordinals = {e.name: e.ordinal for e in ordinal_names.names}
            else:
                continue
            for name, _, _, _, ordinal in hooks:
                if ordinal and ordinals.get(name) != ordinal:
                    mismatches.append((handler.name, arch, name, ordinal, ordinals.get(name)))
    assert mismatches == []


@pytest.mark.parametrize("path", MANIFEST_PATHS, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_manifest_is_well_formed(path):
    manifest = ExportManifest.from_path(path)
    assert manifest.module == path.stem
    assert manifest.arch == path.parent.name


@pytest.mark.parametrize(
    "change",
    [
        {"exports": [{"ordinal": 2, "name": "b"}, {"ordinal": 1, "name": "a"}]},
        {"exports": [{"ordinal": 1, "name": "a"}, {"ordinal": 2, "name": "a"}]},
        {"exports": [{"ordinal": 1, "name": "a", "forwarder": "NTDLL"}]},
        {"exports": [{"ordinal": 1, "name": "a", "forwarder": "NTDLL.#0"}]},
    ],
)
def test_manifest_format_rejects_invalid_files(tmp_path, change):
    data = {
        "module": "m",
        "file": "m.dll",
        "export_name": "M.dll",
        "arch": "x86",
        "file_version": None,
        "timestamp": 0,
        "size_of_image": 0x1000,
        "sha256": "0" * 64,
        "exports": [{"ordinal": 1, "name": "a", "forwarder": "NTDLL.#1"}],
    }
    path = tmp_path / "m.json"
    path.write_text(json.dumps(data))
    ExportManifest.from_path(path)
    path.write_text(json.dumps(data | change))
    with pytest.raises(pydantic.ValidationError):
        ExportManifest.from_path(path)


@pytest.mark.parametrize("path", ORDINAL_NAMES_PATHS, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_ordinal_names_file_is_well_formed(path):
    ordinal_names = OrdinalNames.from_path(path)
    assert ordinal_names.module == path.stem
    assert ordinal_names.arch == path.parent.name
    assert get_export_manifest(path.stem, path.parent.name) is None


@pytest.mark.parametrize(
    "names",
    [
        [{"ordinal": 2, "name": "b"}, {"ordinal": 1, "name": "a"}],
        [{"ordinal": 1, "name": "a"}, {"ordinal": 1, "name": "b"}],
        [{"ordinal": 1, "name": "a"}, {"ordinal": 2, "name": "a"}],
    ],
)
def test_ordinal_names_format_rejects_invalid_files(tmp_path, names):
    path = tmp_path / "m.json"
    path.write_text(json.dumps({"module": "m", "arch": "x86", "names": [{"ordinal": 1, "name": "a"}]}))
    OrdinalNames.from_path(path)
    path.write_text(json.dumps({"module": "m", "arch": "x86", "names": names}))
    with pytest.raises(pydantic.ValidationError):
        OrdinalNames.from_path(path)


@pytest.mark.parametrize("module,name", [("ntdll", "NlsMbCodePageTag"), ("user32", "gSharedInfo")])
def test_physical_data_exports_are_zeroed_variables(started, module, name):
    address = started.emu.get_proc(module, name)
    export = started.emu.get_mod_by_name(module).get_export_by_name(name)
    assert export.kind == "data" and export.address == address
    assert started.mem_read(address, 0x100) == b"\0" * 0x100
    assert started.get_symbols()[address] == (module, name)


def call_get_proc_address(config, architecture, module, name):
    """Run guest code that calls GetProcAddress, then GetLastError."""
    with Speakeasy(config=config) as se:
        code_base = se.load_shellcode(data=b"\xcc" * 0x100, arch=architecture)
        base = se.emu.load_module_by_name(module).base
        # GetProcAddress treats pointers below 64 KiB as ordinals.
        data = se.mem_alloc(0x1000, base=0x20000000)
        se.mem_write(data, b"\0" * 0x20 + name.encode() + b"\0")
        resolver = se.emu.get_proc("kernel32", "GetProcAddress")
        last_error = se.emu.get_proc("kernel32", "GetLastError")
        if architecture == "x86":

            def d(value):
                return struct.pack("<I", value)

            code = b"\x68" + d(data + 0x20) + b"\x68" + d(base) + b"\xb8" + d(resolver) + b"\xff\xd0\xa3" + d(data)
            code += b"\xb8" + d(last_error) + b"\xff\xd0\xa3" + d(data + 8) + b"\xc3"
        else:

            def q(value):
                return struct.pack("<Q", value)

            code = b"\x48\x83\xec\x28\x48\xb9" + q(base) + b"\x48\xba" + q(data + 0x20) + b"\x48\xb8" + q(resolver)
            code += b"\xff\xd0\x49\xba" + q(data) + b"\x49\x89\x02\x48\xb8" + q(last_error)
            code += b"\xff\xd0\x49\xba" + q(data) + b"\x49\x89\x42\x08\x48\x83\xc4\x28\xc3"
        se.mem_write(code_base, code)
        se.run_shellcode(code_base)
        assert se.get_report().runs[0].error is None
        width = se.get_ptr_size()
        result, error = (int.from_bytes(se.mem_read(data + offset, width), "little") for offset in (0, 8))
        expected = se.emu.get_proc(module, name) if result else 0
        return result, error & 0xFFFFFFFF, expected


@pytest.mark.parametrize("architecture", ["x86", "amd64"])
def test_get_proc_address_resolves_declared_names_missing_from_the_manifest(config, architecture):
    name = "GetSystemLeapSecondInformation"
    manifest = get_export_manifest("kernel32", architecture.replace("amd64", "x64"))
    assert manifest is not None
    assert name not in {e.name for e in manifest.exports}
    result, _, expected = call_get_proc_address(config, architecture, "kernel32", name)
    assert result and result == expected


@pytest.mark.parametrize("architecture", ["x86", "amd64"])
def test_get_proc_address_reports_unknown_names(config, architecture):
    config["apis"]["stubs"] = False
    assert call_get_proc_address(config, architecture, "kernel32", "SpeakeasyNoSuchExport")[:2] == (0, 127)


@pytest.mark.parametrize(("module", "export_name"), [("kernel32", "KERNEL32.dll"), ("ntdll", "ntdll.dll")])
def test_export_directory_carries_the_physical_name(started, module, export_name):
    base = started.emu.get_mod_by_name(module).base
    (nt,) = struct.unpack("<I", started.mem_read(base + 0x3C, 4))
    (magic,) = struct.unpack("<H", started.mem_read(base + nt + 0x18, 2))
    (export_rva,) = struct.unpack("<I", started.mem_read(base + nt + (0x78 if magic == 0x10B else 0x88), 4))
    (name_rva,) = struct.unpack("<I", started.mem_read(base + export_rva + 0xC, 4))
    assert started.mem_read(base + name_rva, len(export_name) + 1) == export_name.encode() + b"\0"
