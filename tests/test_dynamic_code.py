import struct
import zlib
from base64 import b64decode
from collections.abc import Callable
from pathlib import Path

import pytest

from speakeasy import Speakeasy
from speakeasy.profiler_events import ApiEvent
from speakeasy.report import Report


def _call(se: Speakeasy, api: str) -> bytes:
    return b"\xb8" + struct.pack("<I", se.emu.get_proc("kernel32", api)) + b"\xff\xd0"


def _get_virtual_alloc_call(se: Speakeasy) -> bytes:
    # VirtualAlloc(0, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    push_args = b"\x6a\x40\x68\x00\x30\x00\x00\x68\x00\x10\x00\x00\x6a\x00"
    return push_args + _call(se, "VirtualAlloc")


def _get_overwrite_after_run_code(se: Speakeasy) -> bytes:
    # mov byte [eax], 0xc3 ; push eax ; call eax ; pop eax ; mov byte [eax], 0xcc ; ret
    return _get_virtual_alloc_call(se) + b"\xc6\x00\xc3\x50\xff\xd0\x58\xc6\x00\xcc\xc3"


def _get_api_return_code(se: Speakeasy) -> bytes:
    # The stub at offset 0x20 is after the code hook on the start of the region,
    # so the emulator finds the code only when GetTickCount returns into the stub.
    stub = _call(se, "GetTickCount") + b"\xc3"
    # mov dword [eax+0x20], stub[:4] ; mov dword [eax+0x24], stub[4:] ; add eax, 0x20 ; call eax ; ret
    write_stub = b"\xc7\x40\x20" + stub[:4] + b"\xc7\x40\x24" + stub[4:]
    return _get_virtual_alloc_call(se) + write_stub + b"\x83\xc0\x20\xff\xd0\xc3"


def _run(
    config: dict, snapshot: bool, get_code: Callable[[Speakeasy], bytes] = _get_overwrite_after_run_code
) -> tuple[Report, bytes]:
    config["memory"]["dynamic_code_contents"]["enabled"] = snapshot
    with Speakeasy(config=config) as se:
        base = se.load_shellcode(data=bytes(0x1000), arch="x86")
        se.mem_write(base, get_code(se))
        se.run_shellcode(base)
        report = se.get_report()
        region = report.runs[0].dynamic_code[-1]
        end_of_run = bytes(se.mem_read(region.region, region.size))
    return report, end_of_run


def test_dynamic_code_region_has_position_of_first_run(config):
    report, _ = _run(config, snapshot=False)

    entry = report.runs[0]
    [region] = entry.dynamic_code
    [virtual_alloc] = [e for e in entry.events if isinstance(e, ApiEvent) and e.api_name == "kernel32.VirtualAlloc"]
    [contents] = region.contents
    assert region.tag == "api.VirtualAlloc"
    assert contents.pos.pc == region.region
    assert contents.pos.seq > virtual_alloc.pos.seq
    assert (contents.pos.pid, contents.pos.tid) == (virtual_alloc.pos.pid, virtual_alloc.pos.tid)
    assert contents.data_ref is None
    assert region.limit_reached is None
    assert "limit_reached" not in region.model_dump(exclude_none=True)


def test_snapshot_keeps_the_region_bytes_at_first_run(config):
    report, end_of_run = _run(config, snapshot=True)

    [region] = report.runs[0].dynamic_code
    [contents] = region.contents
    assert contents.data_ref is not None
    artifact = report.data[contents.data_ref]
    first_run = zlib.decompress(b64decode(artifact.data))
    assert first_run == b"\xc3" + bytes(region.size - 1)
    assert end_of_run[0] == 0xCC
    assert region.limit_reached is False


def test_position_of_api_return_into_region_is_in_the_region(config):
    report, _ = _run(config, snapshot=False, get_code=_get_api_return_code)

    [region] = report.runs[0].dynamic_code
    assert region.contents[0].pos.pc == region.region + 0x27


def _get_region_writes(code: bytes) -> bytes:
    # mov dword [eax+i], code[i:i+4] for each 4 bytes of code
    padded = code.ljust(-(-len(code) // 4) * 4, b"\x90")
    return b"".join(b"\xc7\x40" + bytes([i]) + padded[i : i + 4] for i in range(0, len(padded), 4))


def _get_stage_loop_code(se: Speakeasy, passes: int) -> bytes:
    # The loop writes the region before each call, so the write instructions run from a translation
    # that the emulator made before it watched the region.
    # mov esi, eax ; mov ecx, passes
    # loop: mov byte [esi], 0xc3 ; mov byte [esi+1], cl ; call esi ; dec ecx ; jnz loop ; ret
    loop = b"\xc6\x06\xc3\x88\x4e\x01\xff\xd6\x49"
    jnz = b"\x75" + bytes([(-(len(loop) + 2)) & 0xFF])
    return _get_virtual_alloc_call(se) + b"\x89\xc6\xb9" + struct.pack("<I", passes) + loop + jnz + b"\xc3"


def _get_operand_loop_code(se: Speakeasy, passes: int) -> bytes:
    # The loop changes only the operand of the mov at offset 0x10 of the region, so the jmp at the start of the
    # region keeps the translation of its first run.
    # jmp +0x0e ; (offset 0x10) mov al, 0 ; ret
    region = b"\xeb\x0e".ljust(0x10, b"\x90") + b"\xb0\x00\xc3"
    # mov esi, eax ; mov ecx, passes
    # loop: mov byte [esi+0x11], cl ; call esi ; dec ecx ; jnz loop ; ret
    loop = b"\x88\x4e\x11\xff\xd6\x49"
    jnz = b"\x75" + bytes([(-(len(loop) + 2)) & 0xFF])
    setup = _get_virtual_alloc_call(se) + _get_region_writes(region) + b"\x89\xc6\xb9" + struct.pack("<I", passes)
    return setup + loop + jnz + b"\xc3"


def _get_decoder_loop_code(se: Speakeasy) -> bytes:
    # The region changes its own byte at offset 0x40 on each pass, and the caller calls it two times.
    # mov ecx, 50 ; loop: inc byte [esi+0x40] ; dec ecx ; jnz loop ; ret
    region = b"\xb9\x32\x00\x00\x00\xfe\x46\x40\x49\x75\xfa\xc3"
    # mov esi, eax ; call esi ; call esi ; ret
    return _get_virtual_alloc_call(se) + _get_region_writes(region) + b"\x89\xc6\xff\xd6\xff\xd6\xc3"


def _get_api_call_after_change_code(se: Speakeasy) -> bytes:
    # The region changes its byte at offset 0x40, then calls GetTickCount, which returns into the region.
    # inc byte [esi+0x40] ; <call GetTickCount> ; ret
    region = b"\xfe\x46\x40" + _call(se, "GetTickCount") + b"\xc3"
    # mov esi, eax ; call esi ; ret
    return _get_virtual_alloc_call(se) + _get_region_writes(region) + b"\x89\xc6\xff\xd6\xc3"


def _get_api_loop_code(se: Speakeasy) -> bytes:
    # The region changes its byte at offset 0x40 between two calls of GetTickCount. The second pass of the loop
    # runs only code that ran before the change.
    # loop: <call GetTickCount> ; inc byte [esi+0x40] ; dec ecx ; jnz loop ; ret
    call = _call(se, "GetTickCount")
    region = call + b"\xfe\x46\x40\x49\x75" + bytes([(-(len(call) + 6)) & 0xFF]) + b"\xc3"
    # mov esi, eax ; mov ecx, 2 ; call esi ; ret
    return _get_virtual_alloc_call(se) + _get_region_writes(region) + b"\x89\xc6\xb9\x02\x00\x00\x00\xff\xd6\xc3"


def _get_write_process_memory_code(se: Speakeasy) -> bytes:
    # mov esi, eax ; mov byte [esi], 0xc3 ; call esi
    first = b"\x89\xc6\xc6\x06\xc3\xff\xd6"
    # push 0xc3909090 ; mov ebx, esp
    # WriteProcessMemory(GetCurrentProcess(), esi, ebx, 4, NULL) ; call esi ; pop eax ; ret
    write = b"\x68\x90\x90\x90\xc3\x89\xe3\x6a\x00\x6a\x04\x53\x56\x6a\xff" + _call(se, "WriteProcessMemory")
    return _get_virtual_alloc_call(se) + first + write + b"\xff\xd6\x58\xc3"


def _get_snapshots(report: Report) -> list[bytes]:
    [region] = report.runs[0].dynamic_code
    return [zlib.decompress(b64decode(report.data[c.data_ref].data)) for c in region.contents if c.data_ref]


def test_region_that_changes_between_calls_has_a_snapshot_of_each_stage(config):
    report, _ = _run(config, snapshot=True, get_code=lambda se: _get_stage_loop_code(se, passes=2))

    [region] = report.runs[0].dynamic_code
    _, later = region.contents
    assert _get_snapshots(report) == [b"\xc3\x02" + bytes(0xFFE), b"\xc3\x01" + bytes(0xFFE)]
    assert later.pos.pc == region.region
    assert region.limit_reached is False


def test_change_after_the_first_block_of_the_region_gives_a_snapshot(config):
    report, _ = _run(config, snapshot=True, get_code=lambda se: _get_operand_loop_code(se, passes=3))

    assert [snapshot[0x11] for snapshot in _get_snapshots(report)] == [3, 2, 1]


def _get_api_calls_around_stages_code(se: Speakeasy) -> bytes:
    # mov esi, eax ; mov byte [esi], 0xc3 ; call esi ; <call GetTickCount>
    first = b"\x89\xc6\xc6\x06\xc3\xff\xd6" + _call(se, "GetTickCount")
    # mov word [esi], 0xc390 ; call esi ; <call GetCurrentProcessId> ; ret
    second = b"\x66\xc7\x06\x90\xc3\xff\xd6" + _call(se, "GetCurrentProcessId") + b"\xc3"
    return _get_virtual_alloc_call(se) + first + second


def _get_repeat_api_call_around_stages_code(se: Speakeasy) -> bytes:
    # Each pass calls GetCurrentProcessId from one call site, then writes and calls the region.
    # mov esi, eax ; mov ebx, 2
    # loop: <call GetCurrentProcessId> ; mov byte [esi], 0xc3 ; mov byte [esi+1], bl ; call esi ; dec ebx ; jnz loop
    # ret
    loop = _call(se, "GetCurrentProcessId") + b"\xc6\x06\xc3\x88\x5e\x01\xff\xd6\x4b"
    jnz = b"\x75" + bytes([(-(len(loop) + 2)) & 0xFF])
    return _get_virtual_alloc_call(se) + b"\x89\xc6\xbb\x02\x00\x00\x00" + loop + jnz + b"\xc3"


def _get_api_calls_and_snapshots_in_seq_order(report: Report) -> list[str]:
    run = report.runs[0]
    [region] = run.dynamic_code
    records = [(e.pos, e.api_name) for e in run.events if isinstance(e, ApiEvent)]
    records += [(contents.pos, "snapshot") for contents in region.contents]
    return [name for _, name in sorted(records, key=lambda record: record[0].seq)]


def test_seq_orders_the_snapshots_and_the_api_events_of_a_run_that_counts_no_instructions(config):
    report, _ = _run(config, snapshot=True, get_code=_get_api_calls_around_stages_code)

    assert report.runs[0].instruction_count is None
    assert _get_api_calls_and_snapshots_in_seq_order(report) == [
        "kernel32.VirtualAlloc",
        "snapshot",
        "kernel32.GetTickCount",
        "snapshot",
        "kernel32.GetCurrentProcessId",
    ]


def test_repeat_api_call_after_a_snapshot_gets_its_own_event(config):
    report, _ = _run(config, snapshot=True, get_code=_get_repeat_api_call_around_stages_code)

    assert _get_api_calls_and_snapshots_in_seq_order(report) == [
        "kernel32.VirtualAlloc",
        "kernel32.GetCurrentProcessId",
        "snapshot",
        "kernel32.GetCurrentProcessId",
        "snapshot",
    ]


def test_decoder_loop_in_the_region_gives_one_snapshot_for_each_call(config):
    report, _ = _run(config, snapshot=True, get_code=_get_decoder_loop_code)

    first, later = _get_snapshots(report)
    assert (first[0x40], later[0x40]) == (0, 50)


def test_api_return_into_a_changed_region_gives_a_snapshot(config):
    report, _ = _run(config, snapshot=True, get_code=_get_api_call_after_change_code)

    [region] = report.runs[0].dynamic_code
    first, later = _get_snapshots(report)
    assert (first[0x40], later[0x40]) == (0, 1)
    assert region.contents[1].pos.pc == region.region + 10


def test_api_return_into_a_changed_region_gives_a_snapshot_in_code_that_ran_before(config):
    report, _ = _run(config, snapshot=True, get_code=_get_api_loop_code)

    [region] = report.runs[0].dynamic_code
    first, later = _get_snapshots(report)
    assert (first[0x40], later[0x40]) == (0, 1)
    assert region.contents[1].pos.pc == region.region + 7


def test_write_by_an_api_handler_changes_the_region(config):
    report, _ = _run(config, snapshot=True, get_code=_get_write_process_memory_code)

    first, later = _get_snapshots(report)
    assert (first[:4], later[:4]) == (b"\xc3\x00\x00\x00", b"\x90\x90\x90\xc3")


def test_snapshot_limit_shows_on_the_region(config):
    config["memory"]["dynamic_code_contents"]["limit"] = 2
    report, _ = _run(config, snapshot=True, get_code=lambda se: _get_stage_loop_code(se, passes=4))

    [region] = report.runs[0].dynamic_code
    assert len(region.contents) == len(_get_snapshots(report)) == 2
    assert region.limit_reached is True


@pytest.mark.slow
def test_delphi_object_instance_page_has_a_snapshot_of_each_new_thunk(config):
    # A Delphi program that keeps window procedure thunks (MakeObjectInstance) in one
    # VirtualAlloc page. Each thunk is "call base+4" and then the method that it calls.
    path = Path(__file__).resolve().parent / "capa-testfiles" / "5dd0b130d5c3d40c69e3972f39fd7d62.exe_"
    if not path.exists():
        pytest.skip(f"missing sample: {path}")
    config["memory"]["dynamic_code_contents"]["enabled"] = True
    # The program binds the thunks that the test checks in its first 2000 API calls.
    config["limits"]["api_calls"] = 2000
    with Speakeasy(config=config) as se:
        module = se.load_module(str(path))
        se.run_module(module)
        report = se.get_report()

    [region] = report.runs[0].dynamic_code
    _, later, *_ = region.contents
    first, bound, *_ = _get_snapshots(report)
    thunk = later.pos.pc - region.region
    call = b"\xe8" + struct.pack("<i", 4 - (thunk + 5))
    [old_link] = struct.unpack_from("<I", first, thunk + 5)
    [method] = struct.unpack_from("<I", bound, thunk + 5)
    assert first[thunk : thunk + 5] == bound[thunk : thunk + 5] == call
    assert region.region <= old_link < region.region + region.size
    assert module.base <= method < module.base + module.image_size
