# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

import copy
import struct

import pytest

from speakeasy import Speakeasy
from tests.guest_harness import get_api, guest_call

DISPATCH_SCRIPT = [
    "Hello emulator\n",
    "First access violation\r\n",
    "First nested access violation\r\n",
    "Second nested access violation\r\n",
    "After access violations\r\n",
    "In finally\r\n",
    "Returning...\n",
]


def test_seh_dispatch(config, load_test_bin, run_test):
    cfg = copy.deepcopy(config)
    cfg["exceptions"]["dispatch"] = True
    data = load_test_bin("seh_test_x86.exe.xz")
    report = run_test(cfg, data)

    ep = report.runs
    printfs = []
    for evt in ep[0].events:
        if evt.event == "api" and "__stdio_common_vfprintf" in evt.api_name:
            printfs.append(evt)

    fmt_strings = [p.args[2].display for p in printfs]
    assert len(fmt_strings) == len(DISPATCH_SCRIPT)
    for i, s in enumerate(fmt_strings):
        assert s == DISPATCH_SCRIPT[i]


def test_seh_without_dispatch(config, load_test_bin, run_test):
    cfg = copy.deepcopy(config)
    cfg["exceptions"]["dispatch"] = False

    data = load_test_bin("seh_test_x86.exe.xz")
    report = run_test(cfg, data)

    ep = report.runs
    printfs = []
    for evt in ep[0].events:
        if evt.event == "api" and "__stdio_common_vfprintf" in evt.api_name:
            printfs.append(evt)
            break

    assert len(printfs) == 1
    error = ep[0].error

    assert error.type == "invalid_write"
    assert error.instruction == "mov dword ptr [0], 0x14"


# Bits of the return value of seh_cases.c, one per case
SEH_CASES = {
    0x01: "RaiseException caught by __except(1)",
    0x02: "filter function, then __finally during the unwind",
    0x04: "access violation in a leaf function",
    0x08: "filter returns EXCEPTION_CONTINUE_EXECUTION",
    0x10: "vectored handler steps over int3",
    0x20: "exception caught in the caller's frame",
    0x40: "bad pointer read by an API faults in its caller",
    0x80: "hardware breakpoint from SetThreadContext, resume flag, and disarming",
    0x100: "vectored handler catches a fault of its own in __try, then continues",
    0x200: "read of the reserved range above the stack faults at that address",
    0x400: "C++ frame with no catch block passes a fault on to the outer frame",
}

SEH_CASES_X86 = {
    0x800: "fault context has the native x86 selectors",
    0x1000: "NtContinue resumes at a context from RtlCaptureContext",
}


@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_seh_cases(config, load_test_bin, run_test, arch):
    cfg = copy.deepcopy(config)
    cfg["exceptions"]["dispatch"] = True
    report = run_test(cfg, load_test_bin(f"seh_cases_{arch}.exe.xz"))

    ep = report.runs[0]
    assert ep.error is None
    cases = SEH_CASES | SEH_CASES_X86 if arch == "x86" else SEH_CASES
    failed = [case for bit, case in cases.items() if not ep.return_value & bit]
    assert not failed

    exceptions = [(e.exception_code, e.address) for e in ep.events if e.event == "exception"]
    assert exceptions == [
        (0xE0000001, None),
        (0xE0000002, None),
        (0xC0000005, 0x0),
        (0xE0000003, None),
        (0x80000003, None),
        (0xE0000005, None),
        (0xC0000005, 0x10),
        (0x80000004, None),
        (0x80000004, None),
        (0xE0000009, None),
        (0xC0000005, 0x0),
        (0xC0000005, 0x1300000),
        (0xC0000005, 0x0),
    ] + ([(0xC0000005, 0x0)] if arch == "x86" else [])


@pytest.mark.parametrize("accesses", [False, True])
@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_an_exception_that_an_api_raises_has_the_pos_of_the_api_call(config, load_test_bin, run_test, arch, accesses):
    cfg = copy.deepcopy(config)
    cfg["limits"]["instructions"] = 10_000_000
    cfg["memory"]["accesses"] = accesses
    report = run_test(cfg, load_test_bin(f"seh_cases_{arch}.exe.xz"))

    events = report.runs[0].events
    raised = [
        (exception, call)
        for exception, call in zip(events, events[1:])
        if exception.event == "exception" and call.event == "api" and call.api_name == "kernel32.RaiseException"
    ]
    # The access violation of an API handler comes after the api event of its call.
    faulted = [
        (exception, call)
        for call, exception in zip(events, events[1:])
        if exception.event == "exception" and call.event == "api" and call.api_name == "kernel32.RtlMoveMemory"
    ]
    assert len(raised) == 5
    assert len(faulted) == 1
    for exception, call in raised + faulted:
        assert call.pos.tick is not None
        assert exception.pos.model_dump(exclude={"seq"}) == call.pos.model_dump(exclude={"seq"})
    instructions = [exception.instruction for exception, _ in raised + faulted]
    # raise_uncaught of the x64 build ends with a jmp to RaiseException. Without memory.accesses, the emulator
    # finds no call site for a jmp at the end of a function.
    assert instructions.count(None) == (1 if arch == "x64" and not accesses else 0)
    assert all(instruction.startswith(("call", "jmp")) for instruction in instructions if instruction is not None)


def test_fault_in_finally_continues_the_unwind_in_progress(config):
    """
    The fault of the __finally block replaces the first exception, and the __finally block runs once.

    The function is __try { __try { fault } __finally { count++; fault } } __except (1) { return 42; }
    """
    with Speakeasy(config=config) as se:
        code = se.load_shellcode(data=b"\xc3" * 0x1000, arch="amd64")
        function, finally_block, except_block, handler, unwind_info, table, count = range(0x200, 0x900, 0x100)
        fault = b"\x31\xc0\x8b\x00"  # xor eax, eax; mov eax, [rax]
        leave = b"\x48\x83\xc4\x28\xc3"  # add rsp, 0x28; ret
        se.mem_write(code + function, b"\x48\x83\xec\x28" + fault + b"\x90" + leave)
        se.mem_write(code + finally_block, b"\xff\x05" + struct.pack("<i", count - finally_block - 6) + fault + b"\xc3")
        se.mem_write(code + except_block, b"\xb8\x2a\x00\x00\x00" + leave)
        c_specific_handler = get_api(se, "ntdll", "__C_specific_handler")
        se.mem_write(code + handler, b"\x48\xb8" + struct.pack("<Q", c_specific_handler) + b"\xff\xe0")
        # version 1 with exception and unwind handlers, a prologue of 4 bytes that allocates 0x28 bytes, two scopes
        body = (function + 4, function + 9)
        info = struct.pack("<8B", 0x19, 4, 1, 0, 4, 0x42, 0, 0) + struct.pack("<II", handler, 2)
        info += struct.pack("<8I", *body, finally_block, 0, *body, 1, except_block)
        se.mem_write(code + unwind_info, info)
        se.mem_write(code + table, struct.pack("<III", function, function + 14, unwind_info))
        se.mem_write(code + count, bytes(4))
        add_table = guest_call(8, get_api(se, "kernel32", "RtlAddFunctionTable"), code + table, 1, code)
        se.mem_write(code, add_table + guest_call(8, code + function) + b"\xc3")

        se.run_shellcode(code)

        run = se.get_report().runs[0]
        assert run.error is None
        assert run.return_value == 42
        assert struct.unpack("<I", se.mem_read(code + count, 4)) == (1,)
        assert [e.exception_code for e in run.events if e.event == "exception"] == [0xC0000005] * 2
