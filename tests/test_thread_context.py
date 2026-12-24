"""x64 thread contexts: sections by ContextFlags, debug registers, capture and restore."""

import struct

from speakeasy import Speakeasy
from tests.guest_harness import Deref, get_api, guest_call

CONTEXT_SIZE = 0x4D0
CONTEXT_DEBUG_REGISTERS = 0x100010
CURRENT_THREAD = 0xFFFFFFFFFFFFFFFE
CREATE_SUSPENDED = 4
RETURN_42 = b"\xb8\x2a\x00\x00\x00\xc3"


def field(se, context, offset):
    return struct.unpack("<Q", se.mem_read(context + offset, 8))[0]


def run(config, build):
    """Run the code build(se, data, call) returns, where call(name, *args) calls a kernel32 API."""
    se = Speakeasy(config=config)
    code = se.load_shellcode(data=b"\xcc" * 0x1000, arch="amd64")
    data = se.mem_alloc(0x2000)

    def call(name, *args, **kw):
        return guest_call(8, get_api(se, "kernel32", name), *args, **kw)

    se.mem_write(code, build(se, data, call) + RETURN_42)
    se.run_shellcode(code)
    return se, data, se.get_report().runs[0]


def test_get_thread_context_fills_only_requested_sections(config):
    def build(se, data, call):
        se.mem_write(data, b"\xaa" * CONTEXT_SIZE)
        se.mem_write(data + 0x30, struct.pack("<I", CONTEXT_DEBUG_REGISTERS))
        return call("GetThreadContext", CURRENT_THREAD, data)

    se, context, report = run(config, build)
    assert report.error is None
    assert [field(se, context, 0x48 + 8 * i) for i in range(6)] == [0] * 6  # Dr0-Dr3, Dr6, Dr7
    assert field(se, context, 0x78) == 0xAAAAAAAAAAAAAAAA  # Rax: not requested


def test_restore_context_continues_at_capture(config):
    def build(se, data, call):
        context, counter = data, data + 0x800
        code = call("RtlCaptureContext", context)
        code += b"\x48\xff\x04\x25" + struct.pack("<I", counter)  # inc qword [counter]
        code += b"\x48\x83\x3c\x25" + struct.pack("<I", counter) + b"\x02"  # cmp qword [counter], 2
        restore = call("RtlRestoreContext", context, 0)
        code += b"\x74" + bytes([len(restore)]) + restore  # je past the restore
        code += b"\x48\x8b\x04\x25" + struct.pack("<I", counter) + b"\xc3"  # return the count
        return code

    se, data, report = run(config, build)
    assert report.error is None
    assert report.return_value == 2
    assert field(se, data, 0x30) & 0xFFFFFFFF == 0x10000F  # CONTEXT_FULL | CONTEXT_SEGMENTS


def arm_breakpoint(se, call, context, address, thread=CURRENT_THREAD):
    """SetThreadContext with an execute breakpoint at address in Dr0."""
    se.mem_write(context + 0x30, struct.pack("<I", CONTEXT_DEBUG_REGISTERS))
    se.mem_write(context + 0x48, struct.pack("<Q", address))  # Dr0
    se.mem_write(context + 0x70, struct.pack("<Q", 1))  # Dr7: L0, break on execution
    return call("SetThreadContext", thread, context)


def call_absolute(address):
    return b"\x48\xb8" + struct.pack("<Q", address) + b"\xff\xd0"  # mov rax, address; call rax


def breakpoint_target(se):
    """A function that returns 1, and a vectored handler that counts its breakpoints and resumes with RF."""
    target = se.mem_alloc(0x1000)
    counter = target + 0x800
    handler = target + 0x100
    se.mem_write(target, b"\xb8\x01\x00\x00\x00\xc3")
    se.mem_write(
        handler,
        b"\x48\xff\x04\x25"
        + struct.pack("<I", counter)  # inc qword [counter]
        + b"\x48\x8b\x41\x08"  # mov rax, [rcx + 8]  (ContextRecord)
        + b"\x81\x48\x44\x00\x00\x01\x00"  # or dword [rax + EFlags], RF
        + b"\xb8\xff\xff\xff\xff\xc3",  # return EXCEPTION_CONTINUE_EXECUTION
    )
    return target, handler, counter


def test_breakpoint_on_translated_code(config):
    # The target runs before the breakpoint is set, so its code is already translated.
    counter = 0

    def build(se, data, call):
        nonlocal counter
        target, handler, counter = breakpoint_target(se)
        return (
            call("AddVectoredExceptionHandler", 1, handler)
            + call_absolute(target)
            + arm_breakpoint(se, call, data, target)
            + call_absolute(target)
            + call_absolute(target)
        )

    se, _, report = run(config, build)
    assert report.error is None
    assert field(se, counter, 0) == 2


def test_set_debug_registers_keeps_the_rest_of_a_suspended_thread(config):
    CREATE_SUSPENDED = 0x4
    CONTEXT_FULL = 0x10000B

    def build(se, data, call):
        thread, before, after, debug = data, data + 0x100, data + 0x600, data + 0xB00
        for context in (before, after):
            se.mem_write(context + 0x30, struct.pack("<I", CONTEXT_FULL))
        code = call("CreateThread", 0, 0, 0x1000, 0x1234, CREATE_SUSPENDED, 0, store=thread)
        code += call("GetThreadContext", Deref(thread), before)
        code += arm_breakpoint(se, call, debug, 0x1000, Deref(thread))
        code += call("GetThreadContext", Deref(thread), after)
        return code

    se, data, report = run(config, build)
    assert report.error is None
    before, after = data + 0x100, data + 0x600
    assert se.mem_read(before + 0x78, 0x100 - 0x78) == se.mem_read(after + 0x78, 0x100 - 0x78)  # Rax through Rip


def test_resumed_thread_starts_with_its_changed_context(config):
    CONTEXT_CONTROL_AND_INTEGER = 0x100003

    def build(se, data, call):
        original = se.mem_alloc(0x1000)
        replacement = se.mem_alloc(0x1000)
        se.mem_write(original, b"\xc3")
        se.mem_write(replacement, b"\x48\x89\xd8\xc3")  # mov rax, rbx; ret
        thread, context = data, data + 0x100
        se.mem_write(context + 0x30, struct.pack("<I", CONTEXT_CONTROL_AND_INTEGER))
        code = call("CreateThread", 0, 0, original, 0, CREATE_SUSPENDED, 0, store=thread)
        code += call("GetThreadContext", Deref(thread), context)
        for offset, value in ((0x90, 0x1234), (0xF8, replacement)):  # Rbx, Rip
            code += b"\x48\xc7\x04\x25" + struct.pack("<II", context + offset, value)  # mov qword [...], value
        code += call("SetThreadContext", Deref(thread), context)
        return code + call("ResumeThread", Deref(thread))

    se, _, report = run(config, build)
    assert report.error is None
    assert se.get_report().runs[1].return_value == 0x1234
