import struct
from typing import Any

import pytest

from speakeasy import Speakeasy
from speakeasy.winenv import arch as e_arch
from tests.guest_harness import guest_call
from tests.handler_harness import call
from tests.test_cpu_exceptions import RETURN_42, STATUS_INTEGER_DIVIDE_BY_ZERO, vectored_handler_x86


def dword(value: int) -> bytes:
    return struct.pack("<I", value & 0xFFFFFFFF)


def test_compiler_helpers_keep_the_x86_stack_of_the_caller(config: dict[str, Any]) -> None:
    config["apis"]["stubs"] = True
    with Speakeasy(config=config) as se:
        se.run_shellcode(se.load_shellcode(data=b"\xc3", arch="x86"))
        emu = se.emu
        code, data = se.mem_alloc(0x1000), se.mem_alloc(0x1000)
        out, number = data, data + 0x100
        se.mem_write(number, struct.pack("<d", -12345678901.75))

        main = b"\x55\x89\xe5"  # push ebp; mov ebp, esp
        main += b"\xb8" + dword(0x2000)  # mov eax, 0x2000
        main += b"\xb9" + dword(emu.get_proc("ntdll", "_chkstk")) + b"\xff\xd1"  # call _chkstk
        main += b"\x89\xe8\x29\xe0\xa3" + dword(out)  # [out] = ebp - esp
        main += b"\x6a\x00\x6a\x07"  # push 7 as a 64-bit divisor
        main += b"\x68" + dword(0x00000016) + b"\x68" + dword(0x00000003)  # push 0x16_00000003
        main += b"\xb9" + dword(emu.get_proc("ntdll", "_aulldiv")) + b"\xff\xd1"  # call _aulldiv
        main += b"\xa3" + dword(out + 4) + b"\x89\x15" + dword(out + 8)  # [out + 4] = eax, [out + 8] = edx
        main += b"\xdd\x05" + dword(number)  # fld qword [number]
        main += b"\xb9" + dword(emu.get_proc("msvcrt", "_ftol2_sse")) + b"\xff\xd1"  # call _ftol2_sse
        main += b"\xa3" + dword(out + 12) + b"\x89\x15" + dword(out + 16)  # [out + 12] = eax, [out + 16] = edx
        main += b"\x89\xe8\x29\xe0\xa3" + dword(out + 20)  # [out + 20] = ebp - esp
        main += b"\xc9\xc3"  # leave; ret
        se.mem_write(code, main)

        se.call(code)

        assert se.get_report().runs[-1].error is None
        frame, quotient_lo, quotient_hi, number_lo, number_hi, frame_after = struct.unpack("<6I", se.mem_read(out, 24))
        assert frame == frame_after == 0x2000
        assert quotient_hi << 32 | quotient_lo == 0x16_00000003 // 7
        assert number_hi << 32 | number_lo == -12345678901 & 0xFFFFFFFFFFFFFFFF
        assert emu.reg_read(e_arch.X86_REG_FPSW) >> 11 & 7 == 0


@pytest.mark.parametrize(
    ("name", "argv", "expected"),
    [
        ("_alldiv", [-7, -1, 2, 0], -3),
        ("_alldiv", [7, 0, -2, -1], -3),
        ("_allrem", [-7, -1, 2, 0], -1),
        ("_allrem", [7, 0, -2, -1], 1),
    ],
)
def test_signed_division_rounds_toward_zero(dll_emu: Speakeasy, name: str, argv: list[int], expected: int) -> None:
    eax, _ = call(dll_emu, "ntdll", name, [v & 0xFFFFFFFF for v in argv])
    assert dll_emu.emu.reg_read(e_arch.X86_REG_EDX) << 32 | eax == expected & 0xFFFFFFFFFFFFFFFF


def test_division_by_zero_raises_an_exception_in_the_guest(config: dict[str, Any]) -> None:
    with Speakeasy(config=config) as se:
        se.run_shellcode(se.load_shellcode(data=b"\xc3", arch="x86"))
        emu = se.emu
        code, data = se.mem_alloc(0x1000), se.mem_alloc(0x1000)
        handler = code + 0x800
        se.mem_write(handler, vectored_handler_x86(data, 0))

        main = guest_call(4, emu.get_proc("kernel32", "AddVectoredExceptionHandler"), 1, handler)
        main += guest_call(4, emu.get_proc("ntdll", "_aulldiv"), 5, 0, 0, 0)
        se.mem_write(code, main + RETURN_42)

        se.call(code)

        run = se.get_report().runs[-1]
        assert run.error is None
        assert run.return_value == 42
        assert se.mem_read(data, 4) == dword(STATUS_INTEGER_DIVIDE_BY_ZERO)


@pytest.mark.parametrize(
    ("name", "quotient", "remainder"),
    [("_alldvrm", -3, -1), ("_aulldvrm", 0x7FFFFFFF_FFFFFFFC, 1)],
)
def test_divide_and_remainder_helpers_return_both_results(
    dll_emu: Speakeasy, name: str, quotient: int, remainder: int
) -> None:
    emu = dll_emu.emu
    eax, _ = call(dll_emu, "ntdll", name, [-7 & 0xFFFFFFFF, 0xFFFFFFFF, 2, 0])
    assert emu.reg_read(e_arch.X86_REG_EDX) << 32 | eax == quotient & 0xFFFFFFFFFFFFFFFF
    assert emu.reg_read(e_arch.X86_REG_EBX) << 32 | emu.reg_read(e_arch.X86_REG_ECX) == remainder & 0xFFFFFFFFFFFFFFFF


@pytest.mark.parametrize(("name", "alignment"), [("_alloca_probe_8", 8), ("_alloca_probe_16", 16)])
def test_aligned_alloca_probes_move_esp_to_an_aligned_frame(config: dict[str, Any], name: str, alignment: int) -> None:
    config["apis"]["stubs"] = True
    with Speakeasy(config=config) as se:
        se.run_shellcode(se.load_shellcode(data=b"\xc3", arch="x86"))
        code, out = se.mem_alloc(0x1000), se.mem_alloc(0x1000)

        main = b"\x89\x25" + dword(out)  # [out] = esp
        main += b"\xb8" + dword(0x1001)  # mov eax, 0x1001
        main += b"\xb9" + dword(se.emu.get_proc("ntdll", name)) + b"\xff\xd1"  # call the helper
        main += b"\x89\x25" + dword(out + 4)  # [out + 4] = esp
        main += b"\x8b\x25" + dword(out) + b"\xc3"  # mov esp, [out]; ret
        se.mem_write(code, main)

        se.call(code)

        assert se.get_report().runs[-1].error is None
        before, after = struct.unpack("<2I", se.mem_read(out, 8))
        assert after == (before - 0x1001) & -alignment


def test_x64_chkstk_keeps_rax_and_rsp(config: dict[str, Any]) -> None:
    config["apis"]["stubs"] = True
    with Speakeasy(config=config) as se:
        se.run_shellcode(se.load_shellcode(data=b"\xc3", arch="x64"))
        code, out = se.mem_alloc(0x1000), se.mem_alloc(0x1000)

        main = b"\x48\x89\xe2"  # mov rdx, rsp
        main += b"\x48\xc7\xc0" + dword(0x3000)  # mov rax, 0x3000
        main += b"\x49\xb8" + struct.pack("<Q", se.emu.get_proc("ntdll", "__chkstk"))  # mov r8, __chkstk
        main += b"\x41\xff\xd0"  # call r8
        main += b"\x48\x29\xe2"  # sub rdx, rsp
        main += b"\x48\xa3" + struct.pack("<Q", out)  # [out] = rax
        main += b"\x48\x89\xd0\x48\xa3" + struct.pack("<Q", out + 8)  # [out + 8] = rdx
        main += b"\xc3"  # ret
        se.mem_write(code, main)

        se.call(code)

        assert se.get_report().runs[-1].error is None
        assert struct.unpack("<2Q", se.mem_read(out, 16)) == (0x3000, 0)


@pytest.mark.parametrize(
    ("dll", "name", "popped"),
    [
        ("msvcrt", "_memccpy", 0),
        ("ntdll", "_memccpy", 0),
        ("msvcrt", "??0exception@@QAE@ABQBD@Z", 16),
        ("ntdll", "CsrGetProcessId", 16),
    ],
)
def test_x86_stub_pops_arguments_only_for_stdcall(config: dict[str, Any], dll: str, name: str, popped: int) -> None:
    config["apis"]["stubs"] = True
    with Speakeasy(config=config) as se:
        se.run_shellcode(se.load_shellcode(data=b"\xc3", arch="x86"))
        code, out = se.mem_alloc(0x1000), se.mem_alloc(0x1000)

        main = b"\x55\x89\xe5"  # push ebp; mov ebp, esp
        main += guest_call(4, se.emu.get_proc(dll, name), 1, 2, 3, 4)
        main += b"\x89\xe8\x29\xe0\xa3" + dword(out)  # [out] = ebp - esp
        main += b"\xc9\xc3"  # leave; ret
        se.mem_write(code, main)

        se.call(code)

        run = se.get_report().runs[-1]
        assert run.error is None
        assert [event.api_name for event in run.events if event.event == "api"] == [f"{dll}.{name}"]
        assert se.mem_read(out, 4) == dword(16 - popped)
