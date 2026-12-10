import struct
from typing import Any

import pytest

from speakeasy import Speakeasy
from speakeasy.winenv import arch as e_arch
from tests.guest_harness import guest_call
from tests.handler_harness import call

STATUS_INTEGER_DIVIDE_BY_ZERO = 0xC0000094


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
        se.mem_write(handler, b"\x8b\x44\x24\x04\x8b\x00\x8b\x00\xa3" + dword(data))  # [data] = ExceptionCode
        se.mem_write(handler + 13, b"\xb8\xff\xff\xff\xff\xc2\x04\x00")  # return EXCEPTION_CONTINUE_EXECUTION

        main = guest_call(4, emu.get_proc("kernel32", "AddVectoredExceptionHandler"), 1, handler)
        main += guest_call(4, emu.get_proc("ntdll", "_aulldiv"), 5, 0, 0, 0)
        main += b"\xb8\x2a\x00\x00\x00\xc3"  # mov eax, 42; ret
        se.mem_write(code, main)

        se.call(code)

        run = se.get_report().runs[-1]
        assert run.error is None
        assert run.return_value == 42
        assert se.mem_read(data, 4) == dword(STATUS_INTEGER_DIVIDE_BY_ZERO)
