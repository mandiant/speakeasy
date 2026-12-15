"""x86 exception handlers that MSVC's language handlers do not cover."""

import struct

from speakeasy import Speakeasy
from tests.guest_harness import get_api


def dword(value):
    return struct.pack("<I", value)


def test_handler_that_unwinds_and_jumps_to_its_frame(config):
    """
    A handler in the image calls RtlUnwind and jumps into its frame instead of returning.

    _except_handler4 of a static CRT is such a handler. Five faults happen at one address.
    """
    with Speakeasy(config=config) as se:
        code = se.load_shellcode(data=b"\xcc" * 0x1000, arch="x86")
        data = se.mem_alloc(0x1000)
        saved, count = data, data + 4
        handler = code + 0x100

        again = b"\x68" + dword(handler)  # push handler
        again += b"\x64\xff\x35" + dword(0)  # push fs:[0]
        again += b"\x64\x89\x25" + dword(0)  # mov fs:[0], esp
        again += b"\x89\x25" + dword(saved)  # mov [saved], esp
        again += b"\xc7\x05" + dword(0) + dword(1)  # mov dword [0], 1
        recover = b"\x8b\x25" + dword(saved)  # mov esp, [saved]
        recover += b"\x64\x8f\x05" + dword(0)  # pop fs:[0]
        recover += b"\x83\xc4\x04"  # add esp, 4
        recover += b"\xff\x05" + dword(count)  # inc dword [count]
        recover += b"\x4b"  # dec ebx
        recover += b"\x75" + bytes([(-(len(again) + len(recover) + 2)) & 0xFF])  # jnz again
        main = b"\x53\xbb" + dword(5) + again + recover  # push ebx; mov ebx, 5
        main += b"\xa1" + dword(count) + b"\x5b\xc3"  # mov eax, [count]; pop ebx; ret
        recover_address = code + 6 + len(again)

        unwinding = b"\xb8" + dword(1) + b"\xc3"  # return ExceptionContinueSearch
        take = b"\x6a\x00\x50"  # push 0 (return value); push eax (record)
        take += b"\x68" + dword(recover_address)  # push recover
        take += b"\xff\x74\x24\x14"  # push the establisher frame
        take += b"\xb8" + dword(get_api(se, "kernel32", "RtlUnwind")) + b"\xff\xd0"  # call RtlUnwind
        take += b"\xb8" + dword(recover_address) + b"\xff\xe0"  # jmp recover
        handler_code = b"\x8b\x44\x24\x04"  # mov eax, [esp + 4]  (record)
        handler_code += b"\xf7\x40\x04" + dword(6)  # test dword [eax + 4], EXCEPTION_UNWINDING | EXIT_UNWIND
        handler_code += b"\x75" + bytes([len(take)]) + take + unwinding  # jnz unwinding

        se.mem_write(code, main)
        se.mem_write(handler, handler_code)

        se.run_shellcode(code)

        run = se.get_report().runs[0]
        assert run.error is None
        assert run.return_value == 5


def test_handler_finds_its_registration_after_the_dispatcher_registration(config):
    """
    The dispatcher calls a handler with one more registration at fs:[0], whose Next is the handler's registration.

    Packers such as Petite read [[fs:0]] in the handler to find their own registration. After the handler
    returns, the dispatcher unlinks its registration again.
    """
    with Speakeasy(config=config) as se:
        code = se.load_shellcode(data=b"\xcc" * 0x1000, arch="x86")
        data = se.mem_alloc(0x1000)
        found, unlinked = data, data + 4
        handler = code + 0x100

        main = b"\x68" + dword(handler)  # push handler
        main += b"\x64\xff\x35" + dword(0)  # push fs:[0]
        main += b"\x64\x89\x25" + dword(0)  # mov fs:[0], esp
        main += b"\xc7\x05" + dword(0) + dword(1)  # mov dword [0], 1
        main += b"\x64\xa1" + dword(0)  # mov eax, fs:[0]
        main += b"\x39\xe0"  # cmp eax, esp
        main += b"\x0f\x94\x05" + dword(unlinked)  # sete [unlinked]
        main += b"\x64\x8f\x05" + dword(0)  # pop fs:[0]
        main += b"\x83\xc4\x04\xc3"  # add esp, 4; ret

        handler_code = b"\x64\xa1" + dword(0)  # mov eax, fs:[0]
        handler_code += b"\x8b\x00"  # mov eax, [eax]
        handler_code += b"\x3b\x44\x24\x08"  # cmp eax, [esp + 8]  (the registration of this handler)
        handler_code += b"\x0f\x94\x05" + dword(found)  # sete [found]
        handler_code += b"\x8b\x44\x24\x0c"  # mov eax, [esp + 0xc]  (context)
        handler_code += b"\x83\x80" + dword(0xB8) + b"\x0a"  # add dword [eax + Eip], 10  (skip the faulting mov)
        handler_code += b"\x31\xc0\xc3"  # return ExceptionContinueExecution

        se.mem_write(code, main)
        se.mem_write(handler, handler_code)

        se.run_shellcode(code)

        assert se.get_report().runs[0].error is None
        assert se.mem_read(found, 1) == b"\x01"
        assert se.mem_read(unlinked, 1) == b"\x01"


def test_unwind_handler_finds_its_registration_after_the_unwind_registration(config):
    """
    RtlUnwind calls a handler with one more registration at fs:[0], whose Next is the registration of the handler.

    The outer handler takes the exception and unwinds the inner registration.
    """
    with Speakeasy(config=config) as se:
        code = se.load_shellcode(data=b"\xcc" * 0x1000, arch="x86")
        data = se.mem_alloc(0x1000)
        saved, found = data, data + 4
        outer, inner = code + 0x100, code + 0x200

        main = b"\x68" + dword(outer)  # push outer
        main += b"\x64\xff\x35" + dword(0)  # push fs:[0]
        main += b"\x64\x89\x25" + dword(0)  # mov fs:[0], esp
        main += b"\x89\x25" + dword(saved)  # mov [saved], esp
        main += b"\x68" + dword(inner)  # push inner
        main += b"\x64\xff\x35" + dword(0)  # push fs:[0]
        main += b"\x64\x89\x25" + dword(0)  # mov fs:[0], esp
        main += b"\xc7\x05" + dword(0) + dword(1)  # mov dword [0], 1
        recover_address = code + len(main)
        main += b"\x8b\x25" + dword(saved)  # mov esp, [saved]
        main += b"\x64\x8f\x05" + dword(0)  # pop fs:[0]
        main += b"\x83\xc4\x04\xc3"  # add esp, 4; ret

        outer_code = b"\x8b\x44\x24\x04"  # mov eax, [esp + 4]  (record)
        outer_code += b"\x6a\x00\x50"  # push 0 (return value); push eax (record)
        outer_code += b"\x68" + dword(recover_address)  # push recover
        outer_code += b"\xff\x74\x24\x14"  # push the establisher frame
        outer_code += b"\xb8" + dword(get_api(se, "kernel32", "RtlUnwind")) + b"\xff\xd0"  # call RtlUnwind
        outer_code += b"\xb8" + dword(recover_address) + b"\xff\xe0"  # jmp recover

        search = b"\xb8" + dword(1) + b"\xc3"  # return ExceptionContinueSearch
        check = b"\x64\xa1" + dword(0)  # mov eax, fs:[0]
        check += b"\x8b\x00"  # mov eax, [eax]
        check += b"\x3b\x44\x24\x08"  # cmp eax, [esp + 8]  (the registration of this handler)
        check += b"\x0f\x94\x05" + dword(found)  # sete [found]
        inner_code = b"\x8b\x44\x24\x04"  # mov eax, [esp + 4]  (record)
        inner_code += b"\xf7\x40\x04" + dword(6)  # test dword [eax + 4], EXCEPTION_UNWINDING | EXIT_UNWIND
        inner_code += b"\x74" + bytes([len(check)]) + check + search  # jz search

        se.mem_write(code, main)
        se.mem_write(outer, outer_code)
        se.mem_write(inner, inner_code)

        se.run_shellcode(code)

        assert se.get_report().runs[0].error is None
        assert se.mem_read(found, 1) == b"\x01"
