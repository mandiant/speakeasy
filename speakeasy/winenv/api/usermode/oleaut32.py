# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

import struct
from typing import TYPE_CHECKING

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator

MAX_BSTR_SIZE = 0x7FFFFFFF


class OleAut32(api.ApiHandler):
    name = "oleaut32"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)

    def alloc_bstr(self, size: int, source: int = 0) -> int:
        """
        Allocate a BSTR: ``size`` in 4 bytes, then the data, to which the BSTR points, and a NUL.

        Copy the data from the address ``source`` if it is not 0. Return 0 if there is no free memory.
        """
        # https://docs.microsoft.com/en-us/previous-versions/windows/desktop/automat/bstr
        addr: int = self.heap_alloc(4 + size + 2, heap="SysAllocString") if size <= MAX_BSTR_SIZE else 0
        if not addr:
            return 0
        data = self.mem_read(source, size) if source and size else b""
        self.mem_write(addr, struct.pack("<I", size) + data)
        self.mem_write(addr + 4 + size, b"\x00\x00")
        return addr + 4

    def free_bstr(self, bstr: int) -> None:
        if bstr:
            self.heap_free(bstr - 4)

    @apihook("SysAllocString", argc=1, ordinal=2)
    def SysAllocString(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BSTR SysAllocString(
            const OLECHAR *psz
        );
        """
        (psz,) = argv
        if not psz:
            return 0

        alloc_str = self.read_mem_string(psz, 2)
        ctx.args["psz"].display = alloc_str
        return self.alloc_bstr(len(alloc_str.encode("utf-16le")), psz)

    @apihook("SysAllocStringLen", argc=2, ordinal=4)
    def SysAllocStringLen(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BSTR SysAllocStringLen(
            const OLECHAR *strIn,
            UINT ui
        );
        """
        strIn, ui = argv
        size = (ui & 0xFFFFFFFF) * 2

        bstr = self.alloc_bstr(size, strIn)
        if bstr and strIn:
            ctx.args["strIn"].display = self.mem_read(bstr, size).decode("utf-16le", errors="replace")
        return bstr

    @apihook("SysAllocStringByteLen", argc=2, ordinal=150)
    def SysAllocStringByteLen(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BSTR SysAllocStringByteLen(
            LPCSTR psz,
            UINT len
        );
        """
        psz, len = argv
        return self.alloc_bstr(len & 0xFFFFFFFF, psz)

    @apihook("SysReAllocStringLen", argc=3, ordinal=5)
    def SysReAllocStringLen(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        INT SysReAllocStringLen(
            BSTR *pbstr,
            const OLECHAR *psz,
            unsigned int len
        );
        """
        pbstr, psz, len = argv
        if not pbstr:
            return 0

        size = (len & 0xFFFFFFFF) * 2
        bstr = self.alloc_bstr(size, psz)
        if not bstr:
            return 0
        if psz:
            ctx.args["psz"].display = self.mem_read(bstr, size).decode("utf-16le", errors="replace")
        self.free_bstr(self.read_ptr(pbstr))
        self.write_ptr(pbstr, bstr)

        return 1

    @apihook("SysFreeString", argc=1, ordinal=6)
    def SysFreeString(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        void SysFreeString(
            BSTR bstrString
        );
        """
        if argv[0]:
            ctx.args["bstrString"].display = self.read_wide_string(argv[0])
            self.free_bstr(argv[0])

    @apihook("SysStringLen", argc=1, ordinal=7)
    def SysStringLen(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        UINT SysStringLen(
            BSTR pbstr
        );
        """
        return self.SysStringByteLen(emu, argv, ctx) // 2

    @apihook("SysStringByteLen", argc=1, ordinal=149)
    def SysStringByteLen(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        UINT SysStringByteLen(
            BSTR bstr
        );
        """
        (bstr,) = argv
        if not bstr:
            return 0
        return struct.unpack("<I", self.mem_read(bstr - 4, 4))[0]

    @apihook("VariantInit", argc=1, ordinal=8)
    def VariantInit(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        void VariantInit(
            VARIANTARG *pvarg
        );
        """
        (pvarg,) = argv
        if pvarg:
            size = 0x18 if emu.get_ptr_size() == 8 else 0x10
            self.mem_write(pvarg, b"\x00" * size)
