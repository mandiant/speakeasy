# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

from typing import TYPE_CHECKING

import speakeasy.winenv.arch as _arch
import speakeasy.winenv.defs.windows.secur32 as sec32defs
import speakeasy.winenv.defs.windows.windows as windefs
from speakeasy.winenv.defs.enums import EXTENDED_NAME_FORMAT
from speakeasy.winenv.defs.lookup import decode

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator


class Secur32(api.ApiHandler):
    name = "secur32"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)

    @apihook("GetUserNameEx", argc=3, conv=_arch.CALL_CONV_STDCALL)
    def GetUserNameEx(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOLEAN GetUserNameEx(
            EXTENDED_NAME_FORMAT NameFormat,
            LPTSTR lpNameBuffer,
            PULONG nSize
        );

        Only NameSamCompatible and NameDisplay give a name. The other formats need a domain controller.
        """
        NameFormat, lpNameBuffer, nSize = argv

        cw = self.get_char_width(ctx)

        ctx.args["NameFormat"].display = decode(EXTENDED_NAME_FORMAT, NameFormat)

        user_name = emu.config.user.name
        if NameFormat == EXTENDED_NAME_FORMAT.NameSamCompatible:
            user_name = f"{emu.config.system.domain or emu.config.system.hostname}\\{user_name}"
        elif NameFormat != EXTENDED_NAME_FORMAT.NameDisplay:
            emu.set_last_error(windefs.ERROR_NONE_MAPPED)
            return 0
        user_name_len = len(user_name)

        ctx.args["lpNameBuffer"].display = user_name
        ctx.args["nSize"].display = hex(user_name_len)

        size = self.read_dword(nSize)
        if not lpNameBuffer or size < user_name_len + 1:
            self.write_dword(nSize, user_name_len + 1)
            emu.set_last_error(windefs.ERROR_MORE_DATA)
            return 0

        self.write_mem_string(user_name, lpNameBuffer, cw)
        self.write_dword(nSize, user_name_len)

        return 1

    @apihook("EncryptMessage", argc=4)
    def EncryptMessage(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        SECURITY_STATUS EncryptMessage(
            PCtxtHandle phContext,
            unsigned long fQOP,
            PSecBufferDesc pMessage,
            unsigned long MessageSeqNo
        );
        """
        phContext, fQOP, pMessage, MessageSeqNo = argv

        return sec32defs.SEC_E_INVALID_HANDLE
