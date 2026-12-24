# Copyright (C) 2021 FireEye, Inc. All Rights Reserved.

from typing import TYPE_CHECKING

import speakeasy.winenv.defs.windows.netapi32 as netapi32defs

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator


class NetUtils(api.ApiHandler):
    name = "netutils"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)

    @apihook("NetApiBufferFree", argc=1)
    def NetApiBufferFree(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NET_API_STATUS NetApiBufferFree(
            LPVOID Buffer
        );
        """
        (Buffer,) = argv
        if Buffer:
            self.heap_free(Buffer)
        return netapi32defs.NERR_Success
