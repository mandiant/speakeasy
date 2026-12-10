from typing import TYPE_CHECKING

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator


class Bcryptprimitives(api.ApiHandler):
    """
    Implements exported functions from bcryptprimitives.dll
    """

    name = "bcryptprimitives"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)

    @apihook("ProcessPrng", argc=2)
    def ProcessPrng(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL ProcessPrng(
            PBYTE pbData,
            SIZE_T cbData
        );
        """
        pbData, cbData = argv
        self.mem_write(pbData, emu.rng.randbytes(cbData))
        return 1
