from typing import TYPE_CHECKING

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator


class Msvbvm60(api.ApiHandler):
    """The Visual Basic 6 runtime, msvbvm60.dll."""

    name = "msvbvm60"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    @apihook("ThunRTMain", argc=1)
    def ThunRTMain(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        void ThunRTMain(
            PVOID pVbHeader
        );

        The entry point of a VB6 program calls ThunRTMain, which runs the program and then ends the process.
        Speakeasy does not model the VB6 runtime, so the handler ends the process at once.
        """
        self.exit_process()
        return 0
