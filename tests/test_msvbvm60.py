import struct

from speakeasy import Speakeasy
from tests.pe_builder import build_pe

THUNRTMAIN = 100


def test_vb6_entry_point_ends_the_run_in_thunrtmain(config):
    """
    The entry point of a VB6 program passes its VB header to ThunRTMain, which it imports by ordinal.

    ThunRTMain does not return, so data follows the call.
    """

    def text(base, iat):
        code = b"\x68" + struct.pack("<I", base + 0x2000)  # push the VB header
        code += b"\xff\x15" + struct.pack("<I", base + iat["MSVBVM60.DLL", THUNRTMAIN])  # call ThunRTMain
        return code + b"\x00\x00"

    data, _ = build_pe(32, text=text, data=b"VB5!", imports={"MSVBVM60.DLL": [THUNRTMAIN]})
    with Speakeasy(config=config) as se:
        module = se.load_module(data=data)
        se.run_module(module)
        run = se.get_report().runs[0]

    assert run.error is None
    calls = [(event.api_name, [arg.value for arg in event.args]) for event in run.events if event.event == "api"]
    assert calls == [("msvbvm60.ThunRTMain", [module.base + 0x2000])]
