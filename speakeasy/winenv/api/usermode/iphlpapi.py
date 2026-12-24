# Copyright (C) 2022 Mandiant, Inc. All Rights Reserved.

import binascii
from typing import TYPE_CHECKING

import speakeasy.winenv.defs.windows.iphlpapi as iphlpapi_types
import speakeasy.winenv.defs.windows.windows as windefs
from speakeasy.winenv.codepage import encode_ansi

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator


class Iphlpapi(api.ApiHandler):
    """
    Implements exported functions from iphlpapi.dll
    """

    name = "iphlpapi"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)

        self.iphlpapi_types = iphlpapi_types

    @apihook("GetAdaptersInfo", argc=2)
    def GetAdaptersInfo(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG GetAdaptersInfo(
            PIP_ADAPTER_INFO AdapterInfo,
            PULONG SizePointer
        );
        """
        AdapterInfo, SizePointer = argv
        rv = 0

        adapters = emu.config.network.adapters
        adapter_count = len(adapters)

        size = self.iphlpapi_types.IP_ADAPTER_INFO(emu.get_ptr_size()).sizeof()
        if not AdapterInfo or self.read_dword(SizePointer) < size:
            self.write_dword(SizePointer, size)
            return windefs.ERROR_BUFFER_OVERFLOW

        for index, adapter in enumerate(adapters):
            adapter_info = self.iphlpapi_types.IP_ADAPTER_INFO(emu.get_ptr_size())

            name = encode_ansi(adapter.name or "")
            description = encode_ansi(adapter.description or "")
            adapter_info.AdapterName = name[: iphlpapi_types.MAX_ADAPTER_NAME_LENGTH]
            adapter_info.Description = description[: iphlpapi_types.MAX_ADAPTER_DESCRIPTION_LENGTH]
            adapter_info.AddressLength = 6
            adapter_info.Address = binascii.unhexlify((adapter.mac_address or "00-00-00-00-00-00").replace("-", ""))
            adapter_info.Type = iphlpapi_types.get_adapter_type(adapter.type)
            adapter_info.IpAddressList.IpAddress = (adapter.ip_address or "").encode("utf-8")
            adapter_info.IpAddressList.IpMask = (adapter.subnet_mask or "").encode("utf-8")
            adapter_info.DhcpEnabled = int(bool(adapter.dhcp_enabled))

            if index < adapter_count - 1:
                ptr_next = self.mem_alloc(adapter_info.sizeof(), tag="api.struct.IP_ADAPTER_INFO")
            else:
                ptr_next = 0

            adapter_info.Next = ptr_next
            self.mem_write(AdapterInfo, self.get_bytes(adapter_info))
            AdapterInfo = ptr_next

        return rv
