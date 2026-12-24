# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

import logging
import uuid
from typing import TYPE_CHECKING

import speakeasy.winenv.defs.windows.windows as windefs
from speakeasy.winenv.defs.enums import RPC_C_AUTHN_LEVEL, RPC_C_IMP_LEVEL
from speakeasy.winenv.defs.lookup import decode
from speakeasy.winenv.defs.windows import com as comdefs

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.netman import NetworkManager
    from speakeasy.windows.win32 import Win32Emulator

logger = logging.getLogger(__name__)


class Ole32(api.ApiHandler):
    name = "ole32"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)
        self.netman: NetworkManager = emu.get_network_manager()
        self.com_init: dict[int, tuple[int, int]] = {}

    def co_initialize(self, emu, model):
        tid = emu.get_current_thread().id
        count, current = self.com_init.get(tid, (0, None))
        if count and current != model:
            return comdefs.RPC_E_CHANGED_MODE
        self.com_init[tid] = (count + 1, model)
        return comdefs.S_FALSE if count else windefs.S_OK

    def co_uninitialize(self, emu):
        tid = emu.get_current_thread().id
        count, model = self.com_init.get(tid, (0, 0))
        if count > 1:
            self.com_init[tid] = (count - 1, model)
        else:
            self.com_init.pop(tid, None)

    @apihook("OleInitialize", argc=1)
    def OleInitialize(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT OleInitialize(
            LPVOID pvReserved
        );
        """
        return self.co_initialize(emu, comdefs.COINIT_APARTMENTTHREADED)

    @apihook("OleUninitialize", argc=0)
    def OleUninitialize(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        void OleUninitialize();
        """
        self.co_uninitialize(emu)

    @apihook("CoInitialize", argc=1)
    def CoInitialize(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CoInitialize(
            LPVOID pvReserved
        );
        """
        return self.co_initialize(emu, comdefs.COINIT_APARTMENTTHREADED)

    @apihook("CoInitializeEx", argc=2)
    def CoInitializeEx(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CoInitializeEx(
            LPVOID pvReserved,
            DWORD dwCoInit
        );
        """
        pvReserved, dwCoInit = argv
        return self.co_initialize(emu, dwCoInit & comdefs.COINIT_APARTMENTTHREADED)

    @apihook("CoUninitialize", argc=0)
    def CoUninitialize(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        void CoUninitialize();
        """
        self.co_uninitialize(emu)

    @apihook("CoInitializeSecurity", argc=9)
    def CoInitializeSecurity(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CoInitializeSecurity(
            PSECURITY_DESCRIPTOR pSecDesc,
            LONG cAuthSvc,
            SOLE_AUTHENTICATION_SERVICE *asAuthSvc,
            void *pReserved1,
            DWORD dwAuthnLevel,
            DWORD dwImpLevel,
            void *pAuthList,
            DWORD dwCapabilities,
            void *pReserved3
        );
        """
        rv = windefs.S_OK

        ctx.args["dwAuthnLevel"].display = decode(RPC_C_AUTHN_LEVEL, argv[4])
        ctx.args["dwImpLevel"].display = decode(RPC_C_IMP_LEVEL, argv[5])

        return rv

    @apihook("CoCreateInstance", argc=5)
    def CoCreateInstance(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CoCreateInstance(
            REFCLSID rclsid,
            LPUNKNOWN pUnkOuter,
            DWORD dwClsContext,
            REFIID riid,
            LPVOID *ppv
        );
        """
        rclsid, pUnkOuter, dwClsContext, riid, ppv = argv
        rv = windefs.S_OK

        clsid_bytes = self.mem_read(rclsid, self.sizeof(windefs.GUID()))
        clsid_str = comdefs.convert_guid_bytes_to_str(clsid_bytes)
        clsid_name = comdefs.get_clsid(clsid_str)
        if clsid_name:
            ctx.args["rclsid"].display = clsid_name
            riid_bytes = self.mem_read(riid, self.sizeof(windefs.GUID()))
            riid_str = comdefs.convert_guid_bytes_to_str(riid_bytes)
            iid_name = comdefs.get_iid(riid_str)
            if iid_name:
                ctx.args["riid"].display = iid_name
                if ppv:
                    ci = emu.com.get_interface(emu, emu.get_ptr_size(), iid_name.replace("IID_", ""))
                    pv = self.mem_alloc(emu.get_ptr_size(), tag=f"emu.COM.pv_{iid_name}")
                    self.write_ptr(pv, ci.address)
                    self.write_ptr(ppv, pv)
                return rv
            logger.info("Unsupported COM IID %s", riid_str)
            rv = comdefs.E_NOINTERFACE
        else:
            logger.info("Unsupported COM CLSID %s", clsid_str)
            rv = comdefs.REGDB_E_CLASSNOTREG

        if ppv:
            self.mem_write(ppv, b"\x00" * emu.get_ptr_size())
        return rv

    @apihook("CoGetObject", argc=4)
    def CoGetObject(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CoGetObject(
            LPCWSTR pszName,
            BIND_OPTS *pBindOptions,
            REFIID riid,
            void **ppv
        );

        No moniker names are modeled, so every name fails to parse.
        """
        pszName, pBindOptions, riid, ppv = argv

        if pszName:
            ctx.args["pszName"].display = self.read_mem_string(pszName, 2)
        if ppv:
            self.mem_write(ppv, b"\x00" * emu.get_ptr_size())
        return comdefs.MK_E_SYNTAX

    @apihook("CoSetProxyBlanket", argc=8)
    def CoSetProxyBlanket(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CoSetProxyBlanket(
            IUnknown *pProxy,
            DWORD dwAuthnSvc,
            DWORD dwAuthzSvc,
            OLECHAR *pServerPrincName,
            DWORD dwAuthnLevel,
            DWORD dwImpLevel,
            RPC_AUTH_IDENTITY_HANDLE pAuthInfo,
            DWORD dwCapabilities
        );
        """
        return windefs.S_OK

    @apihook("StringFromCLSID", argc=2)
    def StringFromCLSID(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT StringFromCLSID(
            REFCLSID rclsid,
            LPOLESTR *lplpsz
        );
        """
        rclsid, lplpsz = argv
        if not rclsid or not lplpsz:
            return windefs.E_INVALIDARG
        rv = windefs.S_OK

        guid = self.mem_read(rclsid, self.sizeof(windefs.GUID()))
        u = comdefs.convert_guid_bytes_to_str(guid)
        ctx.args["lplpsz"].display = u
        u = (u + "\x00").encode("utf-16le")

        ptr = self.mem_alloc(len(u), tag="api.StringFromCLSID")
        self.mem_write(ptr, u)

        self.write_ptr(lplpsz, ptr)

        return rv

    @apihook("CLSIDFromProgID", argc=2)
    def CLSIDFromProgID(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CLSIDFromProgID(
            LPCOLESTR lpszProgID,
            LPCLSID lpclsid
        );
        """
        lpszProgID, lpclsid = argv
        if not lpszProgID or not lpclsid:
            return windefs.E_INVALIDARG

        progid = self.read_mem_string(lpszProgID, 2)
        clsid = comdefs.PROGID_CLSIDS.get(progid.lower())
        if clsid is None:
            self.mem_write(lpclsid, b"\x00" * 16)
            return comdefs.CO_E_CLASSSTRING

        self.mem_write(lpclsid, uuid.UUID(clsid).bytes_le)
        ctx.args["lpclsid"].display = clsid
        return windefs.S_OK

    @apihook("CLSIDFromProgIDEx", argc=2)
    def CLSIDFromProgIDEx(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CLSIDFromProgIDEx(
            LPCOLESTR lpszProgID,
            LPCLSID lpclsid
        );
        """
        return self.CLSIDFromProgID(emu, argv, ctx)

    @apihook("StringFromGUID2", argc=3)
    def StringFromGUID2(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        int StringFromGUID2(
            REFGUID rguid,
            LPOLESTR lpsz,
            int cchMax
        );
        """
        rguid, lpsz, cchMax = argv

        guid = self.mem_read(rguid, self.sizeof(windefs.GUID()))
        u = comdefs.convert_guid_bytes_to_str(guid) + "\x00"
        if cchMax < len(u):
            return 0

        self.write_mem_string(u, lpsz, 2)
        ctx.args["lpsz"].display = u[:-1]
        return len(u)

    @apihook("CoTaskMemAlloc", argc=1)
    def CoTaskMemAlloc(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        LPVOID CoTaskMemAlloc(
            SIZE_T cb
        );
        """
        (cb,) = argv
        return self.heap_alloc(max(cb, 1), heap="CoTaskMemAlloc")

    @apihook("CoTaskMemRealloc", argc=2)
    def CoTaskMemRealloc(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        LPVOID CoTaskMemRealloc(
            LPVOID pv,
            SIZE_T cb
        );
        """
        pv, cb = argv
        if pv and not cb:
            self.heap_free(pv)
            return 0
        new = self.heap_alloc(max(cb, 1), heap="CoTaskMemAlloc")
        if pv:
            old = self.heap_size(pv)
            if old is None:
                self.heap_free(new)
                return 0
            self.mem_write(new, self.mem_read(pv, min(old, cb)))
            self.heap_free(pv)
        return new

    @apihook("CoTaskMemFree", argc=1)
    def CoTaskMemFree(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        void CoTaskMemFree(
            LPVOID pv
        );
        """
        (pv,) = argv
        if pv:
            self.heap_free(pv)

    @apihook("CoCreateGuid", argc=1)
    def CoCreateGuid(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HRESULT CoCreateGuid(
            GUID *pguid
        );
        """
        (pguid,) = argv
        if not pguid:
            return windefs.E_INVALIDARG
        self.mem_write(pguid, uuid.UUID(bytes=emu.rng.randbytes(16), version=4).bytes_le)
        return windefs.S_OK
