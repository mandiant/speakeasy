# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

from typing import TYPE_CHECKING

import speakeasy.winenv.arch as _arch
import speakeasy.winenv.defs.windows.windows as windefs
import speakeasy.winenv.defs.wininet as inetdefs
from speakeasy.windows import netman
from speakeasy.winenv.defs.enums import HTTP_QUERY, INTERNET_FLAGS, INTERNET_OPTION
from speakeasy.winenv.defs.lookup import decode

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator


def crack_url(
    handler: api.ApiHandler, url: str, address: int, components: int, char_width: int, *, is_winhttp: bool
) -> bool:
    """
    Split the URL at ``address`` into the ``URL_COMPONENTS`` at ``components``.

    The function copies a part to the buffer of the caller, or writes a pointer into the URL if the caller gives no
    buffer. If the caller does not ask for the extra info, WinINet adds it to the path, and WinHTTP does not. WinHTTP
    accepts only http and https.
    """
    emu = handler.emu
    parts = inetdefs.split_url(url)
    comp = handler.mem_cast(inetdefs.URL_COMPONENTS(emu.get_ptr_size()), components)

    scheme = (parts["Scheme"] or "").lower()
    if not scheme or (is_winhttp and scheme not in inetdefs.WINHTTP_SCHEMES):
        emu.set_last_error(inetdefs.ERROR_INTERNET_UNRECOGNIZED_SCHEME)
        return False
    schemes = inetdefs.WINHTTP_SCHEMES if is_winhttp else inetdefs.INTERNET_SCHEMES
    comp.nScheme = schemes.get(scheme, inetdefs.INTERNET_SCHEME_UNKNOWN)
    port = inetdefs.get_url_port(parts["Port"])
    if parts["Port"] and port is None:
        emu.set_last_error(inetdefs.ERROR_INTERNET_INVALID_URL)
        return False
    comp.nPort = inetdefs.DEFAULT_PORTS.get(scheme, 0) if port is None else port

    is_path_with_extra_info = not is_winhttp and not comp.dwExtraInfoLength
    for part in ("Scheme", "HostName", "UserName", "Password", "UrlPath", "ExtraInfo"):
        size = getattr(comp, f"dw{part}Length")
        if not size:
            continue
        text = parts[part]
        if part == "UrlPath" and is_path_with_extra_info:
            text += parts["ExtraInfo"]
        length = len(text or "")
        buf = getattr(comp, f"lpsz{part}")
        if buf:
            if size <= length:
                setattr(comp, f"dw{part}Length", length + 1)
                handler.mem_write(components, comp.get_bytes())
                emu.set_last_error(windefs.ERROR_INSUFFICIENT_BUFFER)
                return False
            handler.write_mem_string(text or "", buf, char_width)
        elif text is not None:
            setattr(comp, f"lpsz{part}", address + parts.start(part) * char_width)
        setattr(comp, f"dw{part}Length", length)

    handler.mem_write(components, comp.get_bytes())
    return True


class Wininet(api.ApiHandler):
    """
    Implements network functions from wininet.dll
    """

    name = "wininet"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)

        self.netman: netman.NetworkManager = emu.get_network_manager()

    @apihook("InternetOpen", argc=5, conv=_arch.CALL_CONV_STDCALL)
    def InternetOpen(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HINTERNET InternetOpen(
            LPCTSTR lpszAgent,
            DWORD dwAccessType,
            LPCTSTR lpszProxy,
            LPCTSTR lpszProxyBypass,
            DWORD dwFlags
        );
        """
        lpszAgent: int | str
        lpszProxy: int | str
        lpszProxyBypass: int | str
        lpszAgent, dwAccessType, lpszProxy, lpszProxyBypass, dwFlags = argv

        cw = self.get_char_width(ctx)
        if lpszAgent:
            lpszAgent = self.read_mem_string(lpszAgent, cw)
            ctx.args["lpszAgent"].display = lpszAgent
        if lpszProxy:
            lpszProxy = self.read_mem_string(lpszProxy, cw)
            ctx.args["lpszProxy"].display = lpszProxy
        if lpszProxyBypass:
            lpszProxyBypass = self.read_mem_string(lpszProxyBypass, cw)
            ctx.args["lpszProxyBypass"].display = lpszProxyBypass

        conn = self.netman.new_wininet_inst(lpszAgent, dwAccessType, lpszProxy, lpszProxyBypass, dwFlags)
        hnd = conn.get_handle()
        return hnd

    @apihook("InternetConnect", argc=8, conv=_arch.CALL_CONV_STDCALL)
    def InternetConnect(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HINTERNET InternetConnect(
            HINTERNET hInternet,
            LPCTSTR lpszServerName,
            INTERNET_PORT nServerPort,
            LPCTSTR lpszUserName,
            LPCTSTR lpszPassword,
            DWORD dwService,
            DWORD dwFlags,
            DWORD_PTR dwContext
        );
        """
        lpszServerName: int | str
        lpszUserName: int | str
        lpszPassword: int | str
        hInternet, lpszServerName, nServerPort, lpszUserName, lpszPassword, dwService, dwFlags, dwContext = argv
        nServerPort &= 0xFFFF

        cw = self.get_char_width(ctx)
        if lpszServerName:
            lpszServerName = self.read_mem_string(lpszServerName, cw)
            ctx.args["lpszServerName"].display = lpszServerName
        if lpszUserName:
            lpszUserName = self.read_mem_string(lpszUserName, cw)
            ctx.args["lpszUserName"].display = lpszUserName
        if lpszPassword:
            lpszPassword = self.read_mem_string(lpszPassword, cw)
            ctx.args["lpszPassword"].display = lpszPassword

        wini = self.netman.get_wininet(hInternet, netman.WininetInstance)
        if not wini:
            emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
            return 0
        if not lpszServerName:
            emu.set_last_error(windefs.ERROR_INVALID_PARAMETER)
            return 0
        sess = wini.new_session(lpszServerName, nServerPort, lpszUserName, lpszPassword, dwService, dwFlags, dwContext)
        hdl = sess.get_handle()
        return hdl

    @apihook("HttpOpenRequest", argc=8, conv=_arch.CALL_CONV_STDCALL)
    def HttpOpenRequest(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HINTERNET HttpOpenRequest(
            HINTERNET hConnect,
            LPCTSTR lpszVerb,
            LPCTSTR lpszObjectName,
            LPCTSTR lpszVersion,
            LPCTSTR lpszReferrer,
            LPCTSTR *lplpszAcceptTypes,
            DWORD dwFlags,
            DWORD_PTR dwContext
        );
        """
        lpszVerb: int | str
        lpszObjectName: int | str
        lpszVersion: int | str
        lpszReferrer: int | str
        hConnect, lpszVerb, lpszObjectName, lpszVersion, lpszReferrer, lplpszAcceptTypes, dwFlags, dwContext = argv

        cw = self.get_char_width(ctx)
        if lpszVerb:
            lpszVerb = self.read_mem_string(lpszVerb, cw)
            ctx.args["lpszVerb"].display = lpszVerb
        if lpszObjectName:
            lpszObjectName = self.read_mem_string(lpszObjectName, cw)
            ctx.args["lpszObjectName"].display = lpszObjectName
        if lpszVersion:
            lpszVersion = self.read_mem_string(lpszVersion, cw)
            ctx.args["lpszVersion"].display = lpszVersion
        if lpszReferrer:
            lpszReferrer = self.read_mem_string(lpszReferrer, cw)
            ctx.args["lpszReferrer"].display = lpszReferrer

        ctx.args["dwFlags"].display = decode(INTERNET_FLAGS, dwFlags)

        sess = self.netman.get_wininet(hConnect, netman.WininetSession)
        if not sess:
            emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
            return 0
        req = sess.new_request(
            lpszVerb, lpszObjectName, lpszVersion, lpszReferrer, lplpszAcceptTypes, dwFlags, dwContext
        )
        hdl = req.get_handle()
        return hdl

    @apihook("InternetCrackUrl", argc=4, conv=_arch.CALL_CONV_STDCALL)
    def InternetCrackUrl(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL InternetCrackUrl(
            LPCTSTR lpszUrl,
            DWORD dwUrlLength,
            DWORD dwFlags,
            LPURL_COMPONENTS lpUrlComponents
        );
        """
        lpszUrl, dwUrlLength, dwFlags, lpUrlComponents = argv

        cw = self.get_char_width(ctx)
        if not lpszUrl or not lpUrlComponents:
            return False
        url = self.read_mem_string(lpszUrl, cw)
        ctx.args["lpszUrl"].display = url
        return crack_url(self, url, lpszUrl, lpUrlComponents, cw, is_winhttp=False)

    @apihook("InternetSetOption", argc=4, conv=_arch.CALL_CONV_STDCALL)
    def InternetSetOption(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL InternetSetOption(
            HINTERNET hInternet,
            DWORD dwOption,
            LPVOID lpBuffer,
            DWORD dwBufferLength
        );
        """
        hInternet, dwOption, lpBuffer, dwBufferLength = argv

        rv = 1

        return rv

    @apihook("InternetGetConnectedState", argc=2, conv=_arch.CALL_CONV_STDCALL)
    def InternetGetConnectedState(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL InternetGetConnectedState(
            LPDWORD lpdwFlags,
            DWORD dwReserved
        );
        """
        lpdwFlags, dwReserved = argv

        rv = True
        flags = inetdefs.INTERNET_CONNECTION_LAN

        if lpdwFlags:
            self.write_dword(lpdwFlags, flags)
            ctx.args["lpdwFlags"].display = "INTERNET_CONNECTION_LAN"

        return rv

    @apihook("HttpSendRequest", argc=5, conv=_arch.CALL_CONV_STDCALL)
    def HttpSendRequest(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL HttpSendRequest(
            HINTERNET hRequest,
            LPCTSTR lpszHeaders,
            DWORD dwHeadersLength,
            LPVOID lpOptional,
            DWORD dwOptionalLength
        );
        """
        lpszHeaders: int | str
        hRequest, lpszHeaders, dwHeadersLength, lpOptional, dwOptionalLength = argv

        body = b""

        cw = self.get_char_width(ctx)
        if lpszHeaders:
            lpszHeaders = self.read_mem_string(lpszHeaders, cw)
            ctx.args["lpszHeaders"].display = lpszHeaders

        if lpOptional:
            body = self.mem_read(lpOptional, dwOptionalLength)

        req = self.netman.get_wininet(hRequest, netman.WininetRequest)
        if not req:
            emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
            return 0
        self.netman.send_request(req, headers=lpszHeaders, body=body)
        return 1

    @apihook("InternetErrorDlg", argc=5, conv=_arch.CALL_CONV_STDCALL)
    def InternetErrorDlg(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        DWORD InternetErrorDlg(
            HWND hWnd,
            HINTERNET hRequest,
            DWORD dwError,
            DWORD dwFlags,
            LPVOID *lppvData
        );
        """
        hWnd, hRequest, dwError, dwFlags, lppvData = argv

    @apihook("InternetQueryOption", argc=4)
    def InternetQueryOption(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL InternetQueryOption(
            HINTERNET hInternet,
            DWORD dwOption,
            LPVOID lpBuffer,
            LPDWORD lpdwBufferLength
        );
        """
        hInternet, dwOption, lpBuffer, lpdwBufferLength = argv
        rv = False
        ctx.args["dwOption"].display = decode(INTERNET_OPTION, dwOption)

        if dwOption == INTERNET_OPTION.INTERNET_OPTION_SECURITY_FLAGS:
            if lpBuffer:
                sec_flags = inetdefs.SECURITY_FLAG_SECURE
                self.write_dword(lpBuffer, sec_flags)
                rv = True

        return rv

    @apihook("InternetReadFile", argc=4, conv=_arch.CALL_CONV_STDCALL)
    def InternetReadFile(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL InternetReadFile(
            HINTERNET hFile,
            LPVOID lpBuffer,
            DWORD dwNumberOfBytesToRead,
            LPDWORD lpdwNumberOfBytesRead
        );
        """
        hFile, lpBuffer, dwNumberOfBytesToRead, lpdwNumberOfBytesRead = argv

        rv = 1

        req = self.netman.get_wininet(hFile, netman.WininetRequest)
        if not req:
            emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
            return False
        resp = req.get_response()
        data = resp.read(dwNumberOfBytesToRead)

        if lpBuffer:
            self.mem_write(lpBuffer, data)

        if lpdwNumberOfBytesRead:
            self.write_dword(lpdwNumberOfBytesRead, len(data))

        return rv

    @apihook("HttpQueryInfo", argc=5)
    def HttpQueryInfo(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL HttpQueryInfo(
            HINTERNET hRequest,
            DWORD dwInfoLevel,
            LPVOID lpBuffer,
            LPDWORD lpdwBufferLength,
            LPDWORD lpdwIndex
        );
        """
        hRequest, dwInfoLevel, lpBuffer, lpdwBufferLength, lpdwIndex = argv
        cw = self.get_char_width(ctx)

        header_id = dwInfoLevel & inetdefs.HTTP_QUERY_HEADER_MASK
        as_number = bool(dwInfoLevel & inetdefs.HTTP_QUERY_FLAG_NUMBER)
        info_str = decode(HTTP_QUERY, header_id)
        if as_number:
            info_str += "|HTTP_QUERY_FLAG_NUMBER"
        ctx.args["dwInfoLevel"].display = info_str

        if header_id == HTTP_QUERY.HTTP_QUERY_STATUS_CODE:
            text = inetdefs.HTTP_STATUS_OK
        else:
            req = self.netman.get_wininet(hRequest, netman.WininetRequest)
            if not req:
                emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
                return False
            text = inetdefs.get_header_text(header_id, req.get_response_headers())
            if text is None:
                emu.set_last_error(inetdefs.ERROR_HTTP_HEADER_NOT_FOUND)
                return False

        if as_number:
            if not text.isdigit():
                emu.set_last_error(inetdefs.ERROR_HTTP_INVALID_QUERY_REQUEST)
                return False
            out = int(text).to_bytes(4, "little")
            out_len = len(out)
        else:
            out = self.encode_string(text + "\x00", cw)
            out_len = len(out) - cw
        if not lpBuffer or self.read_dword(lpdwBufferLength) < len(out):
            self.write_dword(lpdwBufferLength, len(out))
            emu.set_last_error(windefs.ERROR_INSUFFICIENT_BUFFER)
            return False
        self.mem_write(lpBuffer, out)
        self.write_dword(lpdwBufferLength, out_len)
        return True

    @apihook("InternetQueryDataAvailable", argc=4)
    def InternetQueryDataAvailable(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL InternetQueryDataAvailable(
            HINTERNET hFile,
            LPDWORD lpdwNumberOfBytesAvailable,
            DWORD dwFlags,
            DWORD_PTR dwContext
        );
        """
        hFile, lpdwNumberOfBytesAvailable, dwFlags, dwContext = argv
        rv = False

        req = self.netman.get_wininet(hFile, netman.WininetRequest)
        if not req:
            emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
            return 0
        avail = req.get_response_size()

        if lpdwNumberOfBytesAvailable:
            self.write_dword(lpdwNumberOfBytesAvailable, avail)
            rv = True

        return rv

    @apihook("InternetCloseHandle", argc=1)
    def InternetCloseHandle(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL InternetCloseHandle(
            HINTERNET hInternet
        );
        """
        (hInternet,) = argv
        if not self.netman.close_wininet_object(hInternet):
            emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
            return False
        return True

    @apihook("InternetOpenUrl", argc=6)
    def InternetOpenUrl(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        HINTERNET InternetOpenUrl(
            HINTERNET hInternet,
            LPCTSTR lpszUrl,
            LPCTSTR lpszHeaders,
            DWORD dwHeadersLength,
            DWORD dwFlags,
            DWORD_PTR dwContext
        );
        """
        hInternet, lpszUrl, lpszHeaders, dwHeadersLength, dwFlags, dwContext = argv
        cw = self.get_char_width(ctx)
        if not lpszUrl:
            return 0
        url = self.read_mem_string(lpszUrl, cw)
        ctx.args["lpszUrl"].display = url
        headers = ""
        if lpszHeaders:
            headers = self.read_mem_string(lpszHeaders, cw)
            ctx.args["lpszHeaders"].display = headers

        ctx.args["dwFlags"].display = decode(INTERNET_FLAGS, dwFlags)

        wini = self.netman.get_wininet(hInternet, netman.WininetInstance)
        if not wini:
            emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
            return 0
        parts = inetdefs.split_url(url)
        scheme = (parts["Scheme"] or "").lower()
        default_port = inetdefs.DEFAULT_PORTS.get(scheme)
        server = parts["HostName"]
        if default_port is None or not server:
            emu.set_last_error(inetdefs.ERROR_INTERNET_UNRECOGNIZED_SCHEME)
            return 0
        port = inetdefs.get_url_port(parts["Port"]) if parts["Port"] else default_port
        if port is None:
            emu.set_last_error(inetdefs.ERROR_INTERNET_INVALID_URL)
            return 0
        objname = parts["UrlPath"] + parts["ExtraInfo"]
        req = self.netman.open_url(wini, objname, server, port, headers, dwFlags, dwContext, secure=scheme == "https")
        return req.get_handle()
