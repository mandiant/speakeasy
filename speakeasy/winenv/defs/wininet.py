# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

import ctypes as ct
import re
from typing import Annotated

from speakeasy.struct import EmuStruct, Ptr
from speakeasy.winenv.defs.enums import WINHTTP_QUERY

INTERNET_NO_CALLBACK = 0x00000000
INTERNET_CONNECTION_MODEM = 0x00000001
INTERNET_CONNECTION_LAN = 0x00000002
INTERNET_CONNECTION_PROXY = 0x00000004
INTERNET_CONNECTION_MODEM_BUSY = 0x00000008
INTERNET_RAS_INSTALLED = 0x00000010
INTERNET_CONNECTION_OFFLINE = 0x00000020
INTERNET_CONNECTION_CONFIGURED = 0x00000040
WININET_API_FLAG_ASYNC = 0x00000001
WININET_API_FLAG_SYNC = 0x00000004
WININET_API_FLAG_USE_CONTEXT = 0x00000008

INTERNET_SCHEME_PARTIAL = -2
INTERNET_SCHEME_UNKNOWN = -1
INTERNET_SCHEME_DEFAULT = 0
INTERNET_SCHEME_FTP = 1
INTERNET_SCHEME_GOPHER = 2
INTERNET_SCHEME_HTTP = 3
INTERNET_SCHEME_HTTPS = 4
INTERNET_SCHEME_FILE = 5
INTERNET_SCHEME_NEWS = 6
INTERNET_SCHEME_MAILTO = 7
INTERNET_SCHEME_JAVASCRIPT = 9
INTERNET_SCHEME_VBSCRIPT = 10
INTERNET_SCHEME_RES = 11

INTERNET_SCHEMES = {
    "ftp": INTERNET_SCHEME_FTP,
    "gopher": INTERNET_SCHEME_GOPHER,
    "http": INTERNET_SCHEME_HTTP,
    "https": INTERNET_SCHEME_HTTPS,
    "file": INTERNET_SCHEME_FILE,
    "news": INTERNET_SCHEME_NEWS,
    "mailto": INTERNET_SCHEME_MAILTO,
    "javascript": INTERNET_SCHEME_JAVASCRIPT,
    "vbscript": INTERNET_SCHEME_VBSCRIPT,
    "res": INTERNET_SCHEME_RES,
}
# winhttp.h gives other values than wininet.h to INTERNET_SCHEME_HTTP and INTERNET_SCHEME_HTTPS
WINHTTP_SCHEMES = {"http": 1, "https": 2}

HTTP_STATUS_OK = "200"

WINHTTP_ACCESS_TYPE_NO_PROXY = 1

WINHTTP_ADDREQ_INDEX_MASK = 0x0000FFFF
WINHTTP_ADDREQ_FLAGS_MASK = 0xFFFF0000

WINHTTP_QUERY_FLAG_NUMBER = 0x20000000
HTTP_QUERY_FLAG_NUMBER = 0x20000000
HTTP_QUERY_HEADER_MASK = 0xFFFF


SECURITY_FLAG_SECURE = 1

ERROR_INTERNET_INVALID_URL = 12005
ERROR_INTERNET_UNRECOGNIZED_SCHEME = 12006
ERROR_HTTP_HEADER_NOT_FOUND = 12150
ERROR_HTTP_INVALID_QUERY_REQUEST = 12154

DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}

URL_PATTERN = re.compile(
    r"""
    \s*
    (?:(?P<Scheme>[A-Za-z][A-Za-z0-9+.-]+):)?
    (?://
        (?:(?P<UserName>[^/?#:]*)(?::(?P<Password>[^/?#]*))?@)?
        (?P<HostName>\[[^/?#\]]*\]|[^/?#:]*)
        (?::(?P<Port>[^/?#]*))?
        (?=[/?#]|\Z)
    )?
    (?P<UrlPath>[^?#]*)
    (?P<ExtraInfo>.*)
    """,
    re.VERBOSE | re.DOTALL,
)

HEADER_NAMES = {WINHTTP_QUERY.WINHTTP_QUERY_CONTENT_LENGTH: "Content-Length"}


class URL_COMPONENTS(EmuStruct):
    dwStructSize: Annotated[int, ct.c_uint32]
    lpszScheme: Annotated[int, Ptr]
    dwSchemeLength: Annotated[int, ct.c_uint32]
    nScheme: Annotated[int, ct.c_uint32]
    lpszHostName: Annotated[int, Ptr]
    dwHostNameLength: Annotated[int, ct.c_uint32]
    nPort: Annotated[int, ct.c_uint16]
    lpszUserName: Annotated[int, Ptr]
    dwUserNameLength: Annotated[int, ct.c_uint32]
    lpszPassword: Annotated[int, Ptr]
    dwPasswordLength: Annotated[int, ct.c_uint32]
    lpszUrlPath: Annotated[int, Ptr]
    dwUrlPathLength: Annotated[int, ct.c_uint32]
    lpszExtraInfo: Annotated[int, Ptr]
    dwExtraInfoLength: Annotated[int, ct.c_uint32]


def get_header_text(header_id, lines):
    """
    Get the text that a header query gives for a response with a status line and header lines.

    Returns ``None`` when the response does not have the header.
    """
    if header_id == WINHTTP_QUERY.WINHTTP_QUERY_RAW_HEADERS:
        return "".join(line + "\0" for line in lines) + "\0"
    if header_id == WINHTTP_QUERY.WINHTTP_QUERY_RAW_HEADERS_CRLF:
        return "".join(line + "\r\n" for line in lines) + "\r\n"
    name = HEADER_NAMES.get(header_id, "").lower()
    for line in lines[1:]:
        key, _, value = line.partition(":")
        if key.lower() == name:
            return value.strip()
    return None


def split_url(url: str) -> re.Match[str]:
    """
    Split a URL into the groups of ``URL_PATTERN``, which have the names of the ``URL_COMPONENTS`` parts.

    Each text matches. A scheme has two characters or more, because one letter is the drive of a path. White space
    at the start and the end of the URL is not in a group.
    """
    match = URL_PATTERN.match(url.rstrip())
    assert match is not None
    return match


def get_url_port(port: str | None) -> int | None:
    """Get the number of the ``Port`` group of a URL, or None if the URL has no valid port."""
    if port and re.fullmatch("0*[0-9]{1,5}", port) and int(port[-5:]) <= 0xFFFF:
        return int(port[-5:])
    return None
