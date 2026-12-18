# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

import base64
import hashlib
import hmac
import re
import struct
from typing import TYPE_CHECKING

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

import speakeasy.winenv.defs.windows.windows as windefs
from speakeasy.windows.guest_callbacks import GuestCall
from speakeasy.winenv.codepage import decode_ansi

from .. import api

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator


CRYPT_STRING_BASE64HEADER = 0x0
CRYPT_STRING_BASE64 = 0x1
CRYPT_STRING_BINARY = 0x2
CRYPT_STRING_BASE64REQUESTHEADER = 0x3
CRYPT_STRING_HEX = 0x4
CRYPT_STRING_HEXASCII = 0x5
CRYPT_STRING_BASE64_ANY = 0x6
CRYPT_STRING_ANY = 0x7
CRYPT_STRING_HEX_ANY = 0x8
CRYPT_STRING_BASE64X509CRLHEADER = 0x9
CRYPT_STRING_HEXADDR = 0xA
CRYPT_STRING_HEXASCIIADDR = 0xB
CRYPT_STRING_HEXRAW = 0xC
CRYPT_STRING_BASE64URI = 0xD
CRYPT_STRING_STRICT = 0x20000000

# The formats that the *_ANY formats try, in order
CRYPT_STRING_ANY_FORMATS = {
    CRYPT_STRING_BASE64_ANY: (CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64),
    CRYPT_STRING_ANY: (CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64, CRYPT_STRING_BINARY),
    CRYPT_STRING_HEX_ANY: (
        CRYPT_STRING_HEXADDR,
        CRYPT_STRING_HEXASCIIADDR,
        CRYPT_STRING_HEX,
        CRYPT_STRING_HEXRAW,
        CRYPT_STRING_HEXASCII,
    ),
}
BASE64_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_")
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
WHITESPACE = " \t\r\n"
HEX_PAIRS = re.compile(r"(?:[ \t\r\n]*[0-9a-fA-F]{2})*[ \t\r\n]*")

DPAPI_VERSION = 1
DPAPI_PROVIDER = bytes.fromhex("d08c9ddf0115d1118c7a00c04fc297eb")
DPAPI_MASTER_KEY = bytes.fromhex("5c7b0e3a9d6f4e21b3a8c4d2e1f09a77")
DPAPI_KEY = hashlib.sha256(b"speakeasy dpapi master key").digest()
DPAPI_HEADER = struct.Struct("<I16sI16sII")

CERT_SYSTEM_STORE_LOCATION_MASK = 0x00FF0000
CERT_SYSTEM_STORE_CURRENT_USER = 0x00010000
CERT_SYSTEM_STORE_LOCAL_MACHINE = 0x00020000


def decode_base64(s: str, fmt: int = CRYPT_STRING_BASE64) -> tuple[bytes, int]:
    """
    Decode base64 like crypt32, and return the data and the format of its alphabet.

    Whitespace is skipped and padding is optional. "-" or "_" selects the URI alphabet, which has
    no padding, and "+", "/" or "=" selects the standard one. For a string without these characters,
    the function returns fmt.

    Raises:
        ValueError: if the string is not base64 in one alphabet.
    """
    chars = "".join(c for c in s if c not in WHITESPACE)
    data = chars.rstrip("=")
    uri = "-" in data or "_" in data
    standard = "+" in data or "/" in data or len(data) < len(chars)
    if (uri and standard) or len(chars) - len(data) > 2 or len(data) % 4 == 1 or not BASE64_ALPHABET.issuperset(data):
        raise ValueError("invalid base64 string")
    if uri:
        fmt = CRYPT_STRING_BASE64URI
    elif standard:
        fmt = CRYPT_STRING_BASE64
    decoded = base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_" if uri else None)
    return decoded, fmt


def decode_base64_header(s: str) -> tuple[bytes, int]:
    """
    Decode standard base64 between a "-----BEGIN" line and an "-----END" line with any labels,
    and return the data and the number of characters before the BEGIN line.

    Raises:
        ValueError: if a line is missing or the body is not standard base64.
    """
    begin = s.find("-----BEGIN")
    body = s.find("\n", begin) + 1
    end = s.find("-----END", body)
    if begin < 0 or body == 0 or end < 0:
        raise ValueError("invalid base64 header")
    data, fmt = decode_base64(s[body:end])
    if fmt != CRYPT_STRING_BASE64:
        raise ValueError("invalid base64 header")
    return data, begin


def decode_hex(s: str) -> bytes:
    """
    Decode pairs of hex digits. Whitespace can separate the pairs, but not the two digits of a pair.

    Raises:
        ValueError: if the string has other characters.
    """
    if not HEX_PAIRS.fullmatch(s):
        raise ValueError("invalid hex string")
    return bytes.fromhex(s)


def decode_hex_dump(s: str, address: bool, ascii: bool) -> bytes:
    """
    Decode the lines of a hex dump as CryptBinaryToString writes them: an optional address of 4 to 8
    hex digits, then bytes as tokens of two hex digits.

    With ascii, a line has at most 16 bytes and ends at the first token that is not a byte, which
    skips the ASCII column. A token in the ASCII column that looks like a byte is a byte, as in crypt32.

    Raises:
        ValueError: if an address is invalid, a line has no bytes, or, without ascii, a token is not a byte.
    """
    decoded = bytearray()
    for line in s.split("\n"):
        tokens = line.split()
        if not tokens:
            continue
        if address:
            addr = tokens.pop(0)
            if not 4 <= len(addr) <= 8 or not HEX_DIGITS.issuperset(addr):
                raise ValueError("invalid hex dump address")
        count = 0
        for token in tokens[:16] if ascii else tokens:
            if len(token) != 2 or not HEX_DIGITS.issuperset(token):
                break
            decoded.append(int(token, 16))
            count += 1
        if count == 0 or (not ascii and count < len(tokens)):
            raise ValueError("invalid hex dump line")
    return bytes(decoded)


def decode_crypt_string(fmt: int, s: str, binary: bytes) -> tuple[bytes, int, int]:
    """
    Decode a string like CryptStringToBinary, and return the data, the number of characters before
    it and the format that decoded it. For CRYPT_STRING_BINARY, the function returns binary unchanged.

    Raises:
        ValueError: if the format is unknown or the string is not in the format.
    """
    if fmt in CRYPT_STRING_ANY_FORMATS:
        for candidate in CRYPT_STRING_ANY_FORMATS[fmt]:
            try:
                return decode_crypt_string(candidate, s, binary)
            except ValueError:
                continue
        raise ValueError("no format decodes the string")
    if fmt in (CRYPT_STRING_BASE64HEADER, CRYPT_STRING_BASE64REQUESTHEADER, CRYPT_STRING_BASE64X509CRLHEADER):
        data, skip = decode_base64_header(s)
        return data, skip, fmt
    if fmt in (CRYPT_STRING_BASE64, CRYPT_STRING_BASE64URI):
        data, fmt = decode_base64(s, fmt)
        return data, 0, fmt
    if fmt == CRYPT_STRING_BINARY:
        return binary, 0, fmt
    if fmt in (CRYPT_STRING_HEX, CRYPT_STRING_HEXRAW):
        return decode_hex(s), 0, fmt
    if fmt in (CRYPT_STRING_HEXADDR, CRYPT_STRING_HEXASCII, CRYPT_STRING_HEXASCIIADDR):
        address = fmt != CRYPT_STRING_HEXASCII
        ascii = fmt != CRYPT_STRING_HEXADDR
        return decode_hex_dump(s, address, ascii), 0, fmt
    raise ValueError("unknown format")


class Crypt32(api.ApiHandler):
    """
    Implements exported functions from user32.dll
    """

    name = "crypt32"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)

    @apihook("CryptStringToBinary", argc=7)
    def CryptStringToBinary(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL CryptStringToBinary(
            LPCTSTR pszString,
            DWORD cchString,
            DWORD dwFlags,
            BYTE *pbBinary,
            DWORD *pcbBinary,
            DWORD *pdwSkip,
            DWORD *pdwFlags
        );

        The handler decodes each format as crypt32 does, with some differences. For CRYPT_STRING_BINARY,
        the handler copies the string, but at most *pcbBinary bytes. crypt32 copies and counts
        *pcbBinary bytes, also past the end of the string. When a decode fails, the handler writes no
        bytes, and for a buffer that is too small it always gives ERROR_MORE_DATA. crypt32 can write
        part of the data, can give ERROR_INVALID_DATA for a buffer that is too small, and for
        CRYPT_STRING_ANY then tries CRYPT_STRING_BINARY. The handler does not check the addresses of a
        hex dump or the number of bytes on its lines. An empty wide string decodes to no bytes, and
        crypt32 fails with ERROR_INVALID_PARAMETER.
        """
        cw = self.get_char_width(ctx)

        pszString, cchString, dwFlags, pbBinary, pcbBinary, pdwSkip, pdwFlags = argv

        cch = cchString or self.mem_string_len(pszString, cw)
        raw = self.mem_read(pszString, cch * cw)
        s = raw.decode("utf-16le", "surrogatepass") if cw == 2 else decode_ansi(raw)
        s = s.partition("\x00")[0]
        ctx.args["pszString"].display = s
        # For CRYPT_STRING_BINARY, cchString counts bytes
        binary = self.mem_read(pszString, cchString or self.mem_string_len(pszString, 1))

        def fail(error: int, skip: int = 0) -> int:
            if pdwSkip:
                self.write_dword(pdwSkip, skip)
            if pdwFlags:
                self.write_dword(pdwFlags, 0)
            emu.set_last_error(error)
            return 0

        try:
            decoded, skip, fmt = decode_crypt_string(dwFlags & ~CRYPT_STRING_STRICT, s, binary)
        except ValueError:
            if not pbBinary:
                self.write_dword(pcbBinary, 0)
            return fail(windefs.ERROR_INVALID_DATA)

        if pbBinary:
            cbBinary = self.read_dword(pcbBinary)
            if fmt == CRYPT_STRING_BINARY:
                decoded = decoded[:cbBinary]
            elif len(decoded) > cbBinary:
                return fail(windefs.ERROR_MORE_DATA, skip)
            self.mem_write(pbBinary, decoded)

        self.write_dword(pcbBinary, len(decoded))
        if pdwSkip:
            self.write_dword(pdwSkip, skip)
        if pdwFlags:
            self.write_dword(pdwFlags, fmt)
        return 1

    def read_data_blob(self, addr):
        ptr_size = self.get_ptr_size()
        size = self.read_dword(addr)
        data = self.read_ptr(addr + ptr_size)
        return self.mem_read(data, size) if size else b""

    def write_data_blob(self, addr, data):
        ptr_size = self.get_ptr_size()
        buf = self.heap_alloc(max(len(data), 1), heap="LocalAlloc")
        self.mem_write(buf, data)
        self.write_dword(addr, len(data))
        self.write_ptr(addr + ptr_size, buf)

    def get_dpapi_keys(self, pOptionalEntropy):
        entropy = self.read_data_blob(pOptionalEntropy) if pOptionalEntropy else b""
        key = hashlib.sha256(DPAPI_KEY + entropy).digest()
        return key[:16], key[16:]

    @apihook("CryptProtectData", argc=7)
    def CryptProtectData(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL CryptProtectData(
            DATA_BLOB *pDataIn,
            LPCWSTR szDataDescr,
            DATA_BLOB *pOptionalEntropy,
            PVOID pvReserved,
            CRYPTPROTECT_PROMPTSTRUCT *pPromptStruct,
            DWORD dwFlags,
            DATA_BLOB *pDataOut
        );
        """
        pDataIn, szDataDescr, pOptionalEntropy, pvReserved, pPromptStruct, dwFlags, pDataOut = argv

        if not pDataIn or not pDataOut:
            emu.set_last_error(windefs.ERROR_INVALID_PARAMETER)
            return 0

        data = self.read_data_blob(pDataIn)
        descr = self.read_mem_string(szDataDescr, 2) if szDataDescr else ""
        descr_bytes = (descr + "\x00").encode("utf-16le")
        enc_key, mac_key = self.get_dpapi_keys(pOptionalEntropy)
        cipher = AES.new(enc_key, AES.MODE_CBC, iv=b"\x00" * 16).encrypt(pad(data, 16))
        blob = DPAPI_HEADER.pack(
            DPAPI_VERSION, DPAPI_PROVIDER, 1, DPAPI_MASTER_KEY, dwFlags & 0xFFFFFFFF, len(descr_bytes)
        )
        blob += descr_bytes + struct.pack("<I", len(cipher)) + cipher
        sign = hmac.new(mac_key, blob, hashlib.sha256).digest()
        self.write_data_blob(pDataOut, blob + struct.pack("<I", len(sign)) + sign)
        emu.set_last_error(windefs.ERROR_SUCCESS)
        return 1

    @apihook("CryptUnprotectData", argc=7)
    def CryptUnprotectData(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL CryptUnprotectData(
            DATA_BLOB *pDataIn,
            LPWSTR *ppszDataDescr,
            DATA_BLOB *pOptionalEntropy,
            PVOID pvReserved,
            CRYPTPROTECT_PROMPTSTRUCT *pPromptStruct,
            DWORD dwFlags,
            DATA_BLOB *pDataOut
        );
        """
        pDataIn, ppszDataDescr, pOptionalEntropy, pvReserved, pPromptStruct, dwFlags, pDataOut = argv

        if not pDataIn or not pDataOut:
            emu.set_last_error(windefs.ERROR_INVALID_PARAMETER)
            return 0

        blob = self.read_data_blob(pDataIn)
        enc_key, mac_key = self.get_dpapi_keys(pOptionalEntropy)
        try:
            version, provider, _, _, _, descr_len = DPAPI_HEADER.unpack_from(blob)
            if (version, provider) != (DPAPI_VERSION, DPAPI_PROVIDER):
                raise ValueError("not a DPAPI blob")
            off = DPAPI_HEADER.size + descr_len
            (cipher_len,) = struct.unpack_from("<I", blob, off)
            off += 4 + cipher_len
            (sign_len,) = struct.unpack_from("<I", blob, off)
            sign = hmac.new(mac_key, blob[:off], hashlib.sha256).digest()
            if blob[off + 4 :] != sign or sign_len != len(sign):
                raise ValueError("bad DPAPI signature")
            cipher = blob[off - cipher_len : off]
            data = unpad(AES.new(enc_key, AES.MODE_CBC, iv=b"\x00" * 16).decrypt(cipher), 16)
        except (ValueError, struct.error):
            emu.set_last_error(windefs.ERROR_INVALID_DATA)
            return 0

        self.write_data_blob(pDataOut, data)
        if ppszDataDescr:
            descr = blob[DPAPI_HEADER.size : DPAPI_HEADER.size + descr_len]
            buf = self.heap_alloc(max(len(descr), 2), heap="LocalAlloc")
            self.mem_write(buf, descr)
            self.write_ptr(ppszDataDescr, buf)
        emu.set_last_error(windefs.ERROR_SUCCESS)
        return 1

    @apihook("CertEnumSystemStore", argc=4)
    def CertEnumSystemStore(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOL CertEnumSystemStore(
            DWORD dwFlags,
            void *pvSystemStoreLocationPara,
            void *pvArg,
            PFN_CERT_ENUM_SYSTEM_STORE pfnEnum
        );

        Call pfnEnum only for the "My" store of the current user or the local machine. Malware uses
        CertEnumSystemStore to run its payload as the callback. For other locations, the handler fails with
        ERROR_FILE_NOT_FOUND, as Wine does for a location that has no registry key.
        """
        dwFlags, pvSystemStoreLocationPara, pvArg, pfnEnum = argv
        location = dwFlags & CERT_SYSTEM_STORE_LOCATION_MASK
        if location not in (CERT_SYSTEM_STORE_CURRENT_USER, CERT_SYSTEM_STORE_LOCAL_MACHINE):
            emu.set_last_error(windefs.ERROR_FILE_NOT_FOUND)
            return 0
        name = self.mem_alloc(len("My\0") * 2, tag="api.cert_enum_system_store.name")
        info = self.mem_alloc(4, tag="api.cert_enum_system_store.info")
        self.write_mem_string("My", name, 2)
        self.write_dword(info, 4)  # CERT_SYSTEM_STORE_INFO.cbSize
        try:
            rv = (yield GuestCall(pfnEnum, (name, dwFlags, info, 0, pvArg))) & 0xFFFFFFFF
        finally:
            self.mem_free(name)
            self.mem_free(info)
        return 1 if rv else 0
