# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

import binascii
import ntpath
import struct
from typing import TYPE_CHECKING

import speakeasy.windows.common as winemu
import speakeasy.winenv.arch as e_arch
import speakeasy.winenv.defs.nt.ntoskrnl as ntos
import speakeasy.winenv.defs.windows.windows as windefs
from speakeasy.profiler_events import EventType
from speakeasy.windows import objman, seh
from speakeasy.winenv.defs.nt import ddk

from .. import api
from ..exception_apis import ExceptionApis

if TYPE_CHECKING:
    from speakeasy.windows.win32 import Win32Emulator

# The initial values of the RtlRandom shuffle table, as in Wine dlls/ntdll/rtl.c
# fmt: off
RTL_RANDOM_VALUES = (
    0x4C8BC0AA, 0x4C022957, 0x2232827A, 0x2F1E7626, 0x7F8BDAFB, 0x5C37D02A, 0x0AB48F72, 0x2F0C4FFA,
    0x290E1954, 0x6B635F23, 0x5D3885C0, 0x74B49FF8, 0x5155FA54, 0x6214AD3F, 0x111E9C29, 0x242A3A09,
    0x75932AE1, 0x40AC432E, 0x54F7BA7A, 0x585CCBD5, 0x6DF5C727, 0x0374DAD1, 0x7112B3F1, 0x735FC311,
    0x404331A9, 0x74D97781, 0x64495118, 0x323E04BE, 0x5974B425, 0x4862E393, 0x62389C1D, 0x28A68B82,
    0x0F95DA37, 0x7A50BBC6, 0x09B0091C, 0x22CDB7B4, 0x4FAAED26, 0x66417CCD, 0x189E4BFA, 0x1CE4E8DD,
    0x5274C742, 0x3BDCF4DC, 0x2D94E907, 0x32EAC016, 0x26D33CA3, 0x60415A8A, 0x31F57880, 0x68C8AA52,
    0x23EB16DA, 0x6204F4A1, 0x373927C1, 0x0D24EB7C, 0x06DD7379, 0x2B3BE507, 0x0F9C55B1, 0x2C7925EB,
    0x36D67C9A, 0x42F831D9, 0x5E3961CB, 0x65D637A8, 0x24BB3820, 0x4D08E33D, 0x2188754F, 0x147E409E,
    0x6A9620A0, 0x62E26657, 0x7BD8CE81, 0x11DA0ABB, 0x5F9E7B50, 0x23E444B6, 0x25920C78, 0x5FC894F0,
    0x5E338CBB, 0x404237FD, 0x1D60F80F, 0x320A1743, 0x76013D2B, 0x070294EE, 0x695E243B, 0x56B177FD,
    0x752492E1, 0x6DECD52F, 0x125F5219, 0x139D2E78, 0x1898D11E, 0x2F7EE785, 0x4DB405D8, 0x1A028A35,
    0x63F6F323, 0x1F6D0078, 0x307CFD67, 0x3F32A78A, 0x6980796C, 0x462B3D83, 0x34B639F2, 0x53FCE379,
    0x74BA50F4, 0x1ABC2C4B, 0x5EEAEB8D, 0x335A7A0D, 0x3973DD20, 0x0462D66B, 0x159813FF, 0x1E4643FD,
    0x06BC5C62, 0x3115E3FC, 0x09101613, 0x47AF2515, 0x4F11EC54, 0x78B99911, 0x3DB8DD44, 0x1EC10B9B,
    0x5B5506CA, 0x773CE092, 0x567BE81A, 0x5475B975, 0x7A2CDE1A, 0x494536F5, 0x34737BB4, 0x76D9750B,
    0x2A1F6232, 0x2E49644D, 0x7DDDCBE7, 0x500CEBDB, 0x619DAB9E, 0x48C626FE, 0x1CDA3193, 0x52DABE9D,
)
# fmt: on


class Ntdll(ExceptionApis, api.ApiHandler):
    """
    Implements exported native functions from ntdll.dll. If a function is not supported
    here, but is supported in the ntoskrnl handler (e.g. NtCreateFile) it will be handled by
    the kernel export handler.
    """

    name = "ntdll"
    apihook = api.ApiHandler.apihook
    impdata = api.ApiHandler.impdata

    def __init__(self, emu):
        super().__init__(emu)

        self.random_values: list[int] = list(RTL_RANDOM_VALUES)

    @apihook("RtlpExceptionProtector", argc=4, conv=e_arch.CALL_CONV_CDECL)
    def RtlpExceptionProtector(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        EXCEPTION_DISPOSITION RtlpExceptionProtector(
            PEXCEPTION_RECORD ExceptionRecord,
            PEXCEPTION_REGISTRATION_RECORD EstablisherFrame,
            PCONTEXT ContextRecord,
            PVOID DispatcherContext
        );

        The handler of the registration that ExecuteHandler2 links while an x86 exception handler runs.
        For an exception in that handler, Windows returns ExceptionNestedException, and the dispatcher
        sets EXCEPTION_NESTED_CALL in the record. The emulator does not set this flag.
        """
        return windefs.ExceptionContinueSearch

    @apihook("RtlpUnwindProtector", argc=4, conv=e_arch.CALL_CONV_CDECL)
    def RtlpUnwindProtector(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        EXCEPTION_DISPOSITION RtlpUnwindProtector(
            PEXCEPTION_RECORD ExceptionRecord,
            PEXCEPTION_REGISTRATION_RECORD EstablisherFrame,
            PCONTEXT ContextRecord,
            PVOID DispatcherContext
        );

        The handler of the registration that ExecuteHandler2 links while an x86 unwind handler runs.
        For an unwind in that handler, Windows returns ExceptionCollidedUnwind. The emulator does not
        detect collided unwinds.
        """
        return windefs.ExceptionContinueSearch

    @apihook("RtlGetLastWin32Error", argc=0)
    def RtlGetLastWin32Error(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        LONG RtlGetLastWin32Error();
        """
        return emu.get_last_error()

    @apihook("RtlSetLastWin32Error", argc=1)
    def RtlSetLastWin32Error(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        VOID RtlSetLastWin32Error(
            LONG Win32Error
        );
        """
        (Win32Error,) = argv
        emu.set_last_error(Win32Error)

    @apihook("RtlEnterCriticalSection", argc=1)
    def RtlEnterCriticalSection(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS RtlEnterCriticalSection(
            PRTL_CRITICAL_SECTION CriticalSection
        );
        """
        return ddk.STATUS_SUCCESS

    @apihook("RtlLeaveCriticalSection", argc=1)
    def RtlLeaveCriticalSection(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS RtlLeaveCriticalSection(
            PRTL_CRITICAL_SECTION CriticalSection
        );
        """
        return ddk.STATUS_SUCCESS

    @apihook("RtlDeleteCriticalSection", argc=1)
    def RtlDeleteCriticalSection(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS RtlDeleteCriticalSection(
            PRTL_CRITICAL_SECTION CriticalSection
        );
        """
        return ddk.STATUS_SUCCESS

    @apihook("RtlSizeHeap", argc=3)
    def RtlSizeHeap(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        SIZE_T RtlSizeHeap(
            HANDLE HeapHandle,
            ULONG Flags,
            PCVOID BaseAddress
        );
        """
        HeapHandle, Flags, BaseAddress = argv
        size = self.heap_size(BaseAddress)
        if size is None:
            return self.get_max_int()
        return size

    @apihook("RtlReAllocateHeap", argc=4)
    def RtlReAllocateHeap(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        PVOID RtlReAllocateHeap(
            HANDLE HeapHandle,
            ULONG Flags,
            PVOID BaseAddress,
            SIZE_T Size
        );
        """
        HeapHandle, Flags, BaseAddress, Size = argv
        old_size = self.heap_size(BaseAddress)
        if old_size is None or Flags & windefs.HEAP_REALLOC_IN_PLACE_ONLY:
            return 0
        new = self.heap_alloc(Size, heap="RtlReAllocateHeap")
        if new:
            self.mem_write(new, self.mem_read(BaseAddress, min(old_size, Size)))
            self.heap_free(BaseAddress)
        return new

    def ipv4_address_to_string(self, addr, out, cw, ctx):
        text = ".".join(str(b) for b in self.mem_read(addr, 4))
        ctx.args[0].display = text
        self.write_mem_string(text + "\0", out, cw)
        return out + len(text) * cw

    @apihook("RtlIpv4AddressToStringA", argc=2)
    def RtlIpv4AddressToStringA(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        PSTR RtlIpv4AddressToStringA(
            const struct in_addr *Addr,
            PSTR S
        );
        """
        Addr, S = argv
        return self.ipv4_address_to_string(Addr, S, 1, ctx)

    @apihook("RtlIpv4AddressToStringW", argc=2)
    def RtlIpv4AddressToStringW(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        PWSTR RtlIpv4AddressToStringW(
            const struct in_addr *Addr,
            PWSTR S
        );
        """
        Addr, S = argv
        return self.ipv4_address_to_string(Addr, S, 2, ctx)

    @apihook("RtlNtStatusToDosError", argc=1)
    def RtlNtStatusToDosError(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG RtlNtStatusToDosError(
            NTSTATUS Status
        );
        """
        return 0

    @apihook("RtlFlushSecureMemoryCache", argc=2)
    def RtlFlushSecureMemoryCache(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOLEAN RtlFlushSecureMemoryCache(
            PVOID MemoryCache,
            SIZE_T MemoryLength
        );
        """
        return True

    @apihook("RtlAddVectoredExceptionHandler", argc=2)
    def RtlAddVectoredExceptionHandler(
        self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT
    ):
        """
        PVOID RtlAddVectoredExceptionHandler(
            ULONG First,
            PVECTORED_EXCEPTION_HANDLER Handler
        );
        """
        First, Handler = argv

        emu.add_vectored_exception_handler(First, Handler)

        return Handler

    @apihook("RtlRaiseException", argc=1)
    def RtlRaiseException(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        VOID RtlRaiseException(
            PEXCEPTION_RECORD ExceptionRecord
        );
        """
        if emu.config.exceptions.dispatch:
            return emu.exception_dispatcher().rtl_raise_exception(emu, argv[0])

    @apihook("NtContinue", argc=2)
    def NtContinue(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtContinue(
            PCONTEXT ContextRecord,
            BOOLEAN TestAlert
        );
        """
        return seh.restore_context(emu, argv[0])

    @apihook("NtYieldExecution", argc=0)
    def NtYieldExecution(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtYieldExecution();
        """
        return ddk.STATUS_SUCCESS

    @apihook("RtlRemoveVectoredExceptionHandler", argc=1)
    def RtlRemoveVectoredExceptionHandler(
        self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT
    ):
        """
        ULONG RtlRemoveVectoredExceptionHandler(
            PVOID Handle
        );
        """
        (Handle,) = argv

        emu.remove_vectored_exception_handler(Handle)

        return Handle

    @apihook("LdrLoadDll", argc=4)
    def LdrLoadDll(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS LdrLoadDll(
            PCWSTR DllPath,
            PULONG DllCharacteristics,
            PCUNICODE_STRING DllName,
            PVOID *DllHandle
        );
        """
        DllPath, DllCharacteristics, DllName, DllHandle = argv

        hmod = 0

        req_lib = self.read_unicode_string(DllName)
        lib = winemu.normalize_dll_name(req_lib)

        hmod = emu.load_library(lib)

        flags = {
            0x1: "DONT_RESOLVE_DLL_REFERENCES",
            0x10: "LOAD_IGNORE_CODE_AUTHZ_LEVEL",
            0x2: "LOAD_LIBRARY_AS_DATAFILE",
            0x40: "LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE",
            0x20: "LOAD_LIBRARY_AS_IMAGE_RESOURCE",
            0x200: "LOAD_LIBRARY_SEARCH_APPLICATION_DIR",
            0x1000: "LOAD_LIBRARY_SEARCH_DEFAULT_DIRS",
            0x100: "LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR",
            0x800: "LOAD_LIBRARY_SEARCH_SYSTEM32",
            0x400: "LOAD_LIBRARY_SEARCH_USER_DIRS",
            0x8: "LOAD_WITH_ALTERED_SEARCH_PATH",
        }

        pretty_flags = " | ".join([name for bit, name in flags.items() if DllCharacteristics & bit])

        if DllPath:
            ctx.args["DllPath"].display = self.read_mem_string(DllPath, 2)

        ctx.args["DllName"].display = req_lib
        ctx.args["DllCharacteristics"].display = pretty_flags

        if not hmod:
            STATUS_DLL_NOT_FOUND = 0xC0000135
            return STATUS_DLL_NOT_FOUND

        if DllHandle:
            self.write_ptr(DllHandle, hmod)
        frame = emu.active_api_frame
        if frame is not None and frame.initializers:
            frame.failure_result = 0xC0000142  # STATUS_DLL_INIT_FAILED
            if DllHandle:
                frame.failure_writes.append((DllHandle, b"\x00" * self.get_ptr_size()))

        return ddk.STATUS_SUCCESS

    @apihook("LdrGetProcedureAddress", argc=4)
    def LdrGetProcedureAddress(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS LdrGetProcedureAddress(
            PVOID DllHandle,
            PCANSI_STRING ProcedureName,
            ULONG ProcedureNumber,
            PVOID *ProcedureAddress
        );
        """
        DllHandle, ProcedureName, ProcedureNumber, ProcedureAddress = argv
        rv = ddk.STATUS_PROCEDURE_NOT_FOUND

        if ProcedureName:
            fn = ntos.STRING(emu.get_ptr_size())
            fn = self.mem_cast(fn, ProcedureName)

            proc = self.read_mem_string(fn.Buffer, 1, max_chars=fn.Length)
            ctx.args["ProcedureName"].display = proc

        elif ProcedureNumber:
            proc = f"ordinal_{ProcedureNumber}"
        else:
            return ddk.STATUS_INVALID_PARAMETER

        mods = emu.get_peb_modules()
        for mod in mods:
            if mod.base == DllHandle:
                addr = emu.resolve_export(mod, proc)
                if addr:
                    rv = ddk.STATUS_SUCCESS
                    self.write_ptr(ProcedureAddress, addr)
                break

        return rv

    @apihook("RtlUniform", argc=1)
    def RtlUniform(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG RtlUniform(
            PULONG Seed
        );
        """
        (Seed,) = argv
        value = (self.read_dword(Seed) * 0x7FFFFFED + 0x7FFFFFC3) % 0x7FFFFFFF
        self.write_dword(Seed, value)
        return value

    @apihook("RtlRandom", argc=1)
    def RtlRandom(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG RtlRandom(
            PULONG Seed
        );
        """
        (Seed,) = argv
        value = ((self.read_dword(Seed) * 0x7FFFFFED + 0x7FFFFFC3) & 0xFFFFFFFF) % 0x7FFFFFFF
        next_seed = ((value * 0x7FFFFFED + 0x7FFFFFC3) & 0xFFFFFFFF) % 0x7FFFFFFF
        self.write_dword(Seed, next_seed)
        pos = next_seed & 0x7F
        result, self.random_values[pos] = self.random_values[pos], value
        return result

    @apihook("RtlRandomEx", argc=1)
    def RtlRandomEx(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG RtlRandomEx(
            PULONG Seed
        );
        """
        return self.RtlRandom(emu, argv, ctx)

    @apihook("RtlZeroMemory", argc=2)
    def RtlZeroMemory(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        void RtlZeroMemory(
            void *Destination,
            size_t Length
        );
        """
        Destination, Length = argv
        buf = b"\x00" * Length
        self.mem_write(Destination, buf)

    @apihook("RtlMoveMemory", argc=3)
    def RtlMoveMemory(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        void RtlMoveMemory(
            void *Destination,
            const void *Source,
            size_t Length
        );
        """
        Destination, Source, Length = argv
        buf = self.mem_read(Source, Length)
        self.mem_write(Destination, buf)

    @apihook("NtSetInformationProcess", argc=4)
    def NtSetInformationProcess(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtSetInformationProcess(
            HANDLE ProcessHandle,
            PROCESSINFOCLASS ProcessInformationClass,
            PVOID ProcessInformation,
            ULONG ProcessInformationLength
        );
        """
        return ddk.STATUS_SUCCESS

    @apihook("RtlEncodePointer", argc=1)
    def RtlEncodePointer(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        PVOID RtlEncodePointer(
            PVOID Ptr
        );
        """
        (Ptr,) = argv
        # Just increment the pointer for now like kernel32.EncodePointer
        rv = Ptr + 1

        return rv

    @apihook("RtlDecodePointer", argc=1)
    def RtlDecodePointer(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        PVOID RtlDecodePointer(
            PVOID Ptr
        );
        """
        (Ptr,) = argv
        # Just decrement the pointer for now like kernel32.DecodePointer
        rv = Ptr - 1

        return rv

    @apihook("NtWaitForSingleObject", argc=3)
    def NtWaitForSingleObject(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtWaitForSingleObject(
            HANDLE Handle,
            BOOLEAN Alertable,
            PLARGE_INTEGER Timeout
        );
        """
        Handle, Alertable, Timeout = argv

        # Other documented return status are:
        #      STATUS_TIMEOUT = 0x00000102
        #      STATUS_ACCESS_DENIED = 0xC0000022
        #      STATUS_ALERTED = 0x00000101
        #      STATUS_INVALID_HANDLE = 0xC0000008
        #      STATUS_USER_APC = 0x000000C0
        rv = ddk.STATUS_SUCCESS

        return rv

    @apihook("RtlComputeCrc32", argc=3)
    def RtlComputeCrc32(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG32 RtlComputeCrc32(
            ULONG32 PartialCrc,
            PVOID Buffer,
            ULONG Length
        );
        """
        PartialCrc, Buffer, Length = argv

        data_to_compute = self.mem_read(Buffer, Length)
        PartialCrc = binascii.crc32(data_to_compute, PartialCrc)

        return PartialCrc

    @apihook("LdrFindResource_U", argc=4)
    def LdrFindResource_U(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS LdrFindResource_U(
            PVOID DllHandle,
            PULONG_PTR ResourcePath,
            ULONG Count,
            PIMAGE_RESOURCE_DATA_ENTRY *ResourceDataEntry
        );

        typedef struct _LDR_RESOURCE_INFO
        {
            ULONG_PTR Type;
            ULONG_PTR Name;
            ULONG_PTR Language;
        } LDR_RESOURCE_INFO, *PLDR_RESOURCE_INFO;

        typedef struct _IMAGE_RESOURCE_DATA_ENTRY {
          ULONG OffsetToData;
          ULONG Size;
          ULONG CodePage;
          ULONG Reserved;
        } IMAGE_RESOURCE_DATA_ENTRY, *PIMAGE_RESOURCE_DATA_ENTRY;
        """
        DllHandle, ResourcePath, Count, ResourceDataEntry = argv

        # Reusing some functions from kernel32 module that are used to
        # handle the very similar function FindResourceW
        k32 = emu.api.load_api_handler("kernel32")

        cw = 2
        if DllHandle == 0:
            pe = emu.modules[0] if emu.modules else None
        else:
            pe = emu.get_mod_from_addr(DllHandle)
            if pe and DllHandle != pe.base:
                return ddk.STATUS_INVALID_HANDLE

        if not pe:
            return ddk.STATUS_INVALID_HANDLE

        type_ptr = self.read_ptr(ResourcePath)
        name_ptr = self.read_ptr(ResourcePath + emu.get_ptr_size())

        try:
            name = k32.normalize_res_identifier(emu, cw, name_ptr)
            _type = k32.normalize_res_identifier(emu, cw, type_ptr)
        except Exception:
            return ddk.STATUS_INVALID_PARAMETER

        res = k32.find_resource(pe, name, _type)
        if res is None:
            return ddk.STATUS_RESOURCE_DATA_NOT_FOUND

        struct_ptr = pe.base + res.entry_rva

        # Write the output parameter with the address of the data entry
        self.write_ptr(ResourceDataEntry, struct_ptr)

        return ddk.STATUS_SUCCESS

    @apihook("LdrAccessResource", argc=4)
    def LdrAccessResource(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS LdrAccessResource(
            PVOID DllHandle,
            PIMAGE_RESOURCE_DATA_ENTRY ResourceDataEntry,
            PVOID *ResourceBuffer,
            ULONG *ResourceLength
        );
        """
        DllHandle, ResourceDataEntry, ResourceBuffer, ResourceLength = argv

        if ResourceDataEntry == 0:
            return ddk.STATUS_INVALID_PARAMETER

        offset, size = struct.unpack("<II", self.mem_read(ResourceDataEntry, 8))

        if ResourceLength:
            self.write_dword(ResourceLength, size)

        if ResourceBuffer:
            self.write_ptr(ResourceBuffer, DllHandle + offset)

        return ddk.STATUS_SUCCESS

    @apihook("RtlGetNtVersionNumbers", argc=3)
    def RtlGetNtVersionNumbers(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        VOID RtlGetNtVersionNumbers(
            PULONG NtMajorVersion,
            PULONG NtMinorVersion,
            PULONG NtBuildNumber
        );
        """
        NtMajorVersion, NtMinorVersion, NtBuildNumber = argv
        ver = emu.config.system.os_ver
        if NtMajorVersion:
            self.write_dword(NtMajorVersion, ver.major or 0)
        if NtMinorVersion:
            self.write_dword(NtMinorVersion, ver.minor or 0)
        if NtBuildNumber:
            # Windows sets the top four bits of the build number (0xF) for a free build.
            self.write_dword(NtBuildNumber, 0xF0000000 | (ver.build or 0))

    @apihook("RtlGetNativeSystemInformation", argc=4)
    def RtlGetNativeSystemInformation(
        self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT
    ):
        """
        NTSTATUS RtlGetNativeSystemInformation(
            SYSTEM_INFORMATION_CLASS SystemInformationClass,
            PVOID NativeSystemInformation,
            ULONG InformationLength,
            PULONG ReturnLength
        );

        In a WOW64 process, Windows gives the data of the 64-bit system. Speakeasy never runs
        a WOW64 process, so this handler gives the same data as NtQuerySystemInformation.
        """
        return emu.api.load_api_handler("ntoskrnl").ZwQuerySystemInformation(emu, argv, ctx)

    @apihook("RtlFormatCurrentUserKeyPath", argc=1)
    def RtlFormatCurrentUserKeyPath(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS RtlFormatCurrentUserKeyPath(
            PUNICODE_STRING CurrentUserKeyPath
        );
        """
        (CurrentUserKeyPath,) = argv
        sid = emu.config.user.sid
        path = "\\REGISTRY\\USER\\" + sid
        data = (path + "\x00").encode("utf-16le")

        us = ntos.UNICODE_STRING(emu.get_ptr_size())
        us.Length = len(data) - 2
        us.MaximumLength = len(data)
        us.Buffer = self.mem_alloc(len(data), tag="api.RtlFormatCurrentUserKeyPath")
        self.mem_write(us.Buffer, data)
        self.mem_write(CurrentUserKeyPath, self.get_bytes(us))
        ctx.args["CurrentUserKeyPath"].display = path
        return ddk.STATUS_SUCCESS

    @apihook("RtlGetCurrentPeb", argc=0)
    def RtlGetCurrentPeb(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        PPEB RtlGetCurrentPeb();
        """
        proc = emu.get_current_process()
        if proc and proc.peb:
            return proc.peb.address
        return 0

    @apihook("EtwRegisterTraceGuidsW", argc=8)
    def EtwRegisterTraceGuidsW(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG EtwRegisterTraceGuidsW(
            WMIDPREQUEST RequestAddress,
            PVOID RequestContext,
            LPCGUID ControlGuid,
            ULONG GuidCount,
            PTRACE_GUID_REGISTRATION TraceGuidReg,
            LPCWSTR MofImagePath,
            LPCWSTR MofResourceName,
            TRACEGUID_HANDLE *RegistrationHandle
        );
        """
        handle_ptr = argv[7]
        if not handle_ptr:
            return windefs.ERROR_INVALID_PARAMETER
        self.write_qword(handle_ptr, emu.handle_allocator.allocate_handle())
        return windefs.ERROR_SUCCESS

    @apihook("EtwRegisterTraceGuidsA", argc=8)
    def EtwRegisterTraceGuidsA(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG EtwRegisterTraceGuidsA(
            WMIDPREQUEST RequestAddress,
            PVOID RequestContext,
            LPCGUID ControlGuid,
            ULONG GuidCount,
            PTRACE_GUID_REGISTRATION TraceGuidReg,
            LPCSTR MofImagePath,
            LPCSTR MofResourceName,
            TRACEGUID_HANDLE *RegistrationHandle
        );
        """
        return self.EtwRegisterTraceGuidsW(emu, argv, ctx)

    @apihook("EtwUnregisterTraceGuids", argc=2)
    def EtwUnregisterTraceGuids(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG EtwUnregisterTraceGuids(
            TRACEGUID_HANDLE RegistrationHandle
        );

        The handle takes two stack slots on x86. On x64 the second slot is unused.
        """
        return windefs.ERROR_SUCCESS

    @apihook("EtwGetTraceLoggerHandle", argc=1)
    def EtwGetTraceLoggerHandle(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        TRACELOGGER_HANDLE EtwGetTraceLoggerHandle(
            PVOID Buffer
        );
        """
        emu.set_last_error(windefs.ERROR_INVALID_HANDLE)
        return 0

    @apihook("EtwGetTraceEnableFlags", argc=2)
    def EtwGetTraceEnableFlags(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG EtwGetTraceEnableFlags(
            TRACELOGGER_HANDLE TraceHandle
        );

        The handle takes two stack slots on x86. On x64 the second slot is unused.
        """
        return 0

    @apihook("EtwGetTraceEnableLevel", argc=2)
    def EtwGetTraceEnableLevel(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        UCHAR EtwGetTraceEnableLevel(
            TRACELOGGER_HANDLE TraceHandle
        );

        The handle takes two stack slots on x86. On x64 the second slot is unused.
        """
        return 0

    @apihook("EtwTraceMessage", argc=e_arch.VAR_ARGS, conv=e_arch.CALL_CONV_CDECL)
    def EtwTraceMessage(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        ULONG EtwTraceMessage(
            TRACELOGGER_HANDLE LoggerHandle,
            ULONG MessageFlags,
            LPCGUID MessageGuid,
            USHORT MessageNumber,
            ...
        );
        """
        return windefs.ERROR_SUCCESS

    @apihook("MicrosoftTelemetryAssertTriggeredUM", argc=1)
    def MicrosoftTelemetryAssertTriggeredUM(
        self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT
    ):
        """
        VOID MicrosoftTelemetryAssertTriggeredUM(
            PVOID AssertRecord
        );
        """
        return

    @apihook("RtlGetPersistedStateLocation", argc=7)
    def RtlGetPersistedStateLocation(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS RtlGetPersistedStateLocation(
            PCWSTR SourceID,
            PCWSTR CustomValue,
            PCWSTR DefaultPath,
            STATE_LOCATION_TYPE StateLocationType,
            PWCHAR TargetPath,
            ULONG BufferLengthIn,
            PULONG BufferLengthOut
        );
        """
        SourceID, CustomValue, DefaultPath, StateLocationType, TargetPath, BufferLengthIn, BufferLengthOut = argv
        if not DefaultPath:
            return ddk.STATUS_INVALID_PARAMETER

        data = (self.read_mem_string(DefaultPath, 2) + "\x00").encode("utf-16le")
        if BufferLengthOut:
            self.write_dword(BufferLengthOut, len(data))
        if not TargetPath or BufferLengthIn < len(data):
            return ddk.STATUS_BUFFER_TOO_SMALL

        self.mem_write(TargetPath, data)
        return ddk.STATUS_SUCCESS

    @apihook("RtlDisownModuleHeapAllocation", argc=2)
    def RtlDisownModuleHeapAllocation(
        self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT
    ):
        """
        NTSTATUS RtlDisownModuleHeapAllocation(
            HANDLE HeapHandle,
            PVOID Allocation
        );
        """
        return ddk.STATUS_SUCCESS

    @apihook("RtlDllShutdownInProgress", argc=0)
    def RtlDllShutdownInProgress(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        BOOLEAN RtlDllShutdownInProgress();
        """
        return False

    @apihook("NtCreateThreadEx", argc=11)
    def NtCreateThreadEx(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtCreateThreadEx(
            PHANDLE ThreadHandle,
            ACCESS_MASK DesiredAccess,
            PCOBJECT_ATTRIBUTES ObjectAttributes,
            HANDLE ProcessHandle,
            PUSER_THREAD_START_ROUTINE StartRoutine,
            PVOID Argument,
            ULONG CreateFlags,
            SIZE_T ZeroBits,
            SIZE_T StackSize,
            SIZE_T MaximumStackSize,
            PPS_ATTRIBUTE_LIST AttributeList
        );
        """
        (
            ThreadHandle,
            DesiredAccess,
            ObjectAttributes,
            ProcessHandle,
            StartRoutine,
            Argument,
            CreateFlags,
            ZeroBits,
            StackSize,
            MaximumStackSize,
            AttributeList,
        ) = argv

        proc_obj = emu.get_handle_table().get(ProcessHandle, objman.Process)
        if not proc_obj:
            return ddk.STATUS_INVALID_HANDLE
        ctx.args["ProcessHandle"].display = proc_obj.path

        if proc_obj is emu.get_current_process():
            run_name = None
            evt_type = EventType.THREAD_CREATE
        else:
            run_name = ntpath.basename(proc_obj.path)
            evt_type = EventType.THREAD_INJECT

        is_suspended = bool(CreateFlags & ddk.THREAD_CREATE_FLAGS_CREATE_SUSPENDED)
        handle, obj = self.create_thread(StartRoutine, Argument, proc_obj, name=run_name, is_suspended=is_suspended)
        if not obj:
            return ddk.STATUS_UNSUCCESSFUL

        if ThreadHandle:
            self.write_ptr(ThreadHandle, handle)

        self.record_process_event(proc_obj, evt_type, start_address=StartRoutine, param=Argument, tid=obj.id)

        return ddk.STATUS_SUCCESS

    @apihook("NtTerminateProcess", argc=2)
    def NtTerminateProcess(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtTerminateProcess(
            HANDLE ProcessHandle,
            NTSTATUS ExitStatus
        );

        A NULL ProcessHandle ends only the other threads of the current
        process, so the caller keeps running.
        """
        ProcessHandle, ExitStatus = argv

        if not ProcessHandle:
            return ddk.STATUS_SUCCESS

        proc = emu.get_handle_table().get(ProcessHandle, objman.Process)
        if not proc:
            return ddk.STATUS_INVALID_HANDLE
        if proc is emu.get_current_process():
            self.exit_process()
        else:
            emu.kill_process(proc)
        return ddk.STATUS_SUCCESS

    @apihook("NtTerminateThread", argc=2)
    def NtTerminateThread(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtTerminateThread(
            HANDLE ThreadHandle,
            NTSTATUS ExitStatus
        );

        A NULL ThreadHandle selects the current thread. A thread in the queue still runs after the current run, so that
        the report shows its activity.
        """
        ThreadHandle, ExitStatus = argv

        thread = emu.get_current_thread()
        if ThreadHandle:
            thread = emu.get_handle_table().get(ThreadHandle, objman.Thread)
        if not thread:
            return ddk.STATUS_INVALID_HANDLE
        emu.terminate_thread(thread, ExitStatus & 0xFFFFFFFF)
        return ddk.STATUS_SUCCESS

    @apihook("NtQueueApcThread", argc=5)
    def NtQueueApcThread(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtQueueApcThread(
            HANDLE ThreadHandle,
            PPS_APC_ROUTINE ApcRoutine,
            PVOID ApcArgument1,
            PVOID ApcArgument2,
            PVOID ApcArgument3
        );
        """
        ThreadHandle, ApcRoutine, *arguments = argv

        thread = emu.get_handle_table().get(ThreadHandle, objman.Thread)
        if not thread:
            return ddk.STATUS_INVALID_HANDLE
        if not emu.queue_apc(thread, ApcRoutine, *arguments):
            return ddk.STATUS_NO_MEMORY
        return ddk.STATUS_SUCCESS

    @apihook("NtAlertResumeThread", argc=2)
    def NtAlertResumeThread(self, emu: "Win32Emulator", argv: list[int], ctx: api.ApiContext = api.NO_CONTEXT):
        """
        NTSTATUS NtAlertResumeThread(
            HANDLE ThreadHandle,
            PULONG PreviousSuspendCount
        );

        Speakeasy does not model alerts, so this function has the effect of NtResumeThread.
        """
        ThreadHandle, PreviousSuspendCount = argv

        thread = emu.get_handle_table().get(ThreadHandle, objman.Thread)
        if not thread:
            return ddk.STATUS_INVALID_HANDLE
        count = emu.resume_thread(thread)
        if PreviousSuspendCount:
            self.write_dword(PreviousSuspendCount, count)
        return ddk.STATUS_SUCCESS
