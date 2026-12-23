# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

from __future__ import annotations

import ntpath
import os
from collections.abc import Iterable, Mapping
from types import MappingProxyType, ModuleType
from typing import TYPE_CHECKING, Any, cast

import speakeasy.windows.common as winemu
import speakeasy.winenv.arch as _arch
from speakeasy.windows import thread_context, unwind
from speakeasy.windows.handles import HandleTable
from speakeasy.winenv.defs.nt import ddk
from speakeasy.winenv.defs.nt import ntoskrnl as ntos

if TYPE_CHECKING:
    from speakeasy.windows.kernel import WinKernelEmulator
    from speakeasy.windows.loaders import RuntimeModule
    from speakeasy.windows.sessman import SessionManager, Window
    from speakeasy.windows.win32 import Win32Emulator
    from speakeasy.windows.winemu import WindowsEmulator


# STD_INPUT_HANDLE, STD_OUTPUT_HANDLE and STD_ERROR_HANDLE
STD_HANDLE_ATTRS = {0xFFFFFFF6: "stdin", 0xFFFFFFF5: "stdout", 0xFFFFFFF4: "stderr"}


class HandleAllocator:
    """
    Give out the handle values and object IDs of one emulator.

    All handle types share one counter, so two open handles never have the same value.
    """

    # Windows gives the value of a closed handle out again. Speakeasy does not, so that a
    # handle value in the report refers to one object for the whole run (mandiant/speakeasy#293).
    REUSE_CLOSED_HANDLES = False

    def __init__(self, process_ids: Iterable[int] = ()):
        self._handle: int = 0x80
        self._kernel_object_id: int = 0x400
        self._closed_handles: list[int] = []
        # A configured process ID is the object ID of its process, so no other object gets it.
        self._process_ids: frozenset[int] = frozenset(process_ids)

    def _next(self, attr: str) -> int:
        val: int = getattr(self, attr)
        setattr(self, attr, val + 4)
        return val

    def allocate_handle(self) -> int:
        if self._closed_handles:
            return self._closed_handles.pop()
        return self._next("_handle")

    def free_handle(self, handle: int) -> None:
        if self.REUSE_CLOSED_HANDLES:
            self._closed_handles.append(handle)

    def allocate_kernel_object_id(self) -> int:
        oid = self._next("_kernel_object_id")
        while oid in self._process_ids:
            oid = self._next("_kernel_object_id")
        return oid


class Console:
    """Represents a console window object."""

    def __init__(self, allocator: HandleAllocator):
        self.handle: int = allocator.allocate_handle()
        self.window: Window | None = None


class KernelObject:
    """Base class for the kernel objects of the object manager."""

    def __init__(self, emu: WindowsEmulator):
        self.emu: WindowsEmulator = emu
        self.address: int | None = None
        self.name: str = ""
        self.object: Any = 0
        self.ref_cnt: int = 0
        self.arch: int = emu.get_arch()
        self.id: int = emu.handle_allocator.allocate_kernel_object_id()

        self.nt_types: ModuleType = ntos

    def sizeof(self, obj=None):
        if obj:
            return obj.sizeof()
        return self.object.sizeof()

    def get_bytes(self, obj=None):
        if obj:
            return obj.get_bytes()
        return self.object.get_bytes()

    def read_back(self):
        data = self.emu.mem_read(self.address, self.sizeof())
        self.object.cast(data)
        return self

    def write_back(self):
        data = self.get_bytes()
        if data and self.address:
            self.emu.mem_write(self.address, data)

    def get_class_name(self):
        if self.object:
            return self.object.__class__.__name__

    def get_mem_tag(self):
        return f"emu.struct.{self.get_class_name()}"


class Driver(KernelObject):
    """Represents a DRIVER_OBJECT."""

    def __init__(self, emu):
        super().__init__(emu=emu)
        self.pe: RuntimeModule | None = None
        self.devices: list[Device] = []
        self.ldr_entries: list[LdrDataTableEntry] = []
        self.mj_funcs: list[int | None] = [None] * (ddk.IRP_MJ_MAXIMUM_FUNCTION + 1)
        self.on_unload: int | None = None
        self.reg_path_ptr: int = 0
        self.reg_path: str = ""
        self.name: str = ""
        self.basename: str = ""
        self.object = self.nt_types.DRIVER_OBJECT(emu.get_ptr_size())

    def create_reg_path(self, name):
        """Write the registry service path of the driver to guest memory as a UNICODE_STRING."""
        self.reg_path = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s\x00" % (name)  # noqa
        buf = self.reg_path.encode("utf-16le")
        self.reg_path = self.reg_path.strip("\x00")

        us = self.nt_types.UNICODE_STRING(self.emu.get_ptr_size())
        size = self.sizeof(us) + len(buf)
        addr = self.emu.mem_map(size, tag=f"emu.object.{self.name}.reg_path")
        us.Length = len(buf) - 2
        us.MaximumLength = len(buf)
        us.Buffer = addr + self.sizeof(us)

        self.emu.mem_write(addr, self.get_bytes(us))
        self.emu.mem_write(us.Buffer, buf)

        self.reg_path_ptr = addr

    def get_basename(self):
        return self.basename.lower()

    def init_driver_section(self):
        """
        Create the driver section for the driver.

        The section is the loader entry of the driver image. Its load order and memory order lists hold only this
        entry.
        """
        tag = f"emu.object.{self.name}.DriverSection"
        mod = self.pe
        mod_name = mod.emu_path if mod and mod.emu_path else "None"

        ldte = LdrDataTableEntry(self.emu, mod_name, tag=tag)
        self.ldr_entries.append(ldte)

        if mod:
            ldte.object.DllBase = mod.base
            ldte.object.EntryPoint = mod.base + mod.ep
            ldte.object.SizeOfImage = mod.image_size

        dllname = mod_name.encode("utf-16le")
        name_addr = ldte.address + ldte.sizeof()
        self.emu.mem_write(name_addr, dllname)

        ldte.object.FullDllName.Length = len(dllname)
        ldte.object.FullDllName.MaximumLength = len(dllname)
        ldte.object.FullDllName.Buffer = name_addr

        dllname = ntpath.basename(mod_name).encode("utf-16le")
        ldte.object.BaseDllName.Length = len(dllname)
        ldte.object.BaseDllName.MaximumLength = len(dllname)
        ldte.object.BaseDllName.Buffer = name_addr + (ldte.object.FullDllName.Length - len(dllname))

        # The emulator has no PsLoadedModuleList, so each list holds only this entry and its links point to their
        # own node.
        for link_field in ("InLoadOrderLinks", "InMemoryOrderLinks"):
            link = getattr(ldte.object, link_field)
            link.Flink = link.Blink = ldte.address + getattr(ldte.object.get_cstruct(), link_field).offset
        ldte.write_back()
        return ldte

    def init_driver_object(self, name=None, pe=None):
        """Initialize the DRIVER_OBJECT."""
        self.pe = pe
        drvobj = self.object

        drvobj.Type = 4
        drvobj.Size = self.sizeof()
        drvobj.DeviceObject = 0
        drvobj.Flags = 2
        us = b""
        if pe:
            drvobj.DriverStart = pe.base
            drvobj.DriverSize = pe.image_size
            drvobj.DriverInit = pe.base + pe.ep

            if not name:
                drvname = os.path.splitext(pe.path)[0]
                drvname = os.path.basename(drvname)
                self.name = rf"\Driver\{drvname}"
                us = (f"\\Driver\\{drvname}\x00").encode("utf-16le")
                name = self.name

        if name:
            us = name.encode("utf-16le")
            self.name = name

        if not pe and not self.name:
            name = "none"

        addr = self.emu.mem_map(drvobj.Size + len(us), tag=f"emu.object.{name}")

        drvobj.DriverName.Length = len(us)
        drvobj.DriverName.MaximumLength = len(us)
        drvobj.DriverName.Buffer = addr + drvobj.Size

        name = self.name
        idx = name.rfind("\\")
        if idx >= 0 and idx != len(name) - 1:
            name = self.name[idx + 1 :]
        else:
            name = "None"

        self.basename = name
        self.create_reg_path(name)

        drv_sect = self.init_driver_section()
        drvobj.DriverSection = drv_sect.address

        self.address = addr
        self.emu.mem_write(addr, self.get_bytes() + us)

    def read_back(self):
        super().read_back()

        for i in range(len(self.mj_funcs)):
            self.mj_funcs[i] = self.object.MajorFunction[i]

        self.on_unload = self.object.DriverUnload


class Device(KernelObject):
    """Represents a DEVICE_OBJECT."""

    def __init__(self, emu):
        super().__init__(emu=emu)
        devobj = self.nt_types.DEVICE_OBJECT(emu.get_ptr_size())

        devobj.Type = 0x3
        devobj.Size = self.sizeof(devobj)
        devobj.ReferenceCount = 1

        self.file_object: FileObject | None = None
        self.object = devobj
        self.driver: Driver | None = None


class FileObject(KernelObject):
    """Represents a FILE_OBJECT."""

    def __init__(self, emu):
        super().__init__(emu=emu)
        fileobj = self.nt_types.FILE_OBJECT(emu.get_ptr_size())

        fileobj.Type = 0x5
        fileobj.Size = self.sizeof(fileobj)
        self.object = fileobj
        self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag())


class IoStackLocation(KernelObject):
    """Represents an IO_STACK_LOCATION struct that is part of an IRP."""

    def __init__(self, emu):
        super().__init__(emu=emu)

        self.object = self.nt_types.IO_STACK_LOCATION(emu.get_ptr_size())
        # Map two stack locations, so that IoGetNextIrpStackLocation gets mapped memory.
        self.address = emu.mem_map(self.sizeof() * 2, tag=self.get_mem_tag())


class Irp(KernelObject):
    """Represents an IRP, the I/O request packet that a driver gets for a device request."""

    def __init__(self, emu):
        super().__init__(emu=emu)
        self.object = self.nt_types.IRP(emu.get_ptr_size())
        self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag())
        self.stack_locations: list[IoStackLocation] = []

        ios = IoStackLocation(emu=emu)
        ios.write_back()

        self.object.Tail.Overlay.CurrentStackLocation = ios.address + ios.sizeof()

        self.stack_locations.append(ios)

        self.object.Type = 0x6
        self.object.Size = self.sizeof()
        self.write_back()

    def get_next_stack_loc(self):
        """
        Get the stack location that the caller fills before ``IoCallDriver``.

        ``CurrentStackLocation`` points after it, as in a new IRP that ``IoAllocateIrp`` gives.
        """
        return self.stack_locations[0]

    def dispatch_to(self, device_address: int) -> None:
        """
        Do the work of ``IoCallDriver``: make the next stack location the current location, for ``device_address``.

        The emulator calls this before it calls a dispatch routine with the IRP, so that
        ``IoGetCurrentIrpStackLocation`` in the driver gets the location that the emulator filled.
        """
        ios = self.get_next_stack_loc()
        ios.object.DeviceObject = device_address
        ios.write_back()
        self.object.StackCount = 1
        self.object.CurrentLocation = 1
        self.object.Tail.Overlay.CurrentStackLocation = ios.address
        self.write_back()


class Thread(KernelObject):
    """Represents an ETHREAD."""

    def __init__(self, emu, stack_base=0, stack_commit=0):
        super().__init__(emu=emu)
        self.emu = emu
        self.object = self.nt_types.ETHREAD(emu.get_ptr_size())
        self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag())
        self.object.Data = b"\xff" * self.sizeof()
        self.tid: int = self.id
        self.teb: TEB | None = None
        self.tls_expansion_slots: dict[int, int] = {}
        self.static_tls: dict[str, int] = {}
        self.message_queue: list[Any] = []
        self.debug_registers: dict[str, int] = dict.fromkeys(thread_context.DEBUG_REGISTERS, 0)
        self.ctx: Any = self.emu.get_thread_context()
        self.fls: list[int] = []
        # The x87 control word that msvcrt _controlfp returns and updates; Windows keeps it per thread.
        self.fp_control_word: int = 0x8001F
        self.suspend_count: int = 0
        self.token: Token = Token(self.emu)
        self.stack_base: int = stack_base
        self.stack_commit: int = stack_commit
        self.exit_code: int | None = None

        self.write_back()
        self.process: Process | None = None

    def get_context(self):
        if self.ctx:
            return self.ctx
        return self.emu.get_thread_context()

    def set_context(self, ctx):
        self.ctx = ctx

    def init_teb(self, teb_addr, peb_addr):
        if not self.teb:
            self.teb = TEB(emu=self.emu, address=teb_addr)

        self.teb.object.NtTib.StackBase = self.stack_base
        self.teb.object.NtTib.Self = teb_addr
        self.teb.object.NtTib.StackLimit = self.stack_commit
        self.teb.object.ProcessEnvironmentBlock = peb_addr
        self.teb.object.ClientId.UniqueProcess = self.process.id if self.process else 0
        self.teb.object.ClientId.UniqueThread = self.tid
        self.teb.write_back()

    def get_teb(self) -> TEB:
        """
        Get the TEB of the thread, read back from guest memory.

        Raises:
            ValueError: if init_teb did not run for the thread.
        """
        if self.teb is None:
            raise ValueError(f"thread {self.tid} has no TEB")
        self.teb.read_back()
        return self.teb

    def init_tls(self, data: bytes, modname: str):
        """
        Give the thread a copy of the static TLS data of the module at TLS index 0.

        The thread keeps the copy for later runs of the same module.

        Raises:
            ValueError: if init_teb did not run for the thread.
        """
        slots = self.static_tls.get(modname)
        if slots is None:
            ptrsz = self.emu.get_ptr_size()
            block = self.emu.mem_map(max(len(data), 1), tag=f"emu.tls.{modname}.data")
            if data:
                self.emu.mem_write(block, data)
            slots = self.emu.mem_map(ptrsz, tag=f"emu.tls.{modname}")
            self.emu.mem_write(slots, block.to_bytes(ptrsz, "little"))
            self.static_tls[modname] = slots

        if self.teb is None:
            raise ValueError(f"thread {self.tid} has no TEB")
        self.teb.object.ThreadLocalStoragePointer = slots
        self.teb.write_back()


class Token(KernelObject):
    """Represents a TOKEN object."""

    def __init__(self, emu):
        super().__init__(emu=emu)


class Process(KernelObject):
    """Represents an EPROCESS."""

    def __init__(
        self, emu, pe=None, user_modules=None, name="", path="", cmdline="", base=0, session=0, fixed_peb=True, cd=""
    ):
        super().__init__(emu=emu)
        # Make ActiveProcessLinks an empty list. ntoskrnl.EPROCESS gives the offsets.
        self.object = self.nt_types.EPROCESS(emu.get_ptr_size())
        self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag(), base=0xE0000000)
        if emu.get_arch() == _arch.ARCH_X86:
            list_entry = self.address + 0x88
            self.emu.mem_write(list_entry, list_entry.to_bytes(4, "little"))
            self.emu.mem_write(list_entry + 4, list_entry.to_bytes(4, "little"))
        elif emu.get_arch() == _arch.ARCH_AMD64:
            list_entry = self.address + 0x188
            self.emu.mem_write(list_entry, list_entry.to_bytes(8, "little"))
            self.emu.mem_write(list_entry + 8, list_entry.to_bytes(8, "little"))
        self.ldr_entries: list[LdrDataTableEntry] = []
        self._peb_modules: dict[int, RuntimeModule] = {}
        self.name: str = name
        self.base: int = base
        self.modules: list[RuntimeModule] = user_modules if user_modules is not None else []
        self.threads: list[Thread] = []
        self.handles: HandleTable = HandleTable(emu.handle_allocator, emu.dec_ref, emu.get_pseudo_handle_object)
        self.console: Console | None = None
        self.curr_thread: Thread | None = None
        self.cmdline: str = cmdline
        # The command line buffers that GetCommandLineA/W and the msvcrt WinMain helpers return, by character width.
        self.command_line_buffers: dict[int, int] = {}
        self.winmain_command_line_buffers: dict[int, int] = {}
        self.session: int = session
        self.token: Token = Token(self.emu)
        emu.add_object(self.token)
        self.pe: RuntimeModule | None = pe
        self.pe_data: bytes | None = None
        self.is_modified: bool = False
        self.veh_handlers: list[int] = []
        self.next_tls_index: int = 0
        self.next_fls_index: int = 0
        self.unhandled_exception_filter: int = 0
        # RtlAddFunctionTable and RtlInstallFunctionTableCallback add unwind data for code outside the images.
        self.function_tables: list[unwind.FunctionTable] = []
        # As on Windows, a new process gets a copy of the current directory and environment of its parent, unless
        # cd gives another directory. The first process gets them from the config.
        self.cd: str = cd or emu.get_cd()
        self.env: dict[str, str] = dict(emu.get_env())
        self.heap_allocs: list[tuple[int, int, str]] = []

        self.stdin: int = (0xF000) + 1
        self.stdout: int = (0xF000) + 2
        self.stderr: int = (0xF000) + 3

        self.peb: PEB = PEB(emu=emu, fixed=fixed_peb)
        self.peb_ldr_data: PebLdrData = PebLdrData(self.emu)
        self.is_peb_active: bool = False
        self.initializing_peb: bool = False
        self.path: str = path
        self.set_process_parameters(emu)
        self.image: str = ntpath.basename(path)
        self.title: str = ""

        is_console = False
        pe_meta = None
        if pe:
            if hasattr(pe, "get_pe_metadata"):
                pe_meta = pe.get_pe_metadata()
                if pe_meta and pe_meta.subsystem == ddk.WINDOWS_CONSOLE:
                    is_console = True
            elif hasattr(pe, "OPTIONAL_HEADER"):
                if pe.OPTIONAL_HEADER.Subsystem == ddk.WINDOWS_CONSOLE:
                    is_console = True

        if is_console:
            self.alloc_console()

    def set_peb_ldr_address(self, addr):
        self.peb.object.Ldr = addr
        self.peb.write_back()
        self.peb_ldr_data.address = addr

    def set_process_parameters(self, emu):
        process_parameters = RTL_USER_PROCESS_PARAMETERS(emu=emu, proc=self)
        self.peb.object.ProcessParameters = process_parameters.address
        self.peb.write_back()

    def get_session_manager(self) -> SessionManager:
        # Only the user mode emulator has sessions. Only it creates console processes and reads desktop names.
        return cast("Win32Emulator", self.emu).get_session_manager()

    def alloc_console(self):
        if not self.console:
            self.console = Console(self.emu.handle_allocator)
        sm = self.get_session_manager()
        desk = sm.get_current_desktop()
        self.console.window = desk.new_window(process_id=self.pid)

    def get_desktop_name(self):
        sm = self.get_session_manager()
        stat = sm.get_current_station()
        stat_name = stat.name

        desk = sm.get_current_desktop()
        desk_name = desk.name

        return f"{stat_name}\\{desk_name}"

    def get_std_handle(self, dev):
        attr = STD_HANDLE_ATTRS.get(dev & 0xFFFFFFFF)
        return getattr(self, attr) if attr else 0

    def set_std_handle(self, dev, handle) -> bool:
        attr = STD_HANDLE_ATTRS.get(dev & 0xFFFFFFFF)
        if attr is None:
            return False
        setattr(self, attr, handle)
        return True

    def get_ep(self):
        if self.pe:
            return self.pe.get_ep()

    @property
    def pid(self) -> int:
        """The process ID, which is the object ID. A config entry with a pid sets it."""
        return self.id

    @pid.setter
    def pid(self, pid: int) -> None:
        self.id = pid

    @property
    def peb_modules(self) -> Mapping[int, RuntimeModule]:
        """The modules in the loader lists of this process, by base address."""
        return MappingProxyType(self._peb_modules)

    def remove_all_modules_from_peb(self):
        self.ldr_entries.clear()
        self._peb_modules.clear()

    def add_module_to_peb(self, module):
        self._add_ldr_entry(module)
        self._sync_peb_module_links()

    def _add_ldr_entry(self, module) -> None:
        # The process has one loader entry for each mapped image. _peb_modules finds a module by its base, and
        # ldr_entries keeps the load order.
        if module.base in self._peb_modules:
            return

        ldte = LdrDataTableEntry(self.emu, module.emu_path)
        ldte.object.DllBase = module.base
        ldte.object.EntryPoint = module.base + module.ep
        ldte.object.SizeOfImage = module.image_size
        dllname = (module.emu_path + "\x00").encode("utf-16le")
        name_addr = ldte.address + ldte.sizeof()
        self.emu.mem_write(name_addr, dllname)

        ldte.object.FullDllName.Length = len(dllname) - 2
        ldte.object.FullDllName.MaximumLength = len(dllname)
        ldte.object.FullDllName.Buffer = name_addr

        dllname = (ntpath.basename(module.emu_path) + "\x00").encode("utf-16le")

        ldte.object.BaseDllName.Length = len(dllname) - 2
        ldte.object.BaseDllName.MaximumLength = len(dllname)
        ldte.object.BaseDllName.Buffer = name_addr + (ldte.object.FullDllName.MaximumLength - len(dllname))
        ldte.write_back()

        self.ldr_entries.append(ldte)
        self._peb_modules[module.base] = module

    def remove_module_from_peb(self, module):
        """Remove the loader entry of a module when the loader undoes a load. The module memory is not freed."""
        if module.base not in self._peb_modules:
            return
        # Change the list in place, because other code keeps a reference to it.
        self.ldr_entries[:] = [entry for entry in self.ldr_entries if entry.object.DllBase != module.base]
        del self._peb_modules[module.base]
        self._sync_peb_module_links()

    def _sync_peb_module_links(self):
        """Link the entries of each loader list into a ring through the list head in PEB_LDR_DATA."""
        pld = self.peb_ldr_data
        main_base = self.pe.base if self.pe is not None else self.base
        lists = (
            ("InLoadOrderModuleList", "InLoadOrderLinks"),
            ("InMemoryOrderModuleList", "InMemoryOrderLinks"),
            ("InInitializationOrderModuleList", "InInitializationOrderLinks"),
        )
        for head_field, link_field in lists:
            head = pld.address + getattr(pld.object.get_cstruct(), head_field).offset
            entries = []
            for entry in self.ldr_entries:
                module = self._peb_modules[entry.object.DllBase]
                link = getattr(entry.object, link_field)
                node = entry.address + getattr(entry.object.get_cstruct(), link_field).offset
                if link_field == "InInitializationOrderLinks" and module.base == main_base and module.is_exe():
                    # Windows does not put the main executable in the initialization order list.
                    link.Flink = link.Blink = node
                    continue
                entries.append((node, link))

            sentinel = getattr(pld.object, head_field)
            sentinel.Flink = entries[0][0] if entries else head
            sentinel.Blink = entries[-1][0] if entries else head
            for i, (_, link) in enumerate(entries):
                link.Blink = entries[i - 1][0] if i else head
                link.Flink = entries[i + 1][0] if i + 1 < len(entries) else head

        for entry in self.ldr_entries:
            entry.write_back()
        pld.write_back()
        self.peb.object.Ldr = pld.address
        self.peb.write_back()

    def init_peb(self, modules):
        # A second call adds only the new modules. It keeps the existing loader entries, also the entries of the
        # modules that the guest loaded.
        for mod in modules:
            self._add_ldr_entry(mod)
        self._sync_peb_module_links()


class RTL_USER_PROCESS_PARAMETERS(KernelObject):
    def __init__(self, emu, proc):
        super().__init__(emu=emu)

        self.object = self.nt_types.RTL_USER_PROCESS_PARAMETERS(emu.get_ptr_size())

        proc_path = (proc.path + "\x00").encode("utf-16le")
        proc_cmdline = (proc.cmdline + "\x00").encode("utf-16le")

        cur_dir = proc.cd
        if not cur_dir.endswith("\\"):
            cur_dir += "\\"
        cur_dir_enc = (cur_dir + "\x00").encode("utf-16le")

        desktop_name = "WinSta0\\Default\x00"
        desktop_enc = desktop_name.encode("utf-16le")

        string_data_size = len(proc_path) + len(proc_cmdline) + len(cur_dir_enc) + len(desktop_enc)
        size = self.sizeof() + string_data_size
        self.address = emu.mem_map(size, tag=proc.get_mem_tag() + ".ProcessParameters")

        offset = self.address + self.sizeof()
        emu.mem_write(offset, proc_path)
        path_addr = offset
        offset += len(proc_path)

        emu.mem_write(offset, proc_cmdline)
        cmdline_addr = offset
        offset += len(proc_cmdline)

        emu.mem_write(offset, cur_dir_enc)
        cur_dir_addr = offset
        offset += len(cur_dir_enc)

        emu.mem_write(offset, desktop_enc)
        desktop_addr = offset

        self.object.MaximumLength = size
        self.object.Length = size
        self.object.Flags = 1

        self.object.StandardInput = proc.stdin
        self.object.StandardOutput = proc.stdout
        self.object.StandardError = proc.stderr

        self.object.CurrentDirectory.DosPath.Length = len(cur_dir_enc) - 2
        self.object.CurrentDirectory.DosPath.MaximumLength = len(cur_dir_enc)
        self.object.CurrentDirectory.DosPath.Buffer = cur_dir_addr

        self.object.ImagePathName.Length = len(proc_path) - 2
        self.object.ImagePathName.MaximumLength = len(proc_path)
        self.object.ImagePathName.Buffer = path_addr

        self.object.CommandLine.Length = len(proc_cmdline) - 2
        self.object.CommandLine.MaximumLength = len(proc_cmdline)
        self.object.CommandLine.Buffer = cmdline_addr

        self.object.DesktopInfo.Length = len(desktop_enc) - 2
        self.object.DesktopInfo.MaximumLength = len(desktop_enc)
        self.object.DesktopInfo.Buffer = desktop_addr

        self.write_back()


class PEB(KernelObject):
    """
    Represents the process environment block.

    Shellcode often walks the loader lists of the PEB to find modules and their exports.
    """

    def __init__(self, emu, address=None, fixed=True):
        super().__init__(emu=emu)

        self.object = self.nt_types.PEB(emu.get_ptr_size())
        if not address:
            is_fixed = fixed and not emu.is_kernel_mode and not emu.get_address_map(winemu.PEB_ADDRESS)
            base = winemu.PEB_ADDRESS if is_fixed else None
            self.address = emu.mem_map(self.sizeof(), base=base, tag=self.get_mem_tag())
        else:
            self.address = address


class TEB(KernelObject):
    """Represents the thread environment block."""

    def __init__(self, emu, address=0):
        super().__init__(emu=emu)

        self.object = self.nt_types.TEB(emu.get_ptr_size())
        if address:
            self.address = address
        else:
            self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag())


class PebLdrData(KernelObject):
    def __init__(self, emu):
        super().__init__(emu=emu)
        self.object = self.nt_types.PEB_LDR_DATA(emu.get_ptr_size())
        self.address = 0


class LdrDataTableEntry(KernelObject):
    def __init__(self, emu, dllname, tag=""):
        super().__init__(emu=emu)
        self.object = self.nt_types.LDR_DATA_TABLE_ENTRY(emu.get_ptr_size())

        size = self.sizeof()
        size += len((dllname + "\x00").encode("utf-16le"))

        if not tag:
            tag = self.get_mem_tag()

        self.address = emu.mem_map(size, tag=tag)


class IDT(KernelObject):
    """
    Represents the interrupt descriptor table.

    The kernel emulator loads the table address into IDTR, so a sample can find and read the table. The
    descriptors point into the kernel image. The emulator does not send interrupts through them.
    """

    emu: WinKernelEmulator

    def __init__(self, emu):
        super().__init__(emu=emu)

        self.object = self.nt_types.IDT(emu.get_ptr_size())
        self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag())

    def init_descriptors(self):
        tbl = self.nt_types.DESCRIPTOR_TABLE(self.emu.get_ptr_size())

        kbase = self.emu.get_kernel_base()

        descs = self.emu.mem_map(self.sizeof(tbl), tag=self.get_mem_tag() + ".idt_entries")
        self.object.Limit = 0xFFF
        self.object.Descriptors = descs

        if self.emu.get_arch() == _arch.ARCH_X86:
            for i, entry in enumerate(tbl.Table):
                entry.OffsetLow = 0 + (4 * i)
                entry.Base = kbase
        elif self.emu.get_arch() == _arch.ARCH_AMD64:
            for entry in tbl.Table:
                entry.OffsetLow = 0xFFFF & kbase
                entry.OffsetMiddle = (0xFFFF0000 & kbase) >> 16
                entry.OffsetHigh = (0xFFFFFFFF00000000 & kbase) >> 32

        self.emu.mem_write(descs, self.get_bytes(tbl))

        self.write_back()


class Event(KernelObject):
    """Represents a KEVENT."""

    def __init__(self, emu):
        super().__init__(emu=emu)
        self.object = self.nt_types.KEVENT(emu.get_ptr_size())
        self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag())
        # A new event is signaled, so a wait on an event that no handler sets or resets returns at once.
        self.signaled: bool = True
        self.manual_reset: bool = True


class Mutant(KernelObject):
    """Represents a KMUTANT."""

    def __init__(self, emu):
        super().__init__(emu=emu)
        self.object = self.nt_types.KMUTANT(emu.get_ptr_size())
        self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag())


class Semaphore(KernelObject):
    """Represents a KSEMAPHORE."""

    def __init__(self, emu):
        super().__init__(emu=emu)
        self.object = self.nt_types.KSEMAPHORE(emu.get_ptr_size())
        self.address = emu.mem_map(self.sizeof(), tag=self.get_mem_tag())


class ObjectManager:
    """Keep the kernel objects and the symbolic links of the emulator."""

    def __init__(self, emu: WindowsEmulator):
        super().__init__()
        self.emu: WindowsEmulator = emu
        self.objects: dict[int | None, KernelObject] = {}
        self.symlinks: list[tuple[str, str]] = []

    def add_symlink(self, link, dev):
        self.symlinks.append((link, dev))

    def new_object(self, obj_type):
        obj = obj_type(emu=self.emu)
        return self.add_object(obj)

    def add_object(self, obj):
        if not self.get_object_from_addr(obj.address):
            self.objects.update({obj.address: obj})
        if not obj.id:
            obj.id = self.new_id()
        obj.ref_cnt += 1
        return obj

    def remove_object(self, obj):
        """Remove an object from the object manager."""
        addr = None
        for a, o in self.objects.items():
            if o == obj:
                addr = a
                break
        if addr:
            self.objects.pop(addr)

    def dec_ref(self, obj):
        """Decrement the reference count of an object, and remove the object when the count is 0."""
        if hasattr(obj, "ref_cnt"):
            obj.ref_cnt -= 1
            if obj.ref_cnt <= 0:
                self.remove_object(obj)
            return obj.ref_cnt

    def new_handle(self, obj) -> int:
        """Open a handle to an object in the handle table of the current process."""
        return self.emu.get_handle_table().new_handle(obj)

    def allocate_handle(self) -> int:
        """Allocate a fresh handle value that is not attached to any object."""
        return self.emu.handle_allocator.allocate_handle()

    def new_id(self):
        return self.emu.handle_allocator.allocate_kernel_object_id()

    def get_object_from_addr(self, addr):
        return self.objects.get(addr)

    def get_object_from_id(self, id):
        for o in self.objects.values():
            if o.id == id:
                return o

    def get_object_from_name(self, name, check_symlinks=True):
        if not name:
            return None
        name = name.rstrip("\\")
        for o in self.objects.values():
            if not o.name:
                continue
            if o.name.lower() == name.lower():
                return o
        if check_symlinks:
            m = [sl[1] for sl in self.symlinks if name.lower() == sl[0].lower()]
            if m:
                name = m[0]
            return self.get_object_from_name(name, False)

    def get_object_from_handle(self, handle):
        return self.emu.get_handle_table().get(handle)
