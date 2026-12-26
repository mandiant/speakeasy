# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

import dataclasses
import hashlib
import logging
import ntpath
import os
import subprocess
import time
from typing import Any

import pefile
from unicorn.x86_const import UC_X86_INS_IN, UC_X86_INS_OUT

import speakeasy.windows.common as winemu
import speakeasy.winenv.arch as _arch
import speakeasy.winenv.defs.windows.windows as windefs
from speakeasy import common
from speakeasy.binemu import BinaryEmulator
from speakeasy.errors import ConfigError, Win32EmuError, WindowsEmuError
from speakeasy.memmgr import MemMap
from speakeasy.profiler import Run
from speakeasy.report import ErrorInfo, ErrorType, FileType, RunType
from speakeasy.windows import objman
from speakeasy.windows.com import COM
from speakeasy.windows.loaders import (
    DLL_PROCESS_ATTACH,
    ExportEntry,
    PeLoader,
    RuntimeModule,
    ShellcodeLoader,
    get_prot_string,
)
from speakeasy.windows.sessman import SessionManager
from speakeasy.windows.winemu import (
    REPORT_ARCHES,
    WindowsEmulator,
    execution_scope,
    get_export_aliases,
    get_page_protection_runs,
)
from speakeasy.winenv.api.usermode.kernel32 import PROCESSOR_COUNT
from speakeasy.winenv.api.usermode.shell32 import split_command_line
from speakeasy.winenv.codepage import encode_ansi

logger = logging.getLogger(__name__)


class Win32Emulator(WindowsEmulator):
    """Emulate a user mode Windows process."""

    file_name: str
    mod_name: str

    def __init__(self, config, argv=None, *, debug=False, exit_event=None, gdb_port=None, gdb_host=None):
        super().__init__(config, debug=debug, exit_event=exit_event, gdb_port=gdb_port, gdb_host=gdb_host)

        self.peb_addr = 0
        self.container_image: RuntimeModule | None = None
        self.argv: list[str] = argv if argv is not None else []
        self.sessman: SessionManager = SessionManager(config, self.handle_allocator)
        self.com: COM = COM(config)

    def get_command_line(self):
        """Get the command line of the current process, or an empty string if there is no process."""
        proc = self.get_current_process()
        return (proc.cmdline or "") if proc is not None else ""

    def get_argv(self):
        """Get the ``argv`` of the current process, split from its command line."""
        cmdline = self.get_command_line()
        return split_command_line(cmdline) if cmdline else []

    def init_crt_command_line(self):
        """
        Point the CRT command line globals, such as msvcrt ``_acmdln``, at the command line of the current process.

        The globals initialize with the machine, before a process exists, and all processes share one CRT image.
        """
        for entry in tuple(self.api_registry.data_entries):
            if entry.initialized and entry.name in ("_acmdln", "_wcmdln"):
                entry.initialized = False
                self._initialize_api_data(entry)

    def get_main_command_line(self, path, configured=None):
        """
        Get the command line of the process in which the input runs.

        ``process.command_line`` wins over ``configured``, the command line of the container entry. Without either,
        the command line is the quoted image path followed by ``argv``.
        """
        for cmdline in (self.config.process.command_line, configured):
            if cmdline is not None:
                return cmdline
        args = subprocess.list2cmdline(self.argv)
        if not path:
            return args
        return f'"{path}" {args}' if args else f'"{path}"'

    def build_service_main_args(self, service_name, service_args=None, char_width=1):
        ptr_size = self.get_ptr_size()
        args = [service_name]
        if service_args:
            args.extend(service_args)

        if char_width not in (1, 2):
            raise Win32EmuError(f"Unsupported service argument width: {char_width}")

        enc_args = []
        for arg in args:
            text = f"{arg}\x00"
            enc_args.append(encode_ansi(text) if char_width == 1 else text.encode("utf-16le"))

        ptr_count = len(enc_args) + 1
        size = ptr_count * ptr_size + sum(len(arg) for arg in enc_args)
        argv_ptr = self.mem_map(size, tag="emu.service_main_argv", base=0x41420000)

        str_ptr = argv_ptr + (ptr_count * ptr_size)
        for i, enc_arg in enumerate(enc_args):
            self.write_ptr(argv_ptr + (i * ptr_size), str_ptr)
            self.mem_write(str_ptr, enc_arg)
            str_ptr += len(enc_arg)

        self.write_ptr(argv_ptr + (len(enc_args) * ptr_size), 0)
        return len(enc_args), argv_ptr

    def export_has_args(self, module: RuntimeModule, exp: ExportEntry) -> bool:
        """Test whether an export run gets arguments of its own: a ServiceMain, or ``this`` for an x86 member."""
        if not exp.name:
            return False
        if exp.name.startswith("ServiceMain"):
            return True
        return module.arch == _arch.ARCH_X86 and bool(winemu.THISCALL_MEMBER.match(exp.name))

    def get_service_main_char_width(self, module, export_name):
        if export_name.endswith("A"):
            return 1
        if export_name.endswith("W"):
            return 2
        return 2

    def get_session_manager(self) -> SessionManager:
        """Get the session manager, which holds the sessions, desktops and windows."""
        return self.sessman

    def add_vectored_exception_handler(self, first, handler):
        """Add a vectored exception handler. If ``first`` is true, the handler goes before the others."""
        handlers = self.get_veh_handlers()
        if handler in handlers:
            return
        if first:
            handlers.insert(0, handler)
        else:
            handlers.append(handler)

    def remove_vectored_exception_handler(self, handler):
        """Remove a vectored exception handler."""
        handlers = self.get_veh_handlers()
        if handler in handlers:
            handlers.remove(handler)

    def init_processes(self, processes):
        """
        Add the processes of the config to the process list.

        Skip the entry with ``is_main_exe``: the main process is the container process or the process of the input EXE.
        """
        for proc in processes:
            if proc.is_main_exe:
                continue
            # The fixed PEB address is for the main process, which the emulator creates later
            p = objman.Process(
                self,
                name=proc.name,
                path=proc.path,
                base=proc.base_addr,
                cmdline=proc.command_line or "",
                session=proc.session or 0,
                fixed_peb=False,
            )
            self.add_object(p)
            if proc.pid is not None:
                p.pid = proc.pid

            self.processes.append(p)

    def load_module(self, pe: winemu._PeParser, path=None, data=None, filename=None) -> RuntimeModule:
        """Load the input image. ``pe`` is the PE that the caller parsed from ``path`` or ``data``."""
        self._init_name(path, data, filename=filename)

        if not data:
            assert path is not None
            with open(path, "rb") as f:
                data = f.read()

        emu_path = self._make_emu_path(path, data)
        self.fileman.add_existing_file(emu_path, data)

        self._set_input_metadata(pe)

        image = PeLoader(path=path, data=data).make_image(pe)
        image.name = self.mod_name
        image.emu_path = emu_path

        rtmod = self.load_image(image, is_input=True)
        self.set_func_args(self.get_stack_ptr(), self.return_hook, conv=_arch.CALL_CONV_STDCALL)

        if self.input is not None:
            self.input["image_base"] = rtmod.base

        return rtmod

    def _make_emu_path(self, path, data):
        cd = self.get_cd()
        if not cd.endswith("\\"):
            cd += "\\"
        return cd + os.path.basename(self.file_name)

    def prepare_module_for_emulation(self, module, entry_point=None):
        if not module:
            self.stop()
            raise Win32EmuError("Module not found")

        startup = []
        # TLS callbacks run before the entry point of the module.
        tls = module.get_tls_callbacks()
        for i, cb_addr in enumerate(tls):
            base = module.base
            if base < cb_addr < base + module.image_size:
                run = Run()
                run.start_addr = cb_addr
                run.type = RunType.TLS_CALLBACK
                run.name = str(i)
                run.args = [base, DLL_PROCESS_ATTACH, 0]
                self.add_run(run)
                startup.append(run)

        if entry_point is not None:
            ep = module.base + entry_point
        else:
            ep = module.get_ep()

        run = Run()
        run.start_addr = ep

        if not module.is_exe():
            run.args = [module.base, DLL_PROCESS_ATTACH, 0]
            run.type = RunType.DLL_ENTRY
            run.name = "DLL_PROCESS_ATTACH"
        else:
            run.type = RunType.MODULE_ENTRY
            run.args = [self.mem_map(8, tag=f"emu.module_arg_{i}") for i in range(4)]

        if entry_point is not None or module.is_exe() or ep != module.base:
            self.add_run(run)
            startup.append(run)

        if self.config.runs.exports:
            aliases = get_export_aliases(module.get_exports())
            if aliases:
                args = [self.mem_map(8, tag="emu.export_arg_%d" % (i), base=0x41420000) for i in range(4)]  # noqa
                this = None
                for exports in aliases:
                    # Run the alias that gets its own arguments, if one does.
                    exp = next((e for e in exports if self.export_has_args(module, e)), exports[0])
                    run = Run()
                    run.type = RunType.EXPORT
                    run.name = exp.name or f"#{exp.ordinal}"
                    run.start_addr = exp.address
                    if exp.name and exp.name.startswith("ServiceMain"):
                        char_width = self.get_service_main_char_width(module, exp.name)
                        argc, argv = self.build_service_main_args("IPRIP", char_width=char_width)
                        run.args = [argc, argv]
                    else:
                        # Each export gets the same placeholder arguments.
                        run.args = args
                    if module.arch == _arch.ARCH_X86 and exp.name and winemu.THISCALL_MEMBER.match(exp.name):
                        if this is None:
                            this = self.mem_map(8, tag="emu.export_this", base=0x41420000)
                        run.registers = {_arch.X86_REG_ECX: this}
                    # The export runs come after the DllMain run in the queue, because an export can depend
                    # on the state that DllMain sets up.
                    self.add_run(run)

        return startup

    @execution_scope
    def run_module(self, module, *, entry_point=None) -> None:
        """
        Add the runs of a loaded module to the run queue, and run the queue.

        With ``runs.exports``, the runs include the exports of the module. With ``runs.children``, the child
        processes that the module creates run after the module.

        Args:
            module: Module to emulate.
            entry_point: RVA to start emulation at instead of the module entry point.
        """
        startup = self.prepare_module_for_emulation(module, entry_point=entry_point)

        # The main module gets a new process if there is no container process.
        if self.curr_process is None:
            cmdline = self.get_main_command_line(module.emu_path)
            p = objman.Process(self, path=module.emu_path, base=module.base, pe=module, cmdline=cmdline)
            self.processes.append(p)
            self.curr_process = p
            self.init_crt_command_line()
            self.get_object_manager("process registration").add_object(p)
            mm = self.get_address_map(module.base)
            if mm:
                mm.process = self.curr_process
        if self.input is not None:
            self.input["pid"] = self.curr_process.pid

        t = objman.Thread(self, stack_base=self.stack_base, stack_commit=module.stack_commit)
        t.process = self.curr_process

        self.get_object_manager("thread registration").add_object(t)
        if self.curr_process is not None:
            self.curr_process.threads.append(t)
        self.curr_thread = t

        for run in startup:
            run.thread = t

        peb = self.alloc_peb(self.curr_process)

        self.init_teb(t, peb)

        self.start()

        if not self.config.runs.children or len(self.child_processes) == 0:
            return

        budget = self._execution_budget
        assert budget is not None
        not_run = 0
        finished = self.curr_process
        while self.child_processes and not budget.exhausted:
            child = self.child_processes.pop(0)
            # The load of a child counts against limits.total_time. Each load maps and
            # protects memory, and this gets slow when many children ran before.
            started = time.monotonic()
            try:
                if not child.pe_data:
                    self._skip_child_process(child, "no PE image in the emulated file system")
                    continue

                # All processes share one address space. The process that ran
                # before gives up its image, PEB and heap, so that the child loads
                # at its preferred base and gets its own PEB and heap. It also
                # closes its handles, so a named object that only it had open,
                # such as a mutex, is gone when the child looks for it.
                if finished is not None:
                    self._free_process_memory(finished)
                    finished.handles.close_all()
                    finished = None

                self.curr_process = child
                self.curr_thread = child.threads[0]
                self.init_crt_command_line()

                try:
                    image = PeLoader(data=child.pe_data).make_image()
                    image.name = os.path.splitext(ntpath.basename(child.path))[0]
                    image.emu_path = child.path
                    child.pe = self.load_image(image)
                except (WindowsEmuError, ValueError, pefile.PEFormatError) as error:
                    self._skip_child_process(child, str(error))
                    continue

                child.base = child.pe.base
                self.curr_thread.stack_base = self.stack_base
                self.curr_thread.stack_commit = child.pe.stack_commit
                self.alloc_peb(child)
                self.init_peb([m for m in self.get_peb_modules() if m.is_dll()], proc=child)
                for run in self.prepare_module_for_emulation(child.pe):
                    run.thread = self.curr_thread
            finally:
                exhausted = budget.add(time.monotonic() - started)

            if exhausted:
                # The load used up the time, so the queued runs of this child do not start.
                self._cancel_execution_runs()
                not_run = 1
                break
            self.get_object_manager("thread registration").add_object(self.curr_thread)
            self.start()
            finished = child

        not_run += len(self.child_processes)
        if not_run and self.profiler:
            noun = "process" if not_run == 1 else "processes"
            self.profiler.record_error_event(
                ErrorInfo(type=ErrorType.TOTAL_TIME_LIMIT, context_summary=f"{not_run} child {noun} did not run")
            )

    def _skip_child_process(self, child, reason):
        """Log a warning and add a child_process_skipped error for a child process that does not run."""
        logger.warning("skipping child process %s: %s", child.path, reason)
        if self.profiler:
            self.profiler.record_error_event(
                ErrorInfo(
                    type=ErrorType.CHILD_PROCESS_SKIPPED, pid=child.pid, context_summary=f"{child.path}: {reason}"
                )
            )

    def _free_process_memory(self, process):
        """
        Unmap the image, PEB, loader list and heap blocks of a process that finished.

        Memory that API handlers keep a pointer to stays mapped.
        """
        if process.pe in self.modules:
            self.module_loader.discard_module(process.pe)
        addresses = [process.peb.address, process.peb.object.ProcessParameters]
        if process.is_peb_active:
            addresses += [process.peb_ldr_data.address] + [entry.address for entry in process.ldr_entries]
        addresses += [m.base for m in self.maps if m.process is process and (m.tag or "").startswith("api.heap")]
        process.is_peb_active = False
        process.remove_all_modules_from_peb()
        for address in addresses:
            self.mem_free(address)

    def _init_name(self, path, data=None, filename=None):
        if filename:
            self.file_name = ntpath.basename(filename)
            self.mod_name = os.path.splitext(self.file_name)[0]
        elif not data:
            self.file_name = os.path.basename(path)
            self.mod_name = os.path.splitext(self.file_name)[0]
        else:
            self.mod_name = hashlib.sha256(data).hexdigest()
            self.file_name = f"{self.mod_name}.exe"

    def load_shellcode(self, path, arch, data=None, filename=None) -> int:
        self._init_name(path, data, filename=filename)
        if arch == "x86":
            arch = _arch.ARCH_X86
        elif arch in ("x64", "amd64"):
            arch = _arch.ARCH_AMD64

        if data is None:
            with open(path, "rb") as f:
                data = f.read()

        sc_hash = hashlib.sha256(data).hexdigest()

        loader = ShellcodeLoader(data=data, arch=arch)
        image = loader.make_image()
        image.name = self.mod_name if filename else str(sc_hash)
        rtmod = self.load_image(image, is_input=True)
        sc_addr = rtmod.base

        if self.profiler:
            self.input = {
                "path": path,
                "sha256": sc_hash,
                "size": len(data),
                "arch": REPORT_ARCHES.get(arch),
                "file_type": FileType.SHELLCODE,
                "image_base": sc_addr,
                "emu_version": self.get_emu_version(),
                "os_run": self.get_osver_string(),
            }
            self.profiler.add_input_metadata(self.input)

        return sc_addr

    def run_shellcode(self, sc_addr, stack_commit=0x4000, offset=0) -> None:
        """
        Add a run for the loaded shellcode at ``sc_addr`` + ``offset``, and run the queue.

        Raises:
            Win32EmuError: if no loaded module starts at ``sc_addr``.
        """
        target = None
        for mod in self.modules:
            if isinstance(mod, RuntimeModule) and mod.base == sc_addr:
                target = sc_addr
                break

        if not target:
            raise Win32EmuError("Invalid shellcode address")

        effective_stack = self.config.runs.stack_size or stack_commit
        self.stack_base, stack_addr = self.alloc_stack(effective_stack)
        self.set_func_args(stack_addr, self.return_hook, 0x7000, conv=_arch.CALL_CONV_STDCALL)

        run = Run()
        run.type = RunType.SHELLCODE
        run.start_addr = sc_addr + offset
        run.instr_cnt = 0
        args = [self.mem_map(1024, tag=f"emu.shellcode_arg_{i}", base=0x41420000 + i) for i in range(4)]
        run.args = args

        self.reg_write(_arch.X86_REG_ECX, 1024)

        self.add_run(run)

        # The shellcode gets a new process if there is no container process.
        if self.curr_process is None:
            p = objman.Process(self, cmdline=self.get_main_command_line(""))
            self.processes.append(p)
            self.curr_process = p
            self.init_crt_command_line()
        if self.input is not None:
            self.input["pid"] = self.curr_process.pid

        mm = self.get_address_map(sc_addr)
        if mm:
            mm.process = self.curr_process

        t = objman.Thread(self, stack_base=self.stack_base, stack_commit=stack_commit)
        self.get_object_manager("thread registration").add_object(t)
        self.curr_process.threads.append(t)

        self.curr_thread = t

        peb = self.alloc_peb(self.curr_process)

        self.init_teb(t, peb)

        self.start()

    def alloc_peb(self, proc):
        """
        Set up the PEB of a process and return it.

        Map the loader data, fill in the version fields and add the modules to the loader lists.
        """
        if proc.is_peb_active:
            return proc.peb
        size = proc.peb_ldr_data.sizeof()
        res, size = self.get_valid_ranges(size)
        self.mem_reserve(size, base=res, tag="emu.struct.PEB_LDR_DATA")
        proc.set_peb_ldr_address(res)

        peb = proc.peb
        proc.is_peb_active = True
        peb.object.ImageBaseAddress = proc.base
        peb.object.OSMajorVersion = self.config.system.os_ver.major or 0
        peb.object.OSMinorVersion = self.config.system.os_ver.minor or 0
        peb.object.OSBuildNumber = self.config.system.os_ver.build or 0
        peb.object.OSPlatformId = windefs.VER_PLATFORM_WIN32_NT
        peb.object.NumberOfProcessors = PROCESSOR_COUNT
        peb.write_back()

        self.mem_map_reserve(proc.peb_ldr_data.address)
        main = proc.pe or next(
            (module for module in self.modules if module.base == proc.base and module.is_exe()), None
        )
        if main is not None and main.visible_in_peb:
            proc.add_module_to_peb(main)
        proc.initializing_peb = True
        try:
            self._ensure_core_dlls_loaded()
            self.init_peb(self._ordered_peb_modules(proc, include_defaults=True), proc=proc)
        finally:
            proc.initializing_peb = False

        return peb

    def _ordered_peb_modules(self, proc=None, *, include_defaults=False):
        CORE_ORDER = {"ntdll": 0, "kernel32": 1, "kernelbase": 2}
        mods = self.get_peb_modules()
        proc = proc or self.get_current_process()
        attached = set(proc.peb_modules) if proc is not None else set()
        exe_mods = []
        core_mods = []
        other_mods = []
        for m in mods:
            if m.is_driver():
                continue
            if m.is_exe():
                if proc is not None and (m is proc.pe or m.base == proc.base):
                    exe_mods.append(m)
                continue
            if m.base not in attached and not (include_defaults and m.base in self.module_loader.shared_peb_modules):
                continue
            name = (m.name or "").lower()
            if not name:
                bn = m.get_base_name()
                name = os.path.splitext(bn)[0].lower() if bn else ""
            if name in CORE_ORDER:
                core_mods.append((CORE_ORDER[name], m))
            else:
                other_mods.append(m)
        core_mods.sort(key=lambda x: x[0])
        return exe_mods + [m for _, m in core_mods] + other_mods

    def get_run_return_address(self, run: Run) -> int:
        """
        Get the return address that the code of run returns to. A return to it ends the run.

        On Windows, BaseThreadInitThunk of kernel32 calls the entry point of an EXE and the start routine of a
        thread. So these runs return to a jump in kernel32 that goes to the return hook. A search down from the
        return address finds the headers of kernel32. The other runs return to the return hook.
        """
        if run.type not in (RunType.MODULE_ENTRY, RunType.THREAD):
            return self.return_hook
        if self.thread_return_addr is None:
            kernel32 = self.get_mod_by_name("kernel32")
            if kernel32 is None:
                return self.return_hook
            try:
                self.thread_return_addr = self.api_registry.add_jump(kernel32, self.return_hook)
            except WindowsEmuError as e:
                logger.debug("thread start routines return to the return hook: %s", e)
                return self.return_hook
        return self.thread_return_addr

    def _ensure_core_dlls_loaded(self):
        CORE_DLLS = ["ntdll", "kernel32", "kernelbase"]
        for dll in CORE_DLLS:
            if not self.get_mod_by_name(dll):
                self.load_module_by_name(dll)
            self.module_loader.shared_peb_modules.add(self.get_mod_by_name(dll).base)

    def set_unhandled_exception_handler(self, handler_addr):
        """Set the unhandled exception filter of the current process."""
        self._get_process_state().unhandled_exception_filter = handler_addr

    def init_machine_structures(self):
        self.om = objman.ObjectManager(emu=self)

        arch = self.get_arch()
        self._setup_gdt(arch)
        self.setup_user_shared_data()

        if arch == _arch.ARCH_X86:
            self.peb_addr = self.fs_addr + 0x30
        elif arch == _arch.ARCH_AMD64:
            self.peb_addr = self.gs_addr + 0x60

        for sl in self.config.system.symlinks:
            self.get_object_manager("symlink creation").add_symlink(sl.name, sl.target)

        self.init_sys_modules(self.config.modules.system)
        self.init_user_modules(self.config.modules.user)
        self.init_processes(self.config.processes)

    def init_sys_modules(self, modules_config):
        """Load the system modules of the config, hide them from the PEB and create their devices."""
        rtmods = super().init_sys_modules(modules_config)
        for mod in rtmods:
            mod.visible_in_peb = False

        for modconf in modules_config:
            drv = modconf.driver
            if drv:
                for dev in drv.devices:
                    name = dev.name or ""
                    do = self.new_object(objman.Device)
                    do.name = name

        return rtmods

    def load_container(self):
        """
        Load the container image and make its process the current process.

        A DLL or shellcode input runs in this process. Call this method after ``init_machine`` and before the
        input image loads.

        The container image is the image of the entry in ``processes`` of the config that
        has ``is_main_exe`` set. If the config has no such entry, do nothing.

        Raises:
            WindowsEmuError: if the machine is not initialized, or the container is already loaded.
            OutOfMemoryError: if, on x86, the container image does not fit below the TEB.
            ConfigError: if ``argv`` and the ``command_line`` of the entry are both set.
        """
        if not self.is_machine_ready:
            raise WindowsEmuError("the machine is not initialized: call init_machine before load_container")
        if self.container_image is not None:
            raise WindowsEmuError("the container is already loaded")
        entry = next((p for p in self.config.processes if p.is_main_exe), None)
        if entry is None:
            return None
        if self.argv and entry.command_line is not None:
            raise ConfigError("argv conflicts with the command_line of the is_main_exe process: set only one")

        # Load the container image in the machine range, so that the input image can use its preferred base.
        with self.allocations_from(winemu.MACHINE_BASE):
            entry_at_machine_base = entry.model_copy(update={"base_addr": winemu.MACHINE_BASE})
            self.container_image = self.init_user_modules([entry_at_machine_base])[0]
        process = objman.Process(
            self,
            name=entry.name or "",
            path=entry.path or "",
            base=self.container_image.base,
            cmdline=self.get_main_command_line(entry.path, entry.command_line),
            session=entry.session or 0,
        )
        self.processes.append(process)
        self.curr_process = process
        self.init_crt_command_line()
        return process

    def exit_process(self):
        """
        End the current run, because the guest ended its process.

        The other runs of the process still run, and they can use the handles of the process. So with runs.children,
        run_module closes the handles after the last run, before the next child process starts.
        """
        self.end_run()

    def _hook_mem_unmapped(self, emu, access, address, size, value):
        _access = self.emu_eng.mem_access.get(access)

        if _access == common.INVALID_MEM_READ:
            p = self.get_current_process()
            pld = p.peb_ldr_data
            if address > pld.address and address < (pld.address + pld.sizeof()):
                self.mem_map_reserve(pld.address)
                self.init_peb(self._ordered_peb_modules())
                return True
        return super()._hook_mem_unmapped(emu, access, address, size, value)

    def set_hooks(self):
        """Add the hooks of the user mode emulator, then the tracing, coverage and debug hooks."""
        super().set_hooks()

        if not self.has_builtin_hooks:
            self.add_mem_invalid_hook(cb=self._hook_mem_unmapped)
            self.add_interrupt_hook(cb=self._hook_interrupt)
            self.add_invalid_instruction_hook(cb=self._hook_invalid_instruction)
            if self.config.exceptions.dispatch:
                # IN and OUT are privileged in user mode, so Windows raises an exception.
                self.add_instruction_hook(cb=self._hook_in_instruction, insn=UC_X86_INS_IN)
                self.add_instruction_hook(cb=self._hook_out_instruction, insn=UC_X86_INS_OUT)
            self.has_builtin_hooks = True

        self.set_mem_tracing_hooks()
        self.set_coverage_hooks()
        self.set_debug_hooks()

    def on_emu_complete(self):
        """Find the decoded strings if the config asks for them, then stop the emulation."""
        if not self.is_emu_complete:
            self.is_emu_complete = True
            if self.config.memory.strings and self.profiler:
                dec_ansi, dec_unicode = self.get_mem_strings()
                static_ansi = set(self.profiler.strings["ansi"])
                static_unicode = set(self.profiler.strings["unicode"])
                dec_ansi = list(dict.fromkeys(s for _, s in dec_ansi if s not in static_ansi))
                dec_unicode = list(dict.fromkeys(s for _, s in dec_unicode if s not in static_unicode))
                self.profiler.decoded_strings["ansi"] = dec_ansi
                self.profiler.decoded_strings["unicode"] = dec_unicode
        # Stop the engine and the run clock. WindowsEmulator.stop also ends the run.
        BinaryEmulator.stop(self)

    def on_run_complete(self):
        """Record the result of the run: the return value, the exit code of the thread, and the memory layout."""
        run = self.curr_run
        if run is not None:
            run.return_value = self.get_return_val()
            thread = run.thread
            if thread and thread.exit_code is None:
                thread.exit_code = run.return_value & 0xFFFFFFFF
            if self.profiler:
                self.profiler.record_dropped_files_event(run, self.get_dropped_files())
                self._capture_memory_layout(run)

    def _is_guest_memory(self, mm: MemMap) -> bool:
        """
        Get whether the guest owns the data of a memory map, so that the report keeps its contents.

        The guest owns its allocations and heaps (``api.*`` tags), the regions with no tag that API
        handlers allocate for it, its static TLS data (``emu.tls.*`` tags) and the images of the modules
        that load from a file, such as the input. The emulator owns the stub images of the system modules,
        its other structures and the stacks.
        """
        if not mm.tag or mm.tag.startswith(("api.", "emu.tls.")):
            return True
        module = self._get_image_module(mm)
        return module is not None and module._image.source != "synthetic"

    def _split_by_page_perms(self, parts):
        """Split report regions where page permissions differ."""
        native_to_perms = {n: p for p, n in self.emu_eng.perms.items()}
        regions = list(self.get_mem_regions())
        for part in parts:
            pages = {}
            for page in range(part.base, part.base + part.size, self.page_size):
                for start, end, native in regions:
                    if start <= page <= end:
                        pages[page - part.base] = self.guard_pages.get(page, native_to_perms[native])
                        break
            runs = get_page_protection_runs(pages, self.page_size)
            if len(runs) <= 1:
                yield dataclasses.replace(part, perms=runs[0].perms) if runs else part
                continue
            for run in runs:
                size = min(run.size, part.size - run.offset)
                yield dataclasses.replace(part, base=part.base + run.offset, size=size, perms=run.perms)

    def _capture_memory_layout(self, run: Run) -> None:
        """Record the memory layout and the loaded modules in the report of the run."""
        capture_dumps = self.config.memory.final_contents and self.profiler is not None
        keep_freed = self.config.memory.freed_regions

        for mm in self.get_mem_maps():
            if mm.free and not keep_freed:
                continue
            data = None
            if capture_dumps and self._is_guest_memory(mm):
                try:
                    data = self.mem_read(mm.base, mm.size)
                except Exception:
                    data = None
            for part in self._split_by_page_perms(self.get_region_parts(mm)):
                region: dict[str, Any] = {
                    "base": part.base,
                    "size": part.size,
                    "permissions": get_prot_string(part.perms),
                    "tag": part.tag,
                    "module": part.module,
                    "section": part.section,
                }
                if keep_freed:
                    region["freed"] = mm.free
                if data is not None and self.profiler is not None:
                    offset = part.base - mm.base
                    region["data_ref"] = self.profiler.artifact_store.put_bytes(data[offset : offset + part.size])
                run.memory_regions.append(region)

        for m in self.modules:
            if m.image_size == 0:
                continue
            run.loaded_modules.append(
                {
                    "name": m.get_base_name() or m.name,
                    "path": m.emu_path,
                    "base": m.base,
                    "size": m.image_size,
                }
            )
