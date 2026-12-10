"""
Exception dispatch code that x64 (seh64.py) and x86 (seh32.py) share.

This module has the exception records, the vectored handlers that run before frame-based handlers,
the report of each exception, and the entry points for CPU exceptions and RaiseException. The entry
points get the dispatcher of the architecture as an argument.

The dispatch functions are generator handlers (see guest_callbacks.py).
"""

from __future__ import annotations

import ctypes as ct
import struct
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import speakeasy.winenv.arch as _arch
import speakeasy.winenv.defs.windows.windows as windefs
from speakeasy.profiler import GuestCallbackFrame
from speakeasy.report import ErrorType
from speakeasy.windows import guest_callbacks, thread_context
from speakeasy.windows.cpu_exceptions import (
    ACCESS_CODES,
    INT_DIVIDE_ERROR,
    STATUS_GUARD_PAGE_VIOLATION,
    CpuException,
)
from speakeasy.windows.guest_callbacks import GeneratorHandler, GuestCall, Resume
from speakeasy.winenv.defs.nt import ddk

if TYPE_CHECKING:
    from speakeasy.windows.winemu import WindowsEmulator

EXCEPTION_NONCONTINUABLE = 0x01
EXCEPTION_UNWINDING = 0x02
EXCEPTION_EXIT_UNWIND = 0x04
EXCEPTION_TARGET_UNWIND = 0x20
UNWINDING = EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND

STATUS_UNWIND = 0xC0000027
STATUS_NONCONTINUABLE_EXCEPTION = 0xC0000025

TRAP_FLAG = 0x100

# Exceptions whose parameters are the access type and the address
MEMORY_FAULTS = (ddk.STATUS_ACCESS_VIOLATION, STATUS_GUARD_PAGE_VIOLATION)

# Maximum steps of a walk over frames, registrations or scopes, because a corrupt chain can loop
MAX_FRAMES = 4096

ACCESS_TYPES = {code: name for name, code in ACCESS_CODES.items()}

Dispatcher = Callable[..., GeneratorHandler]


class UnhandledException(guest_callbacks.CallbackError):
    def __init__(self, code: int, address: int, information=(), pc: int | None = None):
        pc = address if pc is None else pc
        if code == ddk.STATUS_ACCESS_VIOLATION and len(information) >= 2 and information[0] in ACCESS_TYPES:
            # Use the error of the fault, the same as when no handler gets the exception
            access_type = ACCESS_TYPES[information[0]]
            super().__init__(ErrorType(f"invalid_{access_type}"), information[1], access_type, pc=pc)
        elif code == ddk.STATUS_INTEGER_DIVIDE_BY_ZERO:
            super().__init__(ErrorType.UNHANDLED_INTERRUPT, address, pc=pc, interrupt_num=INT_DIVIDE_ERROR)
        else:
            super().__init__(ErrorType.UNHANDLED_EXCEPTION, address, pc=pc)
        self.code: int = code


def as_long(value: int) -> int:
    """A guest return value as a 32-bit LONG, e.g. an exception filter's verdict."""
    return ct.c_int32(value).value


def exception_record(emu, code: int, flags: int, address: int, params=()):
    mask = (1 << 8 * emu.get_ptr_size()) - 1
    params = [param & mask for param in params][: windefs.EXCEPTION_MAXIMUM_PARAMETERS]
    record: Any = windefs.EXCEPTION_RECORD(emu.get_ptr_size())
    record.ExceptionCode = code
    record.ExceptionFlags = flags
    record.ExceptionAddress = address
    record.NumberParameters = len(params)
    record.ExceptionInformation[: len(params)] = params
    return record


def read_record(emu, address: int):
    return emu.mem_cast(windefs.EXCEPTION_RECORD(emu.get_ptr_size()), address)


def read_context(emu, address: int):
    context = windefs.CONTEXT64(8) if emu.get_ptr_size() == 8 else windefs.CONTEXT(4)
    return emu.mem_cast(context, address)


def resume_at(emu, ctx) -> Resume:
    """Continue the guest at ctx once the exception is handled."""
    emu.note_seh_resume(thread_context.instruction_pointer(ctx))
    return Resume(ctx)


class Dispatch:
    """An exception being dispatched: its record and context, in guest memory."""

    code: int
    flags: int
    address: int
    information: list[int]

    def __init__(self, emu: WindowsEmulator, record: int, context: int):
        self.emu: WindowsEmulator = emu
        self.record: int = record
        self.context: int = context
        fields = read_record(emu, record)
        self.code = fields.ExceptionCode
        self.flags = fields.ExceptionFlags
        self.address = fields.ExceptionAddress
        self.information = list(fields.ExceptionInformation)
        # An exception that the code of an API raises has the pc of the API call, the same as the api event.
        frame = emu.active_api_frame
        self.pc: int | None = self.address if frame is None else frame.call_pc
        pack = "<QQ" if emu.get_ptr_size() == 8 else "<II"
        self.pointers: int = guest_callbacks.alloca(emu, struct.pack(pack, record, context))
        self.reported: bool = False

    def offer(self, handler: int) -> None:
        """Report the exception once, when the first handler receives it."""
        if self.reported:
            return
        faulting_address = self.information[1] if self.code in MEMORY_FAULTS else None
        registers = thread_context.register_state(read_context(self.emu, self.context))
        self.emu.record_exception(self.code, self.pc, handler, registers, faulting_address)
        self.reported = True

    def vectored(self) -> GeneratorHandler:
        """Offer the exception to the vectored handlers; return whether one continues execution."""
        for handler in list(self.emu.get_veh_handlers()):
            self.offer(handler)
            verdict = as_long((yield GuestCall(handler, (self.pointers,))))
            if verdict == windefs.EXCEPTION_CONTINUE_EXECUTION:
                return True
        return False

    def resume(self) -> Resume:
        """
        Continue at the context, which handlers can change.

        Raises:
            UnhandledException: if the exception is not continuable.
        """
        if self.flags & EXCEPTION_NONCONTINUABLE:
            raise UnhandledException(STATUS_NONCONTINUABLE_EXCEPTION, self.address, pc=self.pc)
        return resume_at(self.emu, read_context(self.emu, self.context))

    def unhandled(self) -> GeneratorHandler:
        """
        Offer an exception that no frame takes to the top-level filter.

        The sample sets the filter with SetUnhandledExceptionFilter. Windows calls the filter from the outermost frame
        of the thread. If the filter returns EXCEPTION_CONTINUE_EXECUTION, execution continues at the context.

        Raises:
            UnhandledException: if there is no filter, or the filter does not continue execution.
        """
        top_level_filter = self.emu.get_unhandled_exception_handler()
        if top_level_filter:
            self.offer(top_level_filter)
            verdict = as_long((yield GuestCall(top_level_filter, (self.pointers,))))
            if verdict == windefs.EXCEPTION_CONTINUE_EXECUTION:
                return self.resume()
        raise UnhandledException(self.code, self.address, self.information, pc=self.pc)


def dispatch_fault(
    emu, exception: CpuException, dispatch_exception: Dispatcher, error: guest_callbacks.CallbackError | None = None
) -> bool:
    """
    Dispatch a CPU exception as KiUserExceptionDispatcher does, on the stack of the faulting thread.

    Return ``False`` if the dispatch fails before it calls a guest handler, for example when the thread has no
    handlers. If the dispatch calls a handler and then no handler takes the exception, the run ends later with
    ``error``, or with an UnhandledException when ``error`` is ``None``.
    """
    ctx = emu.get_thread_context()
    thread_context.set_control(ctx, exception.pc, thread_context.stack_pointer(ctx))
    if exception.code == ddk.STATUS_SINGLE_STEP:
        ctx.EFlags &= ~TRAP_FLAG
    # Handlers run with the trap flag clear
    emu.reg_write(_arch.X86_REG_EFLAGS, emu.reg_read(_arch.X86_REG_EFLAGS) & ~TRAP_FLAG)

    def dispatch() -> GeneratorHandler:
        context = guest_callbacks.alloca(emu, ctx.get_bytes())
        guest_callbacks.current(emu).context = context  # an unwind through this frame continues at the fault
        record = exception_record(emu, exception.code, 0, exception.address, exception.params)
        try:
            return (yield from dispatch_exception(emu, guest_callbacks.alloca(emu, record.get_bytes()), context))
        except UnhandledException:
            if error is None:
                raise
            raise error from None

    guest_callbacks.drop_abandoned(emu, thread_context.stack_pointer(ctx))
    frame = GuestCallbackFrame(stack_pointer=thread_context.stack_pointer(ctx), return_address=0)
    try:
        guest_callbacks.start(emu, frame, dispatch())
    except guest_callbacks.CallbackError:
        emu.get_current_run().guest_callbacks.remove(frame)
        return False
    return True


def raise_exception(emu, code: int, flags: int, params, dispatch_exception: Dispatcher) -> GeneratorHandler:
    """
    RaiseException: dispatch an exception at the caller of the API.

    Windows ends the process when no handler takes the exception. The emulator returns 0 from
    RaiseException instead, so emulation continues. A non-continuable exception still ends the run.
    """
    try:
        return (yield from raise_in_caller(emu, code, flags, params, dispatch_exception))
    except UnhandledException:
        if flags & EXCEPTION_NONCONTINUABLE:
            raise
        return 0


def raise_in_caller(emu, code: int, flags: int, params, dispatch_exception: Dispatcher) -> GeneratorHandler:
    """Dispatch an exception at the caller of the API."""
    ctx = guest_callbacks.caller_context(emu)
    record = guest_callbacks.alloca(
        emu, exception_record(emu, code, flags, thread_context.instruction_pointer(ctx), params).get_bytes()
    )
    return (yield from dispatch_exception(emu, record, guest_callbacks.alloca(emu, ctx.get_bytes())))


def rtl_raise_exception(emu, record: int, dispatch_exception: Dispatcher) -> GeneratorHandler:
    """RtlRaiseException: set the address in the record of the caller to the caller, then dispatch the record."""
    ctx = guest_callbacks.caller_context(emu)
    offset = windefs.EXCEPTION_RECORD(emu.get_ptr_size()).get_cstruct().ExceptionAddress.offset
    emu.write_ptr(record + offset, thread_context.instruction_pointer(ctx))
    return (yield from dispatch_exception(emu, record, guest_callbacks.alloca(emu, ctx.get_bytes())))


def capture_context(emu, address: int) -> None:
    """RtlCaptureContext: write the context of the caller to address, with CONTEXT_FULL, and CONTEXT_SEGMENTS on x64."""
    context = guest_callbacks.caller_context(emu)
    if thread_context.is_amd64(context):
        context.ContextFlags = thread_context.CONTEXT_FULL_AMD64 | thread_context.CONTEXT_SEGMENTS
    else:
        context.ContextFlags = thread_context.CONTEXT_FULL_I386
    emu.mem_write(address, context.get_bytes())


def restore_context(emu, address: int) -> Resume:
    """RtlRestoreContext and NtContinue: continue at a context."""
    return resume_at(emu, read_context(emu, address))
