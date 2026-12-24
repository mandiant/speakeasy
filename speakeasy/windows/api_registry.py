"""
The API registry: the export entries of the loaded modules, and the traps of the synthetic exports.

A trap is a unique address in a reserved range that the emulator never maps. The stub of a synthetic export
jumps to its trap, and the fetch fault at the trap tells the emulator which API the guest called.
"""

from __future__ import annotations

import functools
import ntpath
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from speakeasy import common
from speakeasy.errors import WindowsEmuError
from speakeasy.windows.api_image import API_ENTRY_OFFSET, API_SLOT_SIZE, encode_api_stub, encode_jump
from speakeasy.windows.loaders import ExportEntry, ExportMap, RuntimeModule

if TYPE_CHECKING:
    from speakeasy.windows.winemu import WindowsEmulator


MODULE_EXTENSIONS = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl")


def module_name(value: str) -> str:
    # Strip only image extensions, so that a second call keeps a dotted name such as windows.storage.
    name = ntpath.basename(value).lower()
    root, extension = ntpath.splitext(name)
    return root if extension in MODULE_EXTENSIONS else name


def symbol_ref(value: str | int) -> str | int:
    if isinstance(value, str) and value.startswith("ordinal_") and value[8:].isdecimal():
        return int(value[8:])
    return value


@dataclass(slots=True)
class ApiEntry:
    module: RuntimeModule
    export: ExportEntry
    address: int
    first_name: str | None = None
    trap: int | None = None
    initialized: bool = False
    binding_module: str | None = None
    binding_name: str | None = None

    @property
    def name(self) -> str:
        return self.binding_name or self.first_name or f"ordinal_{self.export.ordinal}"

    @property
    def dll(self) -> str:
        return self.binding_module or self.module.name

    @property
    def symbol(self) -> str:
        return f"{self.dll}.{self.name}"


@dataclass(frozen=True, slots=True)
class StubPatch:
    """The stubs of a synthetic module as one span: the code, and a mask of the bytes that are not code."""

    offset: int
    size: int
    code: int
    keep: int

    def apply(self, data: bytes) -> bytes:
        merged = int.from_bytes(data, "little") & self.keep | self.code
        return merged.to_bytes(self.size, "little")


@functools.lru_cache(maxsize=128)
def get_stub_patch(exports: ExportMap, arch: int, base: int, first_trap: int, stride: int) -> StubPatch:
    """Get the stubs of a synthetic module at ``base``, whose first trap is ``first_trap``."""
    stubs = exports.stubs
    codes = [encode_api_stub(arch, base + rva, first_trap + number * stride) for number, rva in enumerate(stubs)]
    start = min(stubs)
    size = max(rva + len(code) for rva, code in zip(stubs, codes)) - start
    span = bytearray(size)
    mask = bytearray(size)
    for rva, code in zip(stubs, codes):
        span[rva - start : rva - start + len(code)] = code
        mask[rva - start : rva - start + len(code)] = b"\xff" * len(code)
    keep = ~int.from_bytes(mask, "little") & ((1 << (8 * size)) - 1)
    return StubPatch(start, size, int.from_bytes(span, "little"), keep)


@dataclass(eq=False, slots=True)
class _Module:
    """
    The registry state of one module.

    ``entry_hook`` is the block hook that records the call site of a synthetic module. ``dynamic`` has the
    dynamic entries by name or ordinal, and ``dynamic_addresses`` has their addresses in ascending order.
    ``dynamic_offset`` is the offset of the next free slot of the ``.dyn`` section.
    """

    module: RuntimeModule
    exports: ExportMap
    first_trap: int | None
    entry_hook: common.BlockHook | None = None
    dynamic: dict[str | int, ApiEntry] = field(default_factory=dict)
    dynamic_addresses: list[int] = field(default_factory=list)
    dynamic_offset: int = 0


class _ModulesByKey:
    """Module records in the order of an integer key, such as the base or the first trap."""

    def __init__(self) -> None:
        self._keys: list[int] = []
        self.records: list[_Module] = []

    def add(self, key: int, record: _Module) -> None:
        position = bisect_right(self._keys, key)
        self._keys.insert(position, key)
        self.records.insert(position, record)

    def remove(self, record: _Module) -> None:
        position = self.records.index(record)
        del self._keys[position], self.records[position]

    def find(self, key: int) -> _Module | None:
        """Get the record with the greatest key that is not greater than ``key``."""
        position = bisect_right(self._keys, key) - 1
        return self.records[position] if position >= 0 else None


class ApiRegistry:
    """
    The export entries of the loaded modules, and the traps of the synthetic exports.

    ``register_module`` keeps a record of each module. For a synthetic module, it allocates one trap for each
    stub of the export map, and writes all stubs with one write. The registry makes the ``ApiEntry`` of an
    export when a caller first asks for it by address, trap, name or ordinal, because a run uses few of the
    thousands of exports of the synthetic modules. ``dynamic`` adds an entry for a name that a synthetic module
    does not export. The entry is in a slot of the ``.dyn`` section of the module, and it has its own trap.
    """

    TRAP_SIZE = 0x100000
    TRAP_STRIDE = 16

    def __init__(self, emu: WindowsEmulator):
        self.emu: WindowsEmulator = emu
        self.data_entries: list[ApiEntry] = []
        self.trap_base: int | None = None
        self._trap_count: int = 0
        self._modules: dict[int, _Module] = {}
        self._by_base = _ModulesByKey()
        self._by_first_trap = _ModulesByKey()
        self._entries: dict[int, ApiEntry] = {}
        self._dynamic_traps: dict[int, ApiEntry] = {}

    def _allocate_traps(self, count: int) -> int:
        """
        Allocate ``count`` consecutive traps. Return the first trap.

        Raises:
            WindowsEmuError: if the trap range has no address space or no free traps.
        """
        if self.trap_base is None:
            base, size = self.emu.get_valid_ranges(self.TRAP_SIZE, addr=0xF0000000)
            if base + size > 0x100000000:
                raise WindowsEmuError("no address space available for API trap reservation")
            self.emu.mem_reserve(size, base=base, tag="emu.api_traps")
            self.trap_base = base
        offset = self._trap_count * self.TRAP_STRIDE
        if offset + count * self.TRAP_STRIDE > self.TRAP_SIZE:
            raise WindowsEmuError("API trap reservation exhausted")
        self._trap_count += count
        return self.trap_base + offset

    def register_module(self, module: RuntimeModule) -> None:
        if id(module) in self._modules:
            return
        exports = module._image.exports
        synthetic = module._image.source == "synthetic"
        first_trap = None
        if synthetic and exports.stubs:
            first_trap = self._allocate_traps(len(exports.stubs))
            self._write_stubs(module, exports, first_trap)
        record = _Module(module, exports, first_trap)
        if synthetic and self.emu.config.memory.accesses:
            record.entry_hook = self.emu.add_block_hook(
                cb=self.emu._hook_block_api_entry, begin=module.base, end=module.base + module.image_size - 1
            )
        self._modules[id(module)] = record
        self._by_base.add(module.base, record)
        if first_trap is not None:
            self._by_first_trap.add(first_trap, record)
        self.data_entries.extend(self._get_entry(record, rva) for rva in exports.data)

    def unregister_module(self, module: RuntimeModule) -> None:
        """Remove the entries of a module that failed to load. The emulator never uses their traps again."""
        record = self._modules.pop(id(module), None)
        if record is None:
            return
        self._by_base.remove(record)
        if record.first_trap is not None:
            self._by_first_trap.remove(record)
        if record.entry_hook is not None:
            self.emu.remove_hook(record.entry_hook)
        self._entries = {address: entry for address, entry in self._entries.items() if entry.module is not module}
        self._dynamic_traps = {trap: entry for trap, entry in self._dynamic_traps.items() if entry.module is not module}
        self.data_entries = [entry for entry in self.data_entries if entry.module is not module]

    def overlaps_traps(self, address: int, size: int = 1) -> bool:
        return (
            self.trap_base is not None
            and address < self.trap_base + self.TRAP_SIZE
            and address + max(size, 1) > self.trap_base
        )

    def _write_stubs(self, module: RuntimeModule, exports: ExportMap, first_trap: int) -> None:
        """Write the stubs that jump to the traps of a module, with one write."""
        # Each write of the engine drops the translated code of its range.
        patch = get_stub_patch(exports, module.arch, module.base, first_trap, self.TRAP_STRIDE)
        address = module.base + patch.offset
        self.emu.mem_write(address, patch.apply(self.emu.mem_read(address, patch.size)))

    def _get_entry(self, record: _Module, rva: int) -> ApiEntry:
        """Get the entry of the export at an RVA of a module. The RVA must be in the export map of the module."""
        module = record.module
        address = module.base + rva
        entry = self._entries.get(address)
        if entry is None:
            exports = record.exports
            trap = None
            number = exports.stub_numbers.get(rva)
            if record.first_trap is not None and number is not None:
                trap = record.first_trap + number * self.TRAP_STRIDE
            entry = ApiEntry(module, exports.first[rva], address, exports.first_names.get(rva), trap)
            self._entries[address] = entry
        return entry

    def _get_module_at(self, address: int) -> _Module | None:
        record = self._by_base.find(address)
        if record is None or address >= record.module.base + record.module.image_size:
            return None
        return record

    def get_entry(self, address: int) -> ApiEntry | None:
        """Get the entry of the export or the dynamic entry at an address."""
        entry = self._entries.get(address)
        if entry is not None:
            return entry
        record = self._get_module_at(address)
        if record is None or address - record.module.base not in record.exports.first:
            return None
        return self._get_entry(record, address - record.module.base)

    def get_trap_entry(self, trap: int) -> ApiEntry | None:
        """Get the entry whose trap is ``trap``."""
        entry = self._dynamic_traps.get(trap)
        if entry is not None:
            return entry
        record = self._by_first_trap.find(trap)
        if record is None:
            return None
        assert record.first_trap is not None
        number, remainder = divmod(trap - record.first_trap, self.TRAP_STRIDE)
        if remainder or number >= len(record.exports.stubs):
            return None
        return self._get_entry(record, record.exports.stubs[number])

    def get_entries(self) -> Iterator[ApiEntry]:
        """Get the entries of all exports and the dynamic entries."""
        for record in self._by_base.records:
            for rva in record.exports.rvas:
                yield self._get_entry(record, rva)
            yield from record.dynamic.values()

    def lookup(self, module: RuntimeModule, reference: str | int) -> ApiEntry | None:
        reference = symbol_ref(reference)
        record = self._modules.get(id(module))
        if record is None:
            return None
        exports = record.exports
        rva = exports.ordinals.get(reference) if isinstance(reference, int) else exports.names.get(reference)
        if rva is not None:
            return self._get_entry(record, rva)
        return record.dynamic.get(reference)

    def dynamic(self, module: RuntimeModule, reference: str | int) -> ApiEntry:
        """
        Get the entry of a name or an ordinal of a module, and add a dynamic entry if the module does not export it.

        Raises:
            WindowsEmuError: if the module is a guest PE or is not registered, the ``.dyn`` section is full, the
                guest changed the section, or no trap is free.
        """
        existing = self.lookup(module, reference)
        if existing is not None:
            return existing
        if module._image.source != "synthetic":
            raise WindowsEmuError("cannot synthesize an export in a guest PE")
        record = self._get_record(module)
        reference = symbol_ref(reference)
        slot = self._get_free_slot(record)
        address = slot + API_ENTRY_OFFSET
        export = ExportEntry(
            name=reference if isinstance(reference, str) else None,
            address=address - module.base,
            ordinal=reference if isinstance(reference, int) else 0,
            kind="function",
        )
        trap = self._allocate_traps(1)
        entry = ApiEntry(module, export, address, reference if isinstance(reference, str) else None, trap)
        stub = encode_api_stub(module.arch, address, trap).ljust(API_SLOT_SIZE - API_ENTRY_OFFSET, b"\xcc")
        self.emu.mem_write(slot, b"\x90" * API_ENTRY_OFFSET + stub)
        self._entries[address] = entry
        self._dynamic_traps[trap] = entry
        record.dynamic[reference] = entry
        record.dynamic_addresses.append(address)
        record.dynamic_offset += API_SLOT_SIZE
        return entry

    def add_jump(self, module: RuntimeModule, target: int) -> int:
        """
        Write a jump to target in the next free slot of the ``.dyn`` section of a synthetic module.

        The jump has no export entry. Return the address of the jump.

        Raises:
            WindowsEmuError: if the module is a guest PE or is not registered, the section is full, or the guest
                changed the section.
        """
        if module._image.source != "synthetic":
            raise WindowsEmuError("cannot add code to a guest PE")
        record = self._get_record(module)
        slot = self._get_free_slot(record)
        self.emu.mem_write(slot, encode_jump(module.arch, slot, target).ljust(API_SLOT_SIZE, b"\xcc"))
        record.dynamic_offset += API_SLOT_SIZE
        return slot

    def _get_record(self, module: RuntimeModule) -> _Module:
        """
        Get the record of a registered module.

        Raises:
            WindowsEmuError: if the module is not registered.
        """
        record = self._modules.get(id(module))
        if record is None:
            raise WindowsEmuError(f"module {module.name} is not registered")
        return record

    def _get_free_slot(self, record: _Module) -> int:
        """
        Get the address of the next free slot of the ``.dyn`` section of a module.

        Raises:
            WindowsEmuError: if the section is full, or the guest changed the slot or its protection.
        """
        module = record.module
        arena = next((s for s in module.sections if s.name == ".dyn"), None)
        offset = record.dynamic_offset
        if arena is None or offset + API_SLOT_SIZE > arena.virtual_size:
            raise WindowsEmuError(f"dynamic API arena exhausted for {module.name}")
        slot = module.base + arena.virtual_address + offset
        # Do not write over a guest patch, and do not restore a protection that the guest changed.
        region = self.emu.get_mem_region(slot)
        perms = region[2] if region and slot + API_SLOT_SIZE <= region[1] + 1 else 0
        if (
            not perms & self.emu.emu_eng.perms[common.PERM_MEM_EXEC]
            or self.emu.mem_read(slot, API_SLOT_SIZE) != b"\xcc" * API_SLOT_SIZE
        ):
            raise WindowsEmuError(f"dynamic API arena modified by guest for {module.name}")
        return slot

    def symbol(self, address: int) -> str | None:
        entry = self.get_entry(address)
        if entry is not None:
            return entry.symbol
        record = self._get_module_at(address)
        if record is None:
            return None
        # A name for an address inside a slot is only for display. Dispatch uses only the trap.
        start = None
        position = bisect_right(record.exports.rvas, address - record.module.base) - 1
        if position >= 0:
            start = record.module.base + record.exports.rvas[position]
        position = bisect_right(record.dynamic_addresses, address) - 1
        if position >= 0 and (start is None or record.dynamic_addresses[position] > start):
            start = record.dynamic_addresses[position]
        if start is None:
            return None
        nearest = self.get_entry(start)
        assert nearest is not None
        extent = (
            API_SLOT_SIZE - API_ENTRY_OFFSET if nearest.export.kind == "function" and nearest.trap is not None else 1
        )
        if start < address < start + extent:
            return f"{nearest.symbol}+0x{address - start:x}"
        return None
