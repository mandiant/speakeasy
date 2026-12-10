"""The API registry: the export entries of the loaded modules, and the API tokens of the synthetic exports."""

from __future__ import annotations

import functools
import ntpath
from bisect import bisect_right, insort
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from speakeasy import common
from speakeasy.errors import WindowsEmuError
from speakeasy.windows.api_image import API_ENTRY_OFFSET, API_SLOT_SIZE, encode_api_stub, encode_jump
from speakeasy.windows.loaders import ExportEntry, RuntimeModule

if TYPE_CHECKING:
    from speakeasy.windows.winemu import WindowsEmulator


MODULE_EXTENSIONS = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl")


def module_name(value: str) -> str:
    # Strip only image extensions, so that a second call keeps a dotted name such as windows.storage.
    name = ntpath.basename(value).lower()
    root, extension = ntpath.splitext(name)
    return root if extension in MODULE_EXTENSIONS else name


def symbol_ref(value: str | int) -> str | int:
    if isinstance(value, str) and value.startswith("ordinal_") and value[8:].isdigit():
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


@dataclass(frozen=True, eq=False, slots=True)
class ExportIndex:
    """
    The exports of an image by RVA.

    The first export at an RVA gives the kind of the entry at that RVA. A name or an ordinal that two
    exports use selects the last export. ``stubs`` has the RVAs that get an API token in a synthetic
    module, in the order of their tokens.
    """

    exports: list[ExportEntry]
    first: dict[int, ExportEntry]
    first_names: dict[int, str]
    names: dict[str, int]
    ordinals: dict[int, int]
    rvas: list[int]
    stubs: list[int]
    stub_numbers: dict[int, int]
    data: list[int]

    @classmethod
    def from_exports(cls, exports: list[ExportEntry]) -> ExportIndex:
        first: dict[int, ExportEntry] = {}
        first_names: dict[int, str] = {}
        names: dict[str, int] = {}
        ordinals: dict[int, int] = {}
        stubs: list[int] = []
        data: list[int] = []
        for export in exports:
            rva = export.address
            if rva not in first:
                first[rva] = export
                if export.kind == "function" and not export.forwarder:
                    stubs.append(rva)
                elif export.kind == "data":
                    data.append(rva)
            name = export.name
            if name:
                first_names.setdefault(rva, name)
                names[name] = rva
            ordinals[export.ordinal] = rva
        return cls(
            exports,
            first,
            first_names,
            names,
            ordinals,
            sorted(first),
            stubs,
            {rva: number for number, rva in enumerate(stubs)},
            data,
        )


EXPORT_INDEX_CACHE_SIZE = 512
_export_indexes: OrderedDict[int, ExportIndex] = OrderedDict()


def get_export_index(exports: list[ExportEntry]) -> ExportIndex:
    """
    Get the index of a list of exports.

    The emulators share the export list of a cached synthetic image, so the index of that list is built once.
    The index keeps its list alive, so the identity of a cached list does not change.
    """
    index = _export_indexes.get(id(exports))
    if index is not None and index.exports is exports:
        _export_indexes.move_to_end(id(exports))
        return index
    index = _export_indexes[id(exports)] = ExportIndex.from_exports(exports)
    if len(_export_indexes) > EXPORT_INDEX_CACHE_SIZE:
        _export_indexes.popitem(last=False)
    return index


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
def get_stub_patch(index: ExportIndex, arch: int, base: int, first_trap: int, stride: int) -> StubPatch:
    """Get the stubs of a synthetic module at ``base``, whose first API token is ``first_trap``."""
    codes = [encode_api_stub(arch, base + rva, first_trap + number * stride) for number, rva in enumerate(index.stubs)]
    start = min(index.stubs)
    size = max(rva + len(code) for rva, code in zip(index.stubs, codes)) - start
    span = bytearray(size)
    mask = bytearray(size)
    for rva, code in zip(index.stubs, codes):
        span[rva - start : rva - start + len(code)] = code
        mask[rva - start : rva - start + len(code)] = b"\xff" * len(code)
    keep = ~int.from_bytes(mask, "little") & ((1 << (8 * size)) - 1)
    return StubPatch(start, size, int.from_bytes(span, "little"), keep)


@dataclass(slots=True)
class _ModuleExports:
    module: RuntimeModule
    index: ExportIndex
    first_trap: int | None


class ApiRegistry:
    """
    The export entries of the loaded modules, and the API tokens of the synthetic exports.

    The registry makes the ``ApiEntry`` of an export when a caller first asks for it, because a run uses few of
    the thousands of exports of the synthetic modules.
    """

    TRAP_SIZE = 0x100000
    TRAP_STRIDE = 16

    def __init__(self, emu: WindowsEmulator):
        self.emu: WindowsEmulator = emu
        self.data_entries: list[ApiEntry] = []
        self.dynamic_offsets: dict[int, int] = {}
        self.trap_base: int | None = None
        self._modules: dict[int, _ModuleExports] = {}
        self._bases: list[int] = []
        self._by_base: list[_ModuleExports] = []
        self._first_traps: list[int] = []
        self._by_first_trap: list[_ModuleExports] = []
        self._entries: dict[int, ApiEntry] = {}
        self._dynamic_names: dict[int, dict[str | int, ApiEntry]] = {}
        self._dynamic_traps: dict[int, ApiEntry] = {}
        self._dynamic_addresses: list[int] = []
        # The block hook on each synthetic module that records the call site, by module.
        self._entry_hooks: dict[int, common.BlockHook] = {}
        self._trap_count: int = 0

    def _allocate_traps(self, count: int) -> int:
        """
        Allocate ``count`` consecutive API tokens. Return the first token.

        Raises:
            WindowsEmuError: if the token reservation has no address space or no free tokens.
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

    def unregister_module(self, module: RuntimeModule) -> None:
        """Remove the entries of a module that failed to load. The emulator never uses their tokens again."""
        record = self._modules.pop(id(module), None)
        if record is not None:
            position = self._by_base.index(record)
            del self._bases[position], self._by_base[position]
            if record.first_trap is not None:
                position = self._by_first_trap.index(record)
                del self._first_traps[position], self._by_first_trap[position]
        self._entries = {address: entry for address, entry in self._entries.items() if entry.module is not module}
        self._dynamic_traps = {trap: entry for trap, entry in self._dynamic_traps.items() if entry.module is not module}
        self._dynamic_addresses = sorted(address for address in self._dynamic_addresses if address in self._entries)
        self.data_entries = [entry for entry in self.data_entries if entry.module is not module]
        hook = self._entry_hooks.pop(id(module), None)
        if hook is not None:
            self.emu.remove_hook(hook)
        self._dynamic_names.pop(id(module), None)
        self.dynamic_offsets.pop(id(module), None)

    def overlaps_traps(self, address: int, size: int = 1) -> bool:
        return (
            self.trap_base is not None
            and address < self.trap_base + self.TRAP_SIZE
            and address + max(size, 1) > self.trap_base
        )

    def register_module(self, module: RuntimeModule) -> None:
        if id(module) in self._modules:
            return
        synthetic = module._image.source == "synthetic"
        if synthetic and self.emu.config.memory.accesses:
            self._entry_hooks[id(module)] = self.emu.add_block_hook(
                cb=self.emu._hook_block_api_entry, begin=module.base, end=module.base + module.image_size - 1
            )
        index = get_export_index(module._image.exports)
        first_trap = None
        if synthetic and index.stubs:
            first_trap = self._allocate_traps(len(index.stubs))
            self._write_stubs(module, index, first_trap)
        record = _ModuleExports(module, index, first_trap)
        self._modules[id(module)] = record
        position = bisect_right(self._bases, module.base)
        self._bases.insert(position, module.base)
        self._by_base.insert(position, record)
        if first_trap is not None:
            position = bisect_right(self._first_traps, first_trap)
            self._first_traps.insert(position, first_trap)
            self._by_first_trap.insert(position, record)
        self.data_entries.extend(self._get_entry(record, rva) for rva in index.data)

    def _write_stubs(self, module: RuntimeModule, index: ExportIndex, first_trap: int) -> None:
        """Write the stubs that jump to the API tokens of a module, with one write."""
        # Each write of the engine drops the translated code of its range.
        patch = get_stub_patch(index, module.arch, module.base, first_trap, self.TRAP_STRIDE)
        address = module.base + patch.offset
        self.emu.mem_write(address, patch.apply(self.emu.mem_read(address, patch.size)))

    def _get_entry(self, record: _ModuleExports, rva: int) -> ApiEntry:
        """Get the entry of the export at an RVA of a module. The RVA must be in the index of the module."""
        module = record.module
        address = module.base + rva
        entry = self._entries.get(address)
        if entry is None:
            index = record.index
            trap = None
            number = index.stub_numbers.get(rva)
            if record.first_trap is not None and number is not None:
                trap = record.first_trap + number * self.TRAP_STRIDE
            entry = ApiEntry(module, index.first[rva], address, index.first_names.get(rva), trap)
            self._entries[address] = entry
        return entry

    def _get_module_at(self, address: int) -> _ModuleExports | None:
        position = bisect_right(self._bases, address) - 1
        if position < 0:
            return None
        record = self._by_base[position]
        return record if address < record.module.base + record.module.image_size else None

    def get_entry(self, address: int) -> ApiEntry | None:
        """Get the entry of the export or the dynamic entry at an address."""
        entry = self._entries.get(address)
        if entry is not None:
            return entry
        record = self._get_module_at(address)
        if record is None or address - record.module.base not in record.index.first:
            return None
        return self._get_entry(record, address - record.module.base)

    def get_trap_entry(self, trap: int) -> ApiEntry | None:
        """Get the entry whose API token is ``trap``."""
        entry = self._dynamic_traps.get(trap)
        if entry is not None:
            return entry
        position = bisect_right(self._first_traps, trap) - 1
        if position < 0:
            return None
        record = self._by_first_trap[position]
        assert record.first_trap is not None
        number, remainder = divmod(trap - record.first_trap, self.TRAP_STRIDE)
        if remainder or number >= len(record.index.stubs):
            return None
        return self._get_entry(record, record.index.stubs[number])

    def get_entries(self) -> Iterator[ApiEntry]:
        """Get the entries of all exports and the dynamic entries."""
        for record in self._by_base:
            for rva in record.index.rvas:
                yield self._get_entry(record, rva)
        for address in self._dynamic_addresses:
            yield self._entries[address]

    def lookup(self, module: RuntimeModule, reference: str | int) -> ApiEntry | None:
        reference = symbol_ref(reference)
        record = self._modules.get(id(module))
        if record is not None:
            index = record.index
            rva = index.ordinals.get(reference) if isinstance(reference, int) else index.names.get(reference)
            if rva is not None:
                return self._get_entry(record, rva)
        return self._dynamic_names.get(id(module), {}).get(reference)

    def dynamic(self, module: RuntimeModule, reference: str | int) -> ApiEntry:
        existing = self.lookup(module, reference)
        if existing is not None:
            return existing
        if module._image.source != "synthetic":
            raise WindowsEmuError("cannot synthesize an export in a guest PE")
        reference = symbol_ref(reference)
        slot = self._get_free_slot(module)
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
        insort(self._dynamic_addresses, address)
        self._dynamic_traps[trap] = entry
        self._dynamic_names.setdefault(id(module), {})[reference] = entry
        self.dynamic_offsets[id(module)] += API_SLOT_SIZE
        return entry

    def add_jump(self, module: RuntimeModule, target: int) -> int:
        """
        Write a jump to target in the next free slot of the ``.dyn`` section of a synthetic module.

        The jump has no export entry. Return the address of the jump.

        Raises:
            WindowsEmuError: if the module is a guest PE, the section is full, or the guest changed the section.
        """
        if module._image.source != "synthetic":
            raise WindowsEmuError("cannot add code to a guest PE")
        slot = self._get_free_slot(module)
        self.emu.mem_write(slot, encode_jump(module.arch, slot, target).ljust(API_SLOT_SIZE, b"\xcc"))
        self.dynamic_offsets[id(module)] += API_SLOT_SIZE
        return slot

    def _get_free_slot(self, module: RuntimeModule) -> int:
        """
        Get the address of the next free slot of the ``.dyn`` section of a module.

        Raises:
            WindowsEmuError: if the section is full, or the guest changed the slot or its protection.
        """
        arena = next((s for s in module.sections if s.name == ".dyn"), None)
        offset = self.dynamic_offsets.setdefault(id(module), 0)
        if arena is None or offset + API_SLOT_SIZE > arena.virtual_size:
            raise WindowsEmuError(f"dynamic API arena exhausted for {module.name}")
        slot = module.base + arena.virtual_address + offset
        # Do not write over a guest patch, and do not restore a protection that the guest changed.
        perms = next(
            (p for start, end, p in self.emu.get_mem_regions() if start <= slot and slot + API_SLOT_SIZE <= end + 1), 0
        )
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
        # A name for an address inside a slot is only for display. Dispatch uses only the token.
        start = None
        record = self._get_module_at(address)
        if record is not None:
            position = bisect_right(record.index.rvas, address - record.module.base) - 1
            if position >= 0:
                start = record.module.base + record.index.rvas[position]
        position = bisect_right(self._dynamic_addresses, address) - 1
        if position >= 0 and (start is None or self._dynamic_addresses[position] > start):
            start = self._dynamic_addresses[position]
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
