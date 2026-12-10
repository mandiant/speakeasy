"""The API registry: the export entries of the loaded modules, and the API tokens of the synthetic exports."""

from __future__ import annotations

import ntpath
from bisect import bisect_right, insort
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
    first_name: str | None = None
    trap: int | None = None
    initialized: bool = False
    binding_module: str | None = None
    binding_name: str | None = None

    @property
    def address(self) -> int:
        return self.export.address

    @property
    def name(self) -> str:
        return self.binding_name or self.first_name or f"ordinal_{self.export.ordinal}"

    @property
    def dll(self) -> str:
        return self.binding_module or self.module.name

    @property
    def symbol(self) -> str:
        return f"{self.dll}.{self.name}"


class ApiRegistry:
    TRAP_SIZE = 0x100000
    TRAP_STRIDE = 16

    def __init__(self, emu: WindowsEmulator):
        self.emu: WindowsEmulator = emu
        self.entries: dict[int, ApiEntry] = {}
        self.traps: dict[int, ApiEntry] = {}
        self.names: dict[int, dict[str, ApiEntry]] = {}
        self.ordinals: dict[int, dict[int, ApiEntry]] = {}
        self.data_entries: list[ApiEntry] = []
        self.dynamic_offsets: dict[int, int] = {}
        # The block hook on each synthetic module that records the call site, by module.
        self._entry_hooks: dict[int, common.BlockHook] = {}
        self.trap_base: int | None = None
        self._addresses: list[int] = []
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
        addresses = [address for address, entry in self.entries.items() if entry.module is module]
        for address in addresses:
            entry = self.entries.pop(address)
            if entry.trap is not None:
                self.traps.pop(entry.trap, None)
        self._addresses = sorted(self.entries)
        self.data_entries = [entry for entry in self.data_entries if entry.module is not module]
        hook = self._entry_hooks.pop(id(module), None)
        if hook is not None:
            self.emu.remove_hook(hook)
        self.names.pop(id(module), None)
        self.ordinals.pop(id(module), None)
        self.dynamic_offsets.pop(id(module), None)

    def overlaps_traps(self, address: int, size: int = 1) -> bool:
        return (
            self.trap_base is not None
            and address < self.trap_base + self.TRAP_SIZE
            and address + max(size, 1) > self.trap_base
        )

    def register_module(self, module: RuntimeModule) -> None:
        by_name = self.names.setdefault(id(module), {})
        by_ordinal = self.ordinals.setdefault(id(module), {})
        synthetic = module._image.source == "synthetic"
        if synthetic and self.emu.config.memory.accesses and id(module) not in self._entry_hooks:
            self._entry_hooks[id(module)] = self.emu.add_block_hook(
                cb=self.emu._hook_block_api_entry, begin=module.base, end=module.base + module.image_size - 1
            )
        entries = self.entries
        stubs: list[ApiEntry] = []
        added: list[int] = []
        for export in module.get_exports():
            address = export.address
            if not address:
                continue
            entry = entries.get(address)
            if entry is None:
                entry = entries[address] = ApiEntry(module, export)
                added.append(address)
                if synthetic and export.kind == "function" and not export.forwarder:
                    stubs.append(entry)
                elif export.kind == "data":
                    self.data_entries.append(entry)
            name = export.name
            if name:
                if entry.first_name is None:
                    entry.first_name = name
                by_name[name] = entry
            by_ordinal[export.ordinal] = entry
        if added:
            self._addresses.extend(added)
            self._addresses.sort()
        if stubs:
            self._write_stubs(module.arch, stubs)

    def _write_stubs(self, arch: int, stubs: list[ApiEntry]) -> None:
        """Give each entry an API token, and write the stubs that jump to the tokens."""
        trap = self._allocate_traps(len(stubs))
        codes = []
        for entry in stubs:
            entry.trap = trap
            self.traps[trap] = entry
            codes.append(encode_api_stub(arch, entry.export.address, trap))
            trap += self.TRAP_STRIDE
        # One write for all stubs: each write of the engine drops the translated code of its range.
        start = min(entry.export.address for entry in stubs)
        end = max(entry.export.address + len(code) for entry, code in zip(stubs, codes))
        span = bytearray(self.emu.mem_read(start, end - start))
        for entry, code in zip(stubs, codes):
            offset = entry.export.address - start
            span[offset : offset + len(code)] = code
        self.emu.mem_write(start, bytes(span))

    def lookup(self, module: RuntimeModule, reference: str | int) -> ApiEntry | None:
        reference = symbol_ref(reference)
        if isinstance(reference, int):
            return self.ordinals.get(id(module), {}).get(reference)
        return self.names.get(id(module), {}).get(reference)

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
            address=address,
            ordinal=reference if isinstance(reference, int) else 0,
            kind="function",
        )
        trap = self._allocate_traps(1)
        entry = ApiEntry(module, export, reference if isinstance(reference, str) else None, trap)
        stub = encode_api_stub(module.arch, address, trap).ljust(API_SLOT_SIZE - API_ENTRY_OFFSET, b"\xcc")
        self.emu.mem_write(slot, b"\x90" * API_ENTRY_OFFSET + stub)
        self.entries[address] = entry
        insort(self._addresses, address)
        self.traps[trap] = entry
        if isinstance(reference, str):
            self.names.setdefault(id(module), {})[reference] = entry
        else:
            self.ordinals.setdefault(id(module), {})[reference] = entry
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
        entry = self.entries.get(address)
        if entry is not None:
            return entry.symbol
        # A name for an address inside a slot is only for display. Dispatch uses only the token.
        index = bisect_right(self._addresses, address) - 1
        if index >= 0:
            start = self._addresses[index]
            record = self.entries[start]
            extent = (
                API_SLOT_SIZE - API_ENTRY_OFFSET if record.export.kind == "function" and record.trap is not None else 1
            )
            if start < address < start + extent:
                return f"{record.symbol}+0x{address - start:x}"
        return None
