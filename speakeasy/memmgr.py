# Copyright (C) 2020 FireEye, Inc. All Rights Reserved.

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from speakeasy import common
from speakeasy.errors import OutOfMemoryError

if TYPE_CHECKING:
    from speakeasy.config import SpeakeasyConfig
    from speakeasy.engines.unicorn_eng import EmuEngine


@dataclass(frozen=True)
class RegionProtection:
    """The protection of ``size`` bytes at ``offset`` in a map."""

    offset: int
    size: int
    perms: int


def get_protection_regions(size: int, perms: int, protections: Sequence[RegionProtection]) -> list[RegionProtection]:
    """
    Get the protection of each region of a map of ``size`` bytes.

    Each boundary of a part of ``protections`` starts a region. The last part that contains a region gives
    its permissions.

    Raises:
        ValueError: if a part is outside the map.
    """
    points = {0, size}
    for part in protections:
        if part.offset < 0 or part.offset + part.size > size:
            raise ValueError(f"protection 0x{part.offset:x}+0x{part.size:x} is outside the map of 0x{size:x} bytes")
        if part.size:
            points.update((part.offset, part.offset + part.size))
    bounds = sorted(points)
    regions = []
    for start, end in zip(bounds, bounds[1:]):
        region_perms = perms
        for part in protections:
            if part.offset <= start and end <= part.offset + part.size:
                region_perms = part.perms
        regions.append(RegionProtection(start, end - start, region_perms))
    return regions


class MemMap:
    """
    Describe one allocation, such as a heap block, a pool block or an image.

    Allocations smaller than a page share a page block. ``block_base`` and ``block_size`` give the block
    that holds the allocation.
    """

    def __init__(self, base, size, tag, prot, flags, block_base, block_size, shared=False, process=None):
        self.base: int = base
        self.size: int = size

        base_addr_tag = f".0x{base:x}"
        if tag and base_addr_tag not in tag:
            tag += base_addr_tag

        if tag:
            tag = list(tag)
            bad_chars = "\\?[]:]"
            [tag.__setitem__(j, "_") for j in [i for i, e in enumerate(tag) if e in bad_chars]]
            tag = "".join(tag)

        self.tag: str | None = tag
        self.prot: int = prot
        self.flags: int = flags
        self.shared: bool = shared
        self.free: bool = False
        self.process: Any = process
        self.block_base: int = block_base
        self.block_size: int = block_size

    def get_tag_without_address(self) -> str | None:
        """Get the tag without the ``.0x<base>`` suffix, or ``None`` if the allocation has no tag."""
        suffix = f".0x{self.base:x}"
        if self.tag and self.tag.endswith(suffix):
            return self.tag[: -len(suffix)] or None
        return self.tag or None

    def __hash__(self):
        return hash(self.base)

    def __eq__(self, other):
        if other is not None:
            return self.base == other.base

    def __ne__(self, other):
        return not (self == other)


ALLOCATION_GRANULARITY = 0x10000


class MemoryManager:
    """
    Keep the mapped and reserved memory of the emulator, and find free ranges for allocations.

    An allocation smaller than a page that gives no address goes into a shared page block. The class that
    inherits this class must set ``hooks``, ``emu_eng`` and ``config``.
    """

    hooks: dict[int, Any]
    emu_eng: EmuEngine
    config: SpeakeasyConfig

    def get_current_process(self) -> Any:
        return None

    def get_address_limit(self) -> int | None:
        """Return the end of the address space that allocations which start below it must fit in."""
        return None

    def __init__(self, *args, **kwargs):
        super().__init__()
        self.maps: list[MemMap] = []
        self.mem_reserves: list[MemMap] = []
        self.block_base: int = 0
        self.block_size: int = 0
        self.block_offset: int = 0
        self.page_size: int = 0x1000
        # Windows never maps the first 64 KB, so a null pointer plus a small offset faults
        self.alloc_base: int = ALLOCATION_GRANULARITY
        # The Data Execution Prevention (DEP) state of the emulation. Without DEP, code can run from every
        # readable page. See get_native_perms.
        self.dep_enabled: bool = True

    @contextmanager
    def allocations_from(self, base: int) -> Iterator[None]:
        """Start the search for free memory at ``base`` for allocations in this block that give no address."""
        previous = self.alloc_base
        self.alloc_base = base
        # Start a new shared block for small allocations, here and after the block, so that small
        # allocations also come from the current search base.
        self.block_base = self.block_offset = 0
        try:
            yield
        finally:
            self.alloc_base = previous
            self.block_base = self.block_offset = 0

    def _hook_mem_map_dispatch(self, mm):
        hl = self.hooks.get(common.HOOK_MEM_MAP, [])
        # Copy the list, because a callback can remove its hook.
        for mem_map_hook in list(hl):
            if mem_map_hook.enabled:
                if mem_map_hook.begin <= mm.base:
                    if not mem_map_hook.end or mem_map_hook.end > mm.base:
                        mem_map_hook.cb(mem_map_hook.emu, mm.base, mm.size, mm.tag, mm.prot, mm.flags)

    def get_native_perms(self, perms: int, *, dep: bool = True) -> int:
        """
        Get the permissions that the engine gives to memory that has the protection ``perms``.

        With DEP off, the processor does not apply the no-execute bit to the pages of the process, so code can run
        from every readable page, for example a ``PAGE_READWRITE`` section or heap block, or the ``PAGE_READONLY``
        PE header. The engine gets execute permission on these pages. ``dep=False`` gives ``perms`` without a
        change, for memory that must keep its protection, such as the synthetic modules.
        """
        if dep and not self.dep_enabled and perms & common.PERM_MEM_READ:
            return perms | common.PERM_MEM_EXEC
        return perms

    def mem_map(
        self,
        size: int,
        base: int | None = None,
        perms: int = common.PERM_MEM_RWX,
        tag: str | None = None,
        flags: int = 0,
        *,
        shared: bool = False,
        process: Any = None,
        dep: bool = True,
        protections: Sequence[RegionProtection] = (),
        host_address: int | None = None,
    ) -> int:
        """
        Map memory and return its address.

        If ``base`` is ``None`` and ``size`` is smaller than a page, the allocation goes into the shared page
        block, which the emulator maps RWX. Otherwise the emulator maps a page-aligned range at or after
        ``base``. ``perms`` is the protection that the guest asked for. See ``get_native_perms`` for ``dep``.

        ``protections`` gives a different protection to parts of a page-aligned map. The engine regions are the
        same as from a ``mem_protect`` call for each part in order. This parameter is an optimization for Unicorn:
        a ``mem_protect`` call on a part of a mapped region splits the region, and a split costs much more than
        a map. So the emulator maps each region with its final protection, and does not split it later.

        If ``host_address`` is set, a page-aligned map uses the memory of the host at this address. Two maps can use
        the same memory. The caller keeps this memory while the map exists.

        Raises:
            OutOfMemoryError: if no free range fits below the address limit.
            ValueError: if a part of ``protections`` is outside the map.
        """
        if not process and tag and not tag.startswith("emu"):
            process = self.get_current_process()

        if base is None:
            if size < self.page_size and size % self.page_size:
                addr = self.block_base + self.block_offset
                pad_size = 0x10 - (size % 0x10)
                size += pad_size
                if not self.block_base or ((addr + size) > self.block_base + self.page_size):
                    block = self.get_valid_ranges(self.page_size)
                    self.block_base, self.block_size = block

                    self.emu_eng.mem_map(self.block_base, self.block_size)
                    self.block_offset = 0
                    addr = self.block_base + self.block_offset

                self.block_offset += size
                base = addr

                mm = MemMap(base, size, tag, perms, flags, self.block_base, self.block_size, shared, process)

                self.maps.append(mm)
                self._hook_mem_map_dispatch(mm)
                return base

        block = self.get_valid_ranges(size, addr=base)
        base, size = block

        block_size = self.block_size
        if size > self.block_size:
            block_size = size
        mm = MemMap(base, size, tag, perms, flags, base, block_size, shared, process)
        for region in get_protection_regions(size, perms, protections):
            self.emu_eng.mem_map(
                base + region.offset,
                region.size,
                perms=self.get_native_perms(region.perms, dep=dep),
                host_address=None if host_address is None else host_address + region.offset,
            )
        self.maps.append(mm)
        self._hook_mem_map_dispatch(mm)
        return base

    def mem_free(self, base) -> None:
        """
        Mark the allocation at ``base`` as free.

        When all allocations in its block are free, unmap the block, unless the config keeps freed memory.
        """
        mm = self.get_address_map(base)
        if mm:
            mm.free = True

            if self.config.memory.freed_regions:
                return

            ml = [m for m in self.get_mem_maps() if m.block_base == mm.block_base]
            if all([m.free for m in ml]):
                self.block_base = 0
                self.mem_unmap(mm.block_base, mm.block_size)
                for m in ml:
                    self.maps.remove(m)

    def mem_unmap(self, base, size):
        """Unmap a range in the engine. The ``MemMap`` objects of the range stay."""
        self.emu_eng.mem_unmap(base, size)

    def mem_write(self, addr, data) -> None:
        """Write bytes into the emulated address space."""
        self.emu_eng.mem_write(addr, data)

    def mem_read(self, addr, size) -> bytes:
        """Read bytes from the emulated address space."""
        return bytes(self.emu_eng.mem_read(addr, size))

    def mem_protect(self, addr, size, perms, *, dep: bool = True):
        """Change the protection of a range. See ``get_native_perms`` for ``dep``."""
        self.emu_eng.mem_protect(addr, size, self.get_native_perms(perms, dep=dep))

    def _mem_unmap_region(self, base, size):
        """Unmap a range in the engine, also a range that has no allocations."""
        self.emu_eng.mem_unmap(base, size)

    def get_address_map(self, address):
        """Get the ``MemMap`` of the mapped allocation that contains an address, or ``None``."""
        for m in self.maps:
            if m.base <= address <= (m.base + m.size) - 1:
                return m

    def get_reserve_map(self, address):
        """Get the ``MemMap`` of the reserved range that contains an address, or ``None``."""
        for m in self.mem_reserves:
            if m.base <= address <= (m.base + m.size) - 1:
                return m

    def is_address_valid(self, address) -> bool:
        """Return whether an address is in a mapped allocation or a reserved range."""
        if self.get_address_map(address):
            return True
        if self.get_reserve_map(address):
            return True
        return False

    def get_address_tag(self, address):
        """Get the tag of the allocation that contains an address, or ``None``."""
        for m in self.maps:
            if address >= m.base and address <= (m.base + m.size) - 1:
                return m.tag

    def mem_reserve(self, size, base=None, perms=None, tag=None, flags=0, *, shared=False):
        """Reserve a range without a map, so that other allocations do not use it, and return its address."""
        if base is None:
            block = self.get_valid_ranges(size)
            base, size = block

        mm = MemMap(base, size, tag, perms, flags, base, self.block_size, shared)

        self.mem_reserves.append(mm)
        return base

    def mem_unreserve(self, base):
        """Release the reserved range at ``base`` without a map."""
        self.mem_reserves = [r for r in self.mem_reserves if r.base != base]

    def get_mem_maps(self) -> list[MemMap]:
        """Get the ``MemMap`` objects of the mapped allocations."""
        return self.maps

    def mem_map_reserve(self, mapped_base):
        """Map the reserved range at ``mapped_base`` with its permissions and tag, and return its address."""
        for r in self.mem_reserves:
            if mapped_base == r.base:
                self.mem_reserves.remove(r)
                perms = common.PERM_MEM_RWX if r.prot is None else r.prot
                return self.mem_map(r.size, base=r.base, perms=perms, tag=r.tag)
        return None

    def get_mem_regions(self):
        """Get the mapped regions of the engine."""
        return self.emu_eng.mem_regions()

    def get_mem_region(self, address: int) -> tuple[int, int, int] | None:
        """Get the (begin, end, perms) of the engine region that holds ``address``, or ``None``."""
        return self.emu_eng.get_region(address)

    def get_valid_ranges(self, size: int, addr: int | None = None, *, alignment: int | None = None) -> tuple[int, int]:
        """
        Get the first free range at or after ``addr`` that has no mapped or reserved page.

        Args:
            size: Number of bytes to allocate.
            addr: Address at which to start the search. Defaults to the allocation base.
            alignment: Power of two that the base of the range is a multiple of. Defaults to the page size.

        Returns:
            The base address and the page-aligned size of the range.

        Raises:
            OutOfMemoryError: if the range would cross the address limit.
        """
        page_size = self.page_size
        align_mask = (alignment or page_size) - 1

        total = size

        if addr is None:
            addr = self.alloc_base
        base = (addr - (addr % page_size) + align_mask) & ~align_mask

        if total < page_size:
            total = page_size
        elif total % page_size:
            total += page_size - (total % page_size)

        # The ranges start on a page boundary. The end of an engine region is its last byte.
        ranges = [(start, end + 1) for start, end, _ in self.emu_eng.mem_regions(base)]
        ranges += [(r.base, r.base + -(-r.size // page_size) * page_size) for r in self.mem_reserves]
        ranges.sort()

        for start, end in ranges:
            if end <= base or start == end:
                continue
            if start >= base + total:
                break
            base = (end + align_mask) & ~align_mask

        limit = self.get_address_limit()
        if limit is not None and addr < limit < base + total:
            raise OutOfMemoryError(f"no free range of 0x{total:x} bytes below 0x{limit:x}")

        return (base, total)
