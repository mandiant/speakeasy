from __future__ import annotations

import logging
import ntpath
import os
import struct
from bisect import bisect_right
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum
from types import SimpleNamespace
from typing import Any

import pefile

import speakeasy.winenv.arch as _arch
from speakeasy import common
from speakeasy.windows.common import ImageSectionCharacteristics, _PeParser
from speakeasy.winenv.codepage import decode_ansi

logger = logging.getLogger(__name__)


def validate_forwarder(value: str) -> None:
    """
    Check that ``value`` is a forwarder string in ``DLL.name`` or ``DLL.#ordinal`` form. Do not resolve the target.

    Raises:
        ValueError: if ``value`` is not a valid forwarder string.
    """
    if not value or "\0" in value:
        raise ValueError("Invalid forwarder")
    if not value.isascii():
        raise ValueError("Non-ASCII forwarder")
    dll, separator, symbol = value.rpartition(".")
    if not separator or not dll or not symbol or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid forwarder target")
    if any(c in dll for c in "\\/:") or dll.startswith(".") or dll.endswith("."):
        raise ValueError("Invalid forwarder module")
    if symbol.startswith("#"):
        digits = symbol[1:]
        if not digits.isascii() or not digits.isdecimal() or not 0 < int(digits) <= 0xFFFF:
            raise ValueError("Invalid forwarder ordinal")


@dataclass
class ResourceEntry:
    id: int | str
    data_rva: int
    size: int
    type_id: int | str
    entry_rva: int  # RVA of the IMAGE_RESOURCE_DATA_ENTRY structure
    lang_id: int = 0


@dataclass
class PeMetadata:
    subsystem: int
    timestamp: int
    machine: int
    magic: int
    resources: list[ResourceEntry] = field(default_factory=list)
    dll_characteristics: int = 0


@dataclass
class MemoryRegion:
    base: int
    data: bytes
    name: str
    perms: int


@dataclass
class SectionEntry:
    name: str
    virtual_address: int
    virtual_size: int
    perms: int


def perms_from_section_chars(chars: int) -> int:
    perms = common.PERM_MEM_NONE
    if chars & ImageSectionCharacteristics.IMAGE_SCN_MEM_READ:
        perms |= common.PERM_MEM_READ
    if chars & ImageSectionCharacteristics.IMAGE_SCN_MEM_WRITE:
        perms |= common.PERM_MEM_WRITE
    if chars & ImageSectionCharacteristics.IMAGE_SCN_MEM_EXECUTE:
        perms |= common.PERM_MEM_EXEC
    return int(perms)


def get_prot_string(perms: int) -> str:
    r = "r" if perms & common.PERM_MEM_READ else "-"
    w = "w" if perms & common.PERM_MEM_WRITE else "-"
    x = "x" if perms & common.PERM_MEM_EXEC else "-"
    return r + w + x


@dataclass
class ImportEntry:
    iat_address: int
    dll_name: str
    func_name: str
    source: str = "static"


@dataclass(frozen=True)
class ExportEntry:
    name: str | None
    address: int
    ordinal: int
    kind: str = "function"
    forwarder: str | None = None


@dataclass(frozen=True, eq=False, slots=True)
class ExportMap:
    """
    The exports of an image, by RVA, name and ordinal.

    The first export at an RVA gives the kind of the entry at that RVA. A name or an ordinal that two
    exports use selects the last export. ``stubs`` has the RVAs of the function exports that are not
    forwarders, in the order of their stubs in a synthetic module. The copies of a cached synthetic
    image share one map, so the map does not change.
    """

    entries: tuple[ExportEntry, ...]
    first: Mapping[int, ExportEntry]
    first_names: Mapping[int, str]
    names: Mapping[str, int]
    ordinals: Mapping[int, int]
    rvas: tuple[int, ...]
    stubs: tuple[int, ...]
    stub_numbers: Mapping[int, int]
    data: tuple[int, ...]

    @classmethod
    def from_exports(cls, exports: Iterable[ExportEntry]) -> ExportMap:
        entries = tuple(exports)
        first: dict[int, ExportEntry] = {}
        first_names: dict[int, str] = {}
        names: dict[str, int] = {}
        ordinals: dict[int, int] = {}
        stubs: list[int] = []
        data: list[int] = []
        for export in entries:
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
            entries,
            first,
            first_names,
            names,
            ordinals,
            tuple(sorted(first)),
            tuple(stubs),
            {rva: number for number, rva in enumerate(stubs)},
            tuple(data),
        )


IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_HIGHLOW = 3
IMAGE_REL_BASED_DIR64 = 10


@dataclass(frozen=True)
class BaseRelocation:
    """An entry of the base relocation table of a PE. The loader adds the base delta to the value at ``rva``."""

    rva: int
    type: int


@dataclass
class LoadedImage:
    """
    An image and its addresses.

    A loader returns the image at its preferred base, ``image_base``. The addresses are RVAs:
    the bases of the regions, the IAT slots, the exports, the entry points, the TLS callbacks
    and the TLS and resource directories. ``relocate_image`` returns a copy at a base, with
    absolute addresses, but the exports stay RVAs, so that the copies share one export map.
    ``relocations`` is None if the image can load only at its preferred base.
    """

    arch: int
    module_type: str
    name: str
    emu_path: str
    image_base: int
    image_size: int
    regions: list[MemoryRegion]
    imports: list[ImportEntry]
    exports: ExportMap
    entry_points: list[int]
    visible_in_peb: bool = True
    stack_size: int = 0x12000
    tls_callbacks: list[int] = field(default_factory=list)
    tls_directory: int | None = None
    resource_directory: tuple[int, int] | None = None
    sections: list[SectionEntry] = field(default_factory=list)
    pe_metadata: PeMetadata | None = None
    source: str = "guest_pe"
    relocations: list[BaseRelocation] | None = None
    problems: list[str] = field(default_factory=list)


IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100

# The limit stops the read of a malformed static import name table. It is more than a valid file needs.
MAX_IMPORTS = 0x10000
# An export ordinal has 16 bits.
MAX_EXPORTS = 0x10000
# The limit stops the reads of a malformed table. No compiler makes a longer name.
MAX_EXPORT_NAME_LENGTH = 0x1000


def is_dep_enabled(image: LoadedImage) -> bool:
    """
    Get whether a process for ``image`` runs with Data Execution Prevention (DEP).

    The emulator models the OptIn system policy, the default of client versions of Windows: a 32-bit process runs
    with DEP only if its image has ``IMAGE_DLLCHARACTERISTICS_NX_COMPAT`` (the ``/NXCOMPAT`` linker option). A
    64-bit process always runs with DEP.

    References:
        https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getsystemdeppolicy
        https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#dll-characteristics
    """
    if image.arch != _arch.ARCH_X86 or image.pe_metadata is None:
        return True
    return bool(image.pe_metadata.dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT)


def _write_image_base(image: LoadedImage, data: bytearray, base: int) -> None:
    """Write ``base`` in the ImageBase field of the PE header, in the data of the region at RVA 0."""
    if image.pe_metadata is None or len(data) < 0x40:
        return
    size = 8 if image.pe_metadata.magic == 0x20B else 4
    # The ImageBase field follows the signature, the file header and 24 or 28 bytes of the optional header.
    offset = int.from_bytes(data[0x3C:0x40], "little") + 4 + 20 + (24 if size == 8 else 28)
    if offset + size <= len(data):
        data[offset : offset + size] = base.to_bytes(size, "little")


def relocate_image(image: LoadedImage, base: int) -> LoadedImage:
    """
    Return a copy of the image at ``base``, with absolute addresses. The exports stay RVAs.

    If ``base`` is not the preferred base, add the difference to the value at each base relocation
    and write ``base`` in the ImageBase field of the PE header, as the Windows loader does.

    Raises:
        ValueError: if the image does not fit at ``base``, the image has no relocation data and
            ``base`` is not its preferred base, or a base relocation is not valid.
    """
    if type(base) is not int or base < 0 or base + image.image_size > 1 << image.arch:
        raise ValueError(f"Image does not fit in the address space at {base:#x}")
    delta = base - image.image_base
    if delta and image.relocations is None:
        raise ValueError("Cannot rebase a guest PE without valid relocation data")
    data = [bytes(region.data) for region in image.regions]
    if delta:
        buffers = [bytearray(region.data) for region in image.regions]
        regions = sorted(range(len(image.regions)), key=lambda i: image.regions[i].base)
        starts = [image.regions[i].base for i in regions]
        for relocation in image.relocations or ():
            if relocation.type == IMAGE_REL_BASED_ABSOLUTE:
                continue
            if relocation.type not in (IMAGE_REL_BASED_HIGHLOW, IMAGE_REL_BASED_DIR64):
                raise ValueError(f"Unsupported base relocation type {relocation.type}")
            size = 4 if relocation.type == IMAGE_REL_BASED_HIGHLOW else 8
            position = bisect_right(starts, relocation.rva) - 1
            if position < 0 or relocation.rva + size > image.image_size:
                raise ValueError("Base relocation lies outside the image")
            buffer = buffers[regions[position]]
            offset = relocation.rva - starts[position]
            # The part of the image after the data of the file is zeros.
            buffer.extend(bytes(max(0, offset + size - len(buffer))))
            value = int.from_bytes(buffer[offset : offset + size], "little") + delta
            buffer[offset : offset + size] = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
        if starts and starts[0] == 0:
            _write_image_base(image, buffers[regions[0]], base)
        data = [bytes(buffer) for buffer in buffers]
    resource_directory = image.resource_directory
    if resource_directory is not None:
        resource_directory = (base + resource_directory[0], resource_directory[1])
    return replace(
        image,
        image_base=base,
        regions=[
            MemoryRegion(base + region.base, buffer, region.name, region.perms)
            for region, buffer in zip(image.regions, data)
        ],
        imports=[replace(entry, iat_address=base + entry.iat_address) for entry in image.imports],
        entry_points=[base + rva for rva in image.entry_points],
        tls_callbacks=[base + rva for rva in image.tls_callbacks],
        tls_directory=None if image.tls_directory is None else base + image.tls_directory,
        resource_directory=resource_directory,
    )


class LoadState(Enum):
    """The initialization state of a module in one process. The names follow LDR_DDAG_STATE in Windows."""

    INITIALIZING = "initializing"
    READY_TO_RUN = "ready_to_run"
    INIT_ERROR = "init_error"


class RuntimeModule:
    def __init__(self, image: LoadedImage) -> None:
        self.load_states: dict[int, LoadState] = {}
        self._image: LoadedImage = image
        self._exports: list[ExportEntry] | None = None
        self.base: int = image.image_base
        self.image_size: int = image.image_size
        self.ep: int = (image.entry_points[0] - image.image_base) if image.entry_points else 0
        self.arch: int = image.arch
        self.emu_path: str = image.emu_path
        self.path: str = image.emu_path
        self.module_type: str = image.module_type
        self.stack_commit: int = image.stack_size
        self.visible_in_peb: bool = image.visible_in_peb
        self.name: str = image.name
        # The file name of emu_path without its extension, in lowercase. get_mod_by_name compares it with each name.
        self.file_stem: str = os.path.splitext(ntpath.basename(image.emu_path))[0].lower()
        self.sections: list[SectionEntry] = image.sections
        # The bytes of a guest image after the load, only if memory.strings is on.
        # get_mem_strings compares them with memory to find the strings that the guest writes in its image.
        self.loaded_data: bytes | None = None

    def __repr__(self) -> str:
        return f"RuntimeModule({self._image.name!r} at {self.base:#x}, {self._image.source})"

    def is_exe(self) -> bool:
        return self._image.module_type == "exe"

    def is_dll(self) -> bool:
        return self._image.module_type == "dll"

    def is_driver(self) -> bool:
        return self._image.module_type == "driver"

    def get_base_name(self) -> str:
        return ntpath.basename(self.emu_path)

    def get_ep(self) -> int:
        return (self.base + self.ep) & ((1 << self.arch) - 1)

    def get_exports(self) -> list[ExportEntry]:
        """Get the exports of the module, with absolute addresses."""
        if self._exports is None:
            base = self.base
            self._exports = [
                ExportEntry(e.name, base + e.address, e.ordinal, e.kind, e.forwarder)
                for e in self._image.exports.entries
            ]
        return self._exports

    def get_export_by_name(self, name: str) -> ExportEntry | None:
        for exp in self.get_exports():
            if exp.name == name:
                return exp
        return None

    def get_section_for_addr(self, addr: int) -> SectionEntry | None:
        offset = addr - self.base
        for sect in self.sections:
            if sect.virtual_address <= offset < sect.virtual_address + sect.virtual_size:
                return sect
        return None

    def get_tls_callbacks(self) -> list[int]:
        return self._image.tls_callbacks

    def get_pe_metadata(self) -> PeMetadata | None:
        return self._image.pe_metadata


DLL_PROCESS_ATTACH = 1


@dataclass(frozen=True)
class InitRoutine:
    """A TLS callback or the DllMain of a module, to run in one process."""

    module: RuntimeModule
    address: int
    is_entry_point: bool
    is_last: bool
    pid: int

    @property
    def args(self) -> tuple[int, int, int]:
        return (self.module.base, DLL_PROCESS_ATTACH, 0)


def _get_data_directory(pe: Any, index: int) -> tuple[int, int]:
    """Get the RVA and the size of a data directory. They are 0 if the PE has fewer directories."""
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    if index >= len(directories):
        return 0, 0
    return directories[index].VirtualAddress, directories[index].Size


def _delay_import_directory(pe: Any) -> tuple[int, bytes, list[int]]:
    """
    Check the raw delay import descriptors, because pefile accepts malformed descriptors.

    Return the RVA and the raw bytes of the directory, and the thunk count of each
    descriptor. Old x86 descriptors hold VAs, and pefile changes their fields to RVAs.
    The caller writes the raw bytes back, so that the mapped image has the original table.

    Raises:
        ValueError: if a descriptor or its tables are outside the image or not terminated,
            or the attributes of a descriptor are not valid for the architecture.
    """
    rva, size = _get_data_directory(pe, 13)
    if not rva and not size:
        return 0, b"", []
    if not rva or size < 32 or rva + size > pe.image_size:
        raise ValueError("Delay import directory lies outside the image or is truncated")
    raw = pe.get_data(rva, size)
    if len(raw) != size:
        raise ValueError("Truncated delay import directory")
    counts: list[int] = []
    for offset in range(0, size - 31, 32):
        fields = struct.unpack_from("<8I", raw, offset)
        if not any(fields):
            return rva, raw, counts
        attrs, name, _handle, iat, names, _bound, _unload, _timestamp = fields
        if attrs not in (0, 1) or (pe.arch == _arch.ARCH_AMD64 and attrs != 1):
            raise ValueError("Invalid delay import attributes for PE architecture")
        if not attrs:
            name, iat, names = name - pe.base, iat - pe.base, names - pe.base
        if not 0 < name < pe.image_size:
            raise ValueError("Delay import DLL name lies outside the image")
        if not 0 < iat <= pe.image_size - pe.arch // 8:
            raise ValueError("Delay import IAT slot lies outside the image")
        if not 0 < names <= pe.image_size - pe.arch // 8:
            raise ValueError("Delay import name table lies outside the image")
        width = pe.arch // 8
        count = 0
        while True:
            slot = names + count * width
            if slot > pe.image_size - width:
                raise ValueError("Unterminated delay import name table")
            if iat + count * width > pe.image_size - width:
                raise ValueError("Delay import IAT slot lies outside the image")
            thunk = pe.get_data(slot, width)
            if len(thunk) != width:
                raise ValueError("Truncated delay import name table")
            if not int.from_bytes(thunk, "little"):
                break
            count += 1
        counts.append(count)
    raise ValueError("Unterminated delay import descriptor table")


class PeLoader:
    """
    Load a guest PE.

    The loader logs a warning and skips malformed import, export and TLS callback data.
    It rejects a PE with an unsupported machine type, or with headers or sections that do not fit the image.
    """

    def __init__(
        self,
        *,
        path: str | None = None,
        data: bytes | None = None,
        emu_path: str = "",
    ) -> None:
        self._path: str | None = path
        self._data: bytes | None = data
        self._emu_path: str = emu_path

    def _optional_error(self, context: str, error: Exception) -> None:
        logger.warning("Skipping malformed PE %s: %s", context, error)

    def _get_import_descriptor_problem(self, pe: Any, mapped_image: bytes | bytearray) -> str | None:
        # The Windows loader reads the descriptors up to the first one without a Name or a
        # FirstThunk, and fails the load at the first one that points outside the image.
        rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
        if not rva:
            return None
        for index, offset in enumerate(range(rva, len(mapped_image) - 19, 20)):
            name_table, _, _, name, iat = struct.unpack_from("<5I", mapped_image, offset)
            if not name or not iat:
                return None
            for field_name, value in (("DLL name", name), ("import name table", name_table), ("IAT", iat)):
                if value >= pe.image_size:
                    return (
                        f"{field_name} RVA {value:#x} of import descriptor {index} "
                        f"is outside the image (size {pe.image_size:#x})"
                    )
        return None

    def _get_image_problems(self, pe: Any, mapped_image: bytes | bytearray) -> list[str]:
        problems = []
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep_rva >= pe.image_size:
            problems.append(f"entry point RVA {ep_rva:#x} is outside the image (size {pe.image_size:#x})")
        # The loader maps raw data only up to VirtualSize, and files often end
        # inside the FileAlignment padding of the last section.
        alignment = pe.OPTIONAL_HEADER.FileAlignment or 1
        file_end = -(-pe.file_size // alignment) * alignment
        truncated = [
            sect.Name.partition(b"\x00")[0].decode("utf-8", errors="replace")
            for sect in pe.sections
            if sect.SizeOfRawData
            and sect.PointerToRawData + min(sect.SizeOfRawData, sect.Misc_VirtualSize or sect.SizeOfRawData) > file_end
        ]
        if truncated:
            names = ", ".join(truncated)
            problems.append(f"section raw data is past the end of the file (size {pe.file_size:#x}): {names}")
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 1:
            import_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1].VirtualAddress
            if import_rva >= pe.image_size:
                problems.append(f"import directory RVA {import_rva:#x} is outside the image (size {pe.image_size:#x})")
            elif problem := self._get_import_descriptor_problem(pe, mapped_image):
                problems.append(problem)
        for problem in problems:
            logger.warning("Invalid PE image: %s", problem)
        return problems

    def _import_dll_name(self, pe: Any, entry: Any, source: str) -> str:
        # pefile replaces a non-ASCII name with *invalid*. Read the raw string, so that
        # the Latin-1 decode keeps all bytes of the name.
        rva = entry.struct.Name if source == "static" else entry.struct.szName
        if not 0 < rva < pe.image_size:
            raise ValueError("Import DLL name lies outside the image")
        try:
            raw: bytes = pe.get_data(rva, min(pefile.MAX_DLL_LENGTH, pe.image_size - rva))
        except pefile.PEFormatError as error:
            raise ValueError("Unreadable imported DLL name") from error
        terminator = raw.find(b"\0")
        if terminator < 0:
            raise ValueError("Unterminated imported DLL name")
        raw = raw[:terminator]
        # Apply the file name rules of pefile, but accept bytes above 0x7F. The Latin-1
        # decode below keeps them.
        ascii_name = bytes(c if c < 128 else ord("x") for c in raw)
        if not raw or not pefile.is_valid_dos_filename(ascii_name):
            raise ValueError("Invalid imported DLL name")
        try:
            dll = raw.decode("ascii")
        except UnicodeDecodeError:
            dll = raw.decode("latin-1")
            logger.warning("Non-ASCII imported DLL name decoded as Latin-1: %r", dll)
        dll = ntpath.splitext(dll)[0]
        if not dll:
            raise ValueError("Invalid imported DLL name")
        return dll

    def _static_import_slots(self, pe: Any, entry: Any, parsed: Any, budget: list[int]):
        """
        Yield the IAT slot RVA and the symbol of each import of a static descriptor.

        Read the thunk table directly, so that each import keeps its slot when pefile drops a malformed name.
        """
        width = pe.arch // 8
        table_rva = entry.struct.OriginalFirstThunk or entry.struct.FirstThunk
        if table_rva != entry.struct.FirstThunk:
            # pefile reads the IAT if the ILT is empty or cannot be read. If the thunk_rva of a
            # pefile symbol is its IAT slot, read the IAT too. Check the slot offset first.
            for symbol in parsed:
                address = getattr(symbol, "address", None)
                thunk_rva = getattr(symbol, "thunk_rva", None)
                if address is None or thunk_rva is None:
                    continue
                offset = address - pe.base - entry.struct.FirstThunk
                if (
                    offset >= 0
                    and offset % width == 0
                    and 0 < entry.struct.FirstThunk <= pe.image_size - width - offset
                    and thunk_rva == entry.struct.FirstThunk + offset
                ):
                    table_rva = entry.struct.FirstThunk
                    break
        symbols = {symbol.thunk_rva: symbol for symbol in parsed if getattr(symbol, "thunk_rva", None) is not None}
        index = 0
        while True:
            thunk_rva = table_rva + index * width
            try:
                if not table_rva or not 0 <= thunk_rva <= pe.image_size - width:
                    raise ValueError("Import name table lies outside the image")
                raw = pe.get_data(thunk_rva, width)
                if len(raw) != width:
                    raise ValueError("Truncated import name table")
                value = int.from_bytes(raw, "little")
            except (ValueError, pefile.PEFormatError) as error:
                self._optional_error("static import name table", error)
                return
            if not value:
                return
            # When the limit is reached, a NUL thunk still ends the table, but the next
            # nonzero thunk stops the read.
            if not budget[0]:
                self._optional_error("static import name table", ValueError("Import symbol limit exceeded"))
                return
            budget[0] -= 1
            slot_rva = entry.struct.FirstThunk + index * width
            index += 1
            ordinal_flag = 1 << (pe.arch - 1)
            ordinal = bool(value & ordinal_flag)
            if ordinal and value & ~(ordinal_flag | 0xFFFF):
                self._optional_error("static import entry", ValueError("Invalid ordinal import reserved bits"))
                continue
            symbol = symbols.get(thunk_rva)
            if symbol is None:
                # pefile dropped this symbol. Read its ordinal or name from the thunk.
                name = None
                if not ordinal:
                    try:
                        if not 0 < value <= pe.image_size - 3:
                            raise ValueError("Import function name lies outside the image")
                        raw = pe.get_data(value + 2, min(pefile.MAX_IMPORT_NAME_LENGTH, pe.image_size - value - 2))
                        terminator = raw.find(b"\0")
                        if terminator < 0:
                            raise ValueError("Unterminated imported function name")
                        name = raw[:terminator]
                    except (ValueError, pefile.PEFormatError) as error:
                        self._optional_error("static import entry", error)
                        continue
                symbol = SimpleNamespace(import_by_ordinal=ordinal, ordinal=value & 0xFFFF, name=name)
            yield slot_rva, symbol

    def _read_exports(self, pe: Any, mapped_image: bytes | bytearray) -> list[ExportEntry]:
        """
        Read the export table from the mapped image.

        pefile drops all exports of a table with one invalid ordinal, stops at a name with unusual characters and cuts
        a name after 0x200 characters. This method skips only the invalid entries.
        """
        rva, size = _get_data_directory(pe, 0)
        if not rva and not size:
            return []
        if not rva or size < 40 or rva + 40 > pe.image_size:
            self._optional_error("export directory", ValueError("Export directory extends beyond the image"))
            return []

        def read_table(table_rva: int, count: int, entry_format: str) -> tuple[int, ...]:
            entry_size = struct.calcsize(entry_format)
            count = min(count, MAX_EXPORTS, max(0, len(mapped_image) - table_rva) // entry_size)
            return struct.unpack_from(f"<{count}{entry_format}", mapped_image, table_rva) if count else ()

        def read_string(string_rva: int, end: int) -> bytes:
            terminator = mapped_image.find(b"\0", string_rva, end)
            if terminator < 0 and len(mapped_image) < min(end, pe.image_size):
                # The image has zeros after the end of the mapped data.
                terminator = len(mapped_image)
            if terminator < string_rva:
                raise ValueError("Unterminated string in the export table")
            return bytes(mapped_image[string_rva:terminator])

        def make_export(name: str | None, index: int) -> ExportEntry:
            address = functions[index]
            if address >= pe.image_size:
                raise ValueError("Export target lies outside the image")
            forwarder = None
            # Windows uses the full Size of the directory to find forwarders, also when Size goes past the image.
            if rva <= address < rva + size:
                forwarder = read_string(address, rva + size).decode("ascii")
                # The image can write the forwarder string at run time, so an empty string is valid.
                if forwarder:
                    validate_forwarder(forwarder)
            section = pe.get_section_by_rva(address)
            is_code = section is None or bool(section.Characteristics & 0x20000000)  # IMAGE_SCN_MEM_EXECUTE
            kind = "function" if is_code or forwarder is not None else "data"
            return ExportEntry(name=name, address=address, ordinal=base + index, kind=kind, forwarder=forwarder)

        header = bytes(mapped_image[rva : rva + 40]).ljust(40, b"\0")
        base, function_count, name_count, functions_rva, names_rva, indexes_rva = struct.unpack_from("<6I", header, 16)
        functions = read_table(functions_rva, function_count, "I")
        names = read_table(names_rva, name_count, "I")
        indexes = read_table(indexes_rva, name_count, "H")

        exports: list[ExportEntry] = []
        named: set[int] = set()
        for name_rva, index in zip(names, indexes):
            try:
                if index >= len(functions):
                    raise ValueError("Export name has an invalid ordinal")
                name = decode_ansi(read_string(name_rva, name_rva + MAX_EXPORT_NAME_LENGTH))
                named.add(index)
                if functions[index]:
                    exports.append(make_export(name, index))
            except ValueError as error:
                self._optional_error("export entry", error)
        for index, address in enumerate(functions):
            if not address or index in named:
                continue
            try:
                exports.append(make_export(None, index))
            except ValueError as error:
                self._optional_error("export entry", error)
        return exports

    def make_image(self, pe: _PeParser | None = None) -> LoadedImage:
        """
        Make the image of the PE.

        Args:
            pe: the PE that the caller parsed from the same ``path`` or ``data``. If it is not given, the loader
                parses the PE.

        Raises:
            ValueError: if the PE has an unsupported machine type, or headers or sections that do not fit the image.
            pefile.PEFormatError: if pefile cannot parse the PE.
        """

        class InventoryParser(_PeParser):
            # PeLoader reads the imports from the pefile entries. The _PeParser
            # version decodes names as UTF-8 and fails on other bytes.
            def _get_pe_imports(self):
                return {}

        if pe is None:
            pe = InventoryParser(path=self._path, data=self._data)
        supported = {(0x14C, 0x10B): _arch.ARCH_X86, (0x8664, 0x20B): _arch.ARCH_AMD64}
        if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) not in supported:
            raise ValueError("Unsupported or inconsistent PE machine and optional-header magic")

        if pe.base + pe.image_size > 1 << pe.arch:
            raise ValueError("PE exceeds architecture address space")
        if pe.OPTIONAL_HEADER.SizeOfHeaders > pe.image_size:
            raise ValueError("PE headers extend beyond the image")
        for section in pe.sections:
            # Check only the virtual size. In malware, the FileAlignment padding of the
            # raw data can go past SizeOfImage.
            if section.Misc_VirtualSize and section.VirtualAddress + section.Misc_VirtualSize > pe.image_size:
                raise ValueError("PE section extends beyond the image")

        relocations = None
        # pefile also returns a block that is smaller than its header, for example for a table of zeros.
        blocks = [block for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", ()) if block.struct.SizeOfBlock >= 8]
        if blocks:
            relocations = [
                BaseRelocation(entry.rva, entry.type)
                for block in blocks
                for entry in block.entries
                if entry.type != IMAGE_REL_BASED_ABSOLUTE
            ]

        module_type = "exe"
        if pe.is_driver():
            module_type = "driver"
        elif pe.is_dll():
            module_type = "dll"

        base = pe.base
        parsed_delay = getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", ())
        delay_rva, delay_raw = 0, b""
        try:
            delay_rva, delay_raw, delay_counts = _delay_import_directory(pe)
            if delay_counts != [len(entry.imports) for entry in parsed_delay]:
                raise ValueError("Delay import descriptors could not be parsed completely")
        except (ValueError, pefile.PEFormatError) as error:
            self._optional_error("delay import directory", error)
            parsed_delay = ()
            # Write back the raw descriptors also when they are not valid, because pefile
            # can change old VA fields to RVAs.
            delay_rva, size = _get_data_directory(pe, 13)
            delay_raw = b""
            if delay_rva > 0 and delay_rva + size <= pe.image_size:
                try:
                    raw = pe.get_data(delay_rva, size)
                except pefile.PEFormatError:
                    raw = b""
                if len(raw) == size:
                    delay_raw = raw
        mapped_image: bytes | bytearray = pe.mapped_image[: pe.image_size]
        if delay_raw:
            mapped_image = bytearray(mapped_image)
            mapped_image[delay_rva : delay_rva + len(delay_raw)] = delay_raw

        imports: list[ImportEntry] = []
        ptr_size = pe.arch // 8
        # The loader binds delay imports at load time, with the same import list as static
        # imports. pefile changes the VAs of old x86 delay descriptors to RVAs.
        parsed_static = {
            entry.struct.get_file_offset(): entry.imports for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ())
        }
        static_entries = ()
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 1:
            directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
            if directory.VirtualAddress:
                # With dllnames_only, pefile keeps a descriptor also when it drops all of its symbols.
                try:
                    static_entries = (
                        pe.parse_import_directory(directory.VirtualAddress, directory.Size, dllnames_only=True) or ()
                    )
                except pefile.PEFormatError as error:
                    self._optional_error("static import directory", error)
        # The limit applies to the nonzero thunks of all static descriptors, also the malformed ones.
        # NUL thunks do not count.
        static_budget = [MAX_IMPORTS]
        for entries, source in ((static_entries, "static"), (parsed_delay, "delay")):
            for entry in entries:
                try:
                    dll = self._import_dll_name(pe, entry, source)
                    # _delay_import_directory already validated delay attributes.
                    iat_rva = entry.struct.pIAT if source == "delay" else entry.struct.FirstThunk
                except ValueError as error:
                    self._optional_error(f"{source} import descriptor", error)
                    continue
                if source == "static":
                    slots = self._static_import_slots(
                        pe, entry, parsed_static.get(entry.struct.get_file_offset(), ()), static_budget
                    )
                else:
                    slots = ((iat_rva + index * ptr_size, imp) for index, imp in enumerate(entry.imports))
                for slot_rva, imp in slots:
                    try:
                        if iat_rva == 0 or not 0 <= slot_rva <= pe.image_size - ptr_size:
                            raise ValueError("Import IAT slot lies outside the image")
                        if imp.import_by_ordinal:
                            func_name = f"ordinal_{imp.ordinal}"
                        else:
                            if not imp.name:
                                raise ValueError("Missing imported function name")
                            func_name = imp.name.decode("ascii")
                            if not pefile.is_valid_function_name(imp.name):
                                raise ValueError("Invalid imported function name")
                        imports.append(ImportEntry(slot_rva, dll, func_name, source))
                    except ValueError as error:
                        self._optional_error(f"{source} import entry", error)

        exports = self._read_exports(pe, mapped_image)

        resource_directory = None
        resource_rva, resource_size = _get_data_directory(pe, 2)
        if resource_rva and resource_size:
            resource_directory = (resource_rva, resource_size)

        tls_callbacks: list[int] = []
        tls_directory: int | None = None
        ptr_size = 4 if pe.arch == _arch.ARCH_X86 else 8
        tls_rva = 0
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 9:
            tls_rva = pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].VirtualAddress

        def read_mapped(rva: int, size: int) -> bytes:
            return bytes(mapped_image[rva : rva + size]).ljust(size, b"\0")

        # Windows reads the directory from the mapped image, so it can extend
        # into the zero-filled tail of a section that pefile does not parse.
        if tls_rva and tls_rva + 4 * ptr_size + 8 <= pe.image_size:
            tls_directory = tls_rva
            # The TLS directory and the callback array have VAs at the preferred base.
            callbacks = int.from_bytes(read_mapped(tls_rva + 3 * ptr_size, ptr_size), "little")
            rva = callbacks - base
            for i in range(100 if callbacks else 0):
                slot = rva + ptr_size * i
                try:
                    if not 0 <= slot <= pe.image_size - ptr_size:
                        raise ValueError("TLS callback array lies outside the image")
                    ptr = int.from_bytes(read_mapped(slot, ptr_size), "little")
                except ValueError as error:
                    self._optional_error("TLS callbacks", error)
                    break
                if ptr == 0:
                    break
                tls_callbacks.append(ptr - base)

        sections = []
        for sect in pe.sections:
            available = max(0, pe.image_size - sect.VirtualAddress)
            extent = min(max(sect.Misc_VirtualSize, sect.SizeOfRawData), available)
            if not extent:
                continue
            sect_name = sect.Name.partition(b"\x00")[0].decode("utf-8", errors="replace")
            sections.append(
                SectionEntry(
                    name=sect_name,
                    virtual_address=sect.VirtualAddress,
                    virtual_size=extent,
                    perms=perms_from_section_chars(sect.Characteristics),
                )
            )

        region = MemoryRegion(
            base=0,
            data=bytes(mapped_image),
            name="pe_image",
            perms=common.PERM_MEM_RWX,
        )

        entry_points = []
        ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep_rva:
            entry_points.append(ep_rva)

        name = ""
        if self._path:
            name = os.path.splitext(os.path.basename(self._path))[0]

        pe_metadata = PeMetadata(
            subsystem=pe.OPTIONAL_HEADER.Subsystem,
            timestamp=pe.FILE_HEADER.TimeDateStamp,
            machine=pe.FILE_HEADER.Machine,
            magic=pe.OPTIONAL_HEADER.Magic,
            dll_characteristics=pe.OPTIONAL_HEADER.DllCharacteristics,
        )

        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if resource_type.name is not None:
                    type_id = str(resource_type.name)
                else:
                    type_id = resource_type.struct.Id

                if not hasattr(resource_type, "directory"):
                    continue

                for resource_id in resource_type.directory.entries:
                    if resource_id.name is not None:
                        res_id = str(resource_id.name)
                    else:
                        res_id = resource_id.struct.Id

                    if hasattr(resource_id, "directory"):
                        for resource_lang in resource_id.directory.entries:
                            if hasattr(resource_lang, "data"):
                                data_rva = resource_lang.data.struct.OffsetToData
                                size = resource_lang.data.struct.Size
                                lang_id = resource_lang.id or 0
                                # FindResource returns the address of the IMAGE_RESOURCE_DATA_ENTRY as the HRSRC
                                entry_offset = resource_lang.data.struct.get_file_offset()
                                entry_rva = pe.get_rva_from_offset(entry_offset)

                                pe_metadata.resources.append(
                                    ResourceEntry(
                                        id=res_id,
                                        type_id=type_id,
                                        data_rva=data_rva,
                                        size=size,
                                        lang_id=lang_id,
                                        entry_rva=entry_rva,
                                    )
                                )

        return LoadedImage(
            arch=pe.arch,
            module_type=module_type,
            name=name,
            emu_path=self._emu_path,
            image_base=base,
            image_size=pe.image_size,
            regions=[region],
            imports=imports,
            exports=ExportMap.from_exports(exports),
            entry_points=entry_points,
            visible_in_peb=True,
            stack_size=max(pe.OPTIONAL_HEADER.SizeOfStackReserve or 0, 0x12000),
            tls_callbacks=tls_callbacks,
            tls_directory=tls_directory,
            resource_directory=resource_directory,
            sections=sections,
            pe_metadata=pe_metadata,
            relocations=relocations,
            problems=self._get_image_problems(pe, mapped_image),
        )


class ShellcodeLoader:
    def __init__(self, *, data: bytes, arch: int) -> None:
        self._data: bytes = data
        self._arch: int = arch

    def make_image(self) -> LoadedImage:
        region = MemoryRegion(
            base=0,
            data=self._data,
            name="shellcode",
            perms=common.PERM_MEM_RWX,
        )

        return LoadedImage(
            arch=self._arch,
            module_type="shellcode",
            source="guest_shellcode",
            name="shellcode",
            emu_path="",
            image_base=0,
            image_size=len(self._data),
            regions=[region],
            imports=[],
            exports=ExportMap.from_exports(()),
            entry_points=[],
            visible_in_peb=False,
            relocations=[],
            sections=[
                SectionEntry(
                    name="shellcode",
                    virtual_address=0,
                    virtual_size=len(self._data),
                    perms=common.PERM_MEM_RWX,
                )
            ],
        )
