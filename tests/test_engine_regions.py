import pytest
import unicorn as uc

from speakeasy import Speakeasy, common
from speakeasy.engines.unicorn_eng import EmuEngine
from speakeasy.winenv import arch
from tests.handler_harness import alloc, call

pytestmark = pytest.mark.fast

PAGE = 0x1000
RW = common.PERM_MEM_RW
RX = common.PERM_MEM_READ | common.PERM_MEM_EXEC


def assert_copy_matches_unicorn(eng: EmuEngine) -> None:
    assert eng.emu is not None
    assert eng.mem_regions() == tuple(eng.emu.mem_regions())


@pytest.fixture
def engine() -> EmuEngine:
    eng = EmuEngine()
    eng.init_engine(arch.ARCH_X86, arch.BITS_32)
    return eng


def test_region_copy_follows_map_protect_and_unmap(engine: EmuEngine) -> None:
    steps = [
        lambda: engine.mem_map(0x10000, 8 * PAGE),
        lambda: engine.mem_map(0x20000, 4 * PAGE, RW),
        # Protect the middle of a region, then a range over two regions.
        lambda: engine.mem_protect(0x12000, 2 * PAGE, RX),
        lambda: engine.mem_protect(0x13000, 2 * PAGE, RW),
        # Unmap at the start of a region, then a range over two regions, then map into the gap.
        lambda: engine.mem_unmap(0x10000, PAGE),
        lambda: engine.mem_unmap(0x12000, 3 * PAGE),
        lambda: engine.mem_map(0x13000, PAGE, RX),
        lambda: engine.mem_protect(0x20000, 4 * PAGE, RX),
    ]
    for step in steps:
        step()
        assert_copy_matches_unicorn(engine)


def test_region_copy_is_unchanged_when_unicorn_rejects_a_call(engine: EmuEngine) -> None:
    engine.mem_map(0x10000, 2 * PAGE)
    with pytest.raises(uc.UcError):
        engine.mem_unmap(0x11000, 2 * PAGE)
    with pytest.raises(uc.UcError):
        engine.mem_protect(0x11000, 2 * PAGE, RX)
    assert_copy_matches_unicorn(engine)


def test_get_region_finds_the_region_that_holds_an_address(engine: EmuEngine) -> None:
    engine.mem_map(0x10000, 2 * PAGE, RW)
    engine.mem_map(0x20000, PAGE, RX)
    rw = engine.perms[RW]
    rx = engine.perms[RX]
    assert engine.get_region(0x10000) == (0x10000, 0x11FFF, rw)
    assert engine.get_region(0x11FFF) == (0x10000, 0x11FFF, rw)
    assert engine.get_region(0x12000) is None
    assert engine.get_region(0xFFFF) is None
    assert engine.get_region(0x20000) == (0x20000, 0x20FFF, rx)
    assert engine.get_region(0x21000) is None


def test_mem_regions_from_an_address_skips_the_regions_that_end_before_it(engine: EmuEngine) -> None:
    engine.mem_map(0x10000, PAGE)
    engine.mem_map(0x20000, PAGE)
    engine.mem_map(0x30000, PAGE)
    assert [begin for begin, _, _ in engine.mem_regions(0x20800)] == [0x20000, 0x30000]
    assert [begin for begin, _, _ in engine.mem_regions(0x21000)] == [0x30000]
    assert engine.mem_regions(0x31000) == ()


def test_region_copy_matches_unicorn_after_setup_and_handler_calls(dll_emu: Speakeasy) -> None:
    eng = dll_emu.emu.emu_eng
    assert_copy_matches_unicorn(eng)

    rv, _ = call(dll_emu, "kernel32", "VirtualAlloc", [0, 4 * PAGE, 0x3000, 0x04])
    assert rv
    old_protect = alloc(dll_emu, b"\0" * 4)
    assert call(dll_emu, "kernel32", "VirtualProtect", [rv + PAGE, PAGE, 0x20, old_protect])[0]
    assert_copy_matches_unicorn(eng)
    assert call(dll_emu, "kernel32", "VirtualFree", [rv, 0, 0x8000])[0]
    assert_copy_matches_unicorn(eng)
