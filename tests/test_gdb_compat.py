from dataclasses import dataclass
from types import SimpleNamespace
from xml.etree import ElementTree

import pytest
from unicorn import UC_ARCH_X86, UC_MODE_64, Uc
from unicorn.x86_const import UC_X86_REG_DS

from speakeasy.gdb import _PACKET_SIZE, GdbServer, ResumeAction, StopReason, _rsp_escape, _rsp_packet
from speakeasy.winenv import arch

pytestmark = pytest.mark.fast


@dataclass
class DummyTeb:
    address: int


@dataclass
class DummyThread:
    teb: DummyTeb


class DummyHook:
    def __init__(self):
        self.enabled = True
        self.added = True
        self.begin = 1
        self.end = 0

    def add(self):
        self.added = True

    def detach(self):
        self.enabled = False
        self.added = False

    def enable(self):
        self.enabled = True


class DummyModule:
    def __init__(self, path, base):
        self.emu_path = path
        self.base = base


class DummyEmulator:
    def __init__(self):
        self.modules = [
            DummyModule(r"C:\sample.exe", 0x400000),
            DummyModule(r"C:\Windows\System32\weird&name.dll", 0x70000000),
        ]
        self.curr_thread = DummyThread(DummyTeb(0x7FFDE000))
        self.module_change_listeners = []
        self.emu_eng = SimpleNamespace(stop=lambda: None, flush_translations=lambda: None)
        self.code_hooks = []

    def get_arch(self):
        return arch.ARCH_AMD64

    def add_code_hook(self, callback, begin=1, end=0):
        hook = DummyHook()
        hook.begin, hook.end = begin, end
        self.code_hooks.append(hook)
        return hook

    def remove_hook(self, hook):
        self.code_hooks.remove(hook)

    def code_hook_ranges(self):
        return {(hook.begin, hook.end) for hook in self.code_hooks if hook.added}

    def add_mem_read_hook(self, callback):
        return DummyHook()

    def add_mem_write_hook(self, callback):
        return DummyHook()


def make_server():
    return GdbServer(DummyEmulator(), 0, "127.0.0.1")


def test_supported_features_include_ida_process_queries():
    server = make_server()
    replies: list[bytes] = []
    server._reply = replies.append

    server._handle_command(b"qSupported:multiprocess+;xmlRegisters=i386")

    response = replies[0]
    assert b"qXfer:features:read+" in response
    assert b"qXfer:libraries:read+" in response
    assert b"qXfer:exec-file:read+" in response
    assert b"qXfer:threads:read+" in response
    assert b"qXfer:memory-map:read+" in response


def test_target_description_matches_native_x64_register_layout():
    response = make_server()._handle_xfer(b"qXfer:features:read:target.xml:0,4000")
    root = ElementTree.fromstring(response[1:])
    registers = root.findall(".//reg")

    assert response.startswith(b"l<?xml")
    assert root.findtext("architecture") == "i386:x86-64"
    assert root.findtext("osabi") == "Windows"
    assert len(registers) == 57
    assert sum(int(register.attrib["bitsize"]) for register in registers) == 4288
    assert any(register.attrib["name"] == "rip" for register in registers)


def test_library_list_uses_windows_gdb_segment_convention():
    response = make_server()._handle_xfer(b"qXfer:libraries:read::0,4000")

    assert response.startswith(b"l<library-list")
    assert b'name="C:\\sample.exe"' in response
    assert b'address="0x401000"' in response
    assert b"weird&amp;name.dll" in response
    assert b'address="0x70001000"' in response


def test_xfer_chunking_and_process_metadata():
    server = make_server()

    first = server._handle_xfer(b"qXfer:exec-file:read::0,4")
    second = server._handle_xfer(b"qXfer:exec-file:read::4,100")

    assert first == b"mC:\\s"
    assert second == b"lample.exe"
    assert server._handle_xfer(b"qXfer:exec-file:read:2a:0,100") == b"lC:\\sample.exe"


def test_packet_extraction_validates_checksum_across_fragmented_input():
    raw = _rsp_packet(b"qC")
    buffer = bytearray(raw[:-1])
    assert GdbServer._extract_packet(buffer) is None

    buffer.extend(raw[-1:])
    assert GdbServer._extract_packet(buffer) == (raw, b"qC", True)

    corrupt = bytearray(raw)
    corrupt[-1] = ord("0") if corrupt[-1] != ord("0") else ord("1")
    packet = GdbServer._extract_packet(corrupt)
    assert packet is not None and packet[2] is False

    trailing_escape = _rsp_packet(b"qC}")
    packet = GdbServer._extract_packet(bytearray(trailing_escape))
    assert packet is not None and packet[2] is False

    oversized_payload = b"q" * (_PACKET_SIZE + 1)
    oversized = _rsp_packet(oversized_payload)
    packet = GdbServer._extract_packet(bytearray(oversized))
    assert packet is not None and packet[2] is False


def test_interrupt_during_resume_transition_is_preserved():
    server = make_server()
    server.emu.emu_eng = SimpleNamespace(stop=lambda: None)
    server._running = True

    server._interrupt()

    assert not server.begin_run(ResumeAction())
    reason = server.finish_run(ResumeAction())
    assert reason is not None
    assert reason.signal == 2


def test_instruction_and_memory_hooks_are_enabled_only_when_needed():
    server = make_server()
    server._reply = lambda payload: None
    server._install_hooks()

    assert not server._code_hook.enabled
    assert not server._read_hook.enabled
    assert not server._write_hook.enabled

    server._change_breakpoint(b"Z0,1000,1")
    assert server.emu.code_hook_ranges() == {(0x1000, 0x1000)}
    server._change_breakpoint(b"z0,1000,1")
    assert server.emu.code_hook_ranges() == set()

    # A watch stop happens at the next instruction, so watchpoints hook all code.
    server._change_breakpoint(b"Z0,1000,1")
    server._change_breakpoint(b"Z4,2000,4")
    assert server.emu.code_hook_ranges() == {(1, 0)}
    assert server._read_hook.enabled
    assert server._write_hook.enabled
    server._change_breakpoint(b"z4,2000,4")
    assert server.emu.code_hook_ranges() == {(0x1000, 0x1000)}
    assert not server._read_hook.enabled
    assert not server._write_hook.enabled


def test_overlapping_breakpoints_share_one_code_hook():
    server = make_server()
    server._reply = lambda payload: None
    server._install_hooks()

    for packet in (b"Z0,1000,1", b"Z1,1000,1", b"Z1,1000,10", b"Z0,1010,1", b"Z0,2000,1"):
        server._change_breakpoint(packet)
    assert server.emu.code_hook_ranges() == {(0x1000, 0x1010), (0x2000, 0x2000)}

    server._change_breakpoint(b"z1,1000,10")
    assert server.emu.code_hook_ranges() == {(0x1000, 0x1000), (0x1010, 0x1010), (0x2000, 0x2000)}


def test_access_watchpoint_does_not_clobber_write_watchpoint():
    server = make_server()
    replies: list[bytes] = []
    server._reply = replies.append

    server._change_breakpoint(b"Z4,1000,4")
    server._change_breakpoint(b"Z2,1000,4")
    server._change_breakpoint(b"z4,1000,4")

    assert (0x1000, 4) not in server._access_watchpoints
    assert (0x1000, 4) in server._write_watchpoints
    assert replies == [b"OK", b"OK", b"OK"]


def test_access_watchpoint_reports_awatch_stop_reason():
    server = make_server()
    reasons: list[StopReason] = []
    server._access_watchpoints[(0x1000, 4)] = 4
    server._request_stop = reasons.append

    server._on_read(None, 0, 0x1001, 1, 0)

    assert len(reasons) == 1
    assert reasons[0].kind == "awatch"
    assert b"awatch:1001;" in server._stop_reply(reasons[0])


def test_module_change_requests_library_stop_reason():
    server = make_server()
    reasons: list[StopReason] = []
    server._request_stop = reasons.append

    server._on_module_change()

    assert len(reasons) == 1
    assert reasons[0].kind == "library"

    reply = server._stop_reply(reasons[0])
    assert reply.startswith(b"T05")
    assert b"library:;" in reply


def test_library_change_piggybacks_on_next_stop_reply_and_is_reported_once():
    server = make_server()
    server._library_list_changed = True

    breakpoint_reason = StopReason(kind="swbreak")
    first = server._stop_reply(breakpoint_reason)
    second = server._stop_reply(breakpoint_reason)

    assert b"swbreak:;" in first
    assert b"library:;" in first
    assert b"library:;" not in second


def test_module_change_listener_is_removed_when_session_closes():
    server = make_server()
    server.emu.module_change_listeners.append(server._on_module_change)

    server.close()

    assert server.emu.module_change_listeners == []


def test_x87_registers_use_full_80_bit_wire_format():
    emulator = DummyEmulator()
    emulator.emu_eng = SimpleNamespace(emu=Uc(UC_ARCH_X86, UC_MODE_64))
    server = GdbServer(emulator, 0, "127.0.0.1")
    st0_index = next(index for index, register in enumerate(server._registers) if register.name == "st0")
    wire_value = (3).to_bytes(8, "little") + (0x7FFF).to_bytes(2, "little")

    server._write_register_value(server._registers[st0_index], wire_value)

    assert server._read_register_value(st0_index) == wire_value


def test_xfer_escaping_respects_advertised_packet_size():
    server = make_server()
    server._executable_path = lambda: "$#}*" * 50000

    response = server._handle_xfer(b"qXfer:exec-file:read::0,ffff")
    encoded = response[:1] + _rsp_escape(response[1:])

    assert response.startswith(b"m")
    assert len(encoded) <= _PACKET_SIZE
    assert all(value not in encoded[1:] for value in b"$#*")


def test_hardware_breakpoint_range_hit_detection():
    server = make_server()
    reasons: list[StopReason] = []
    server._request_stop = reasons.append
    server._reply = lambda _payload: None
    server._install_hooks()
    server._change_breakpoint(b"Z1,401000,2d000")

    server._on_code(None, 0x401000, 1)
    server._on_code(None, 0x42DFFF, 1)
    server._on_code(None, 0x415000, 1)
    server._on_code(None, 0x42E000, 1)
    server._on_code(None, 0x400FFF, 1)

    assert len(reasons) == 3
    assert all(r.kind == "hwbreak" for r in reasons)


def test_change_breakpoint_survives_hook_error(caplog):
    server = make_server()
    replies: list[bytes] = []
    server._reply = replies.append

    def failing_refresh():
        raise RuntimeError("simulated Unicorn error")

    server._refresh_hooks = failing_refresh
    server._change_breakpoint(b"Z1,401000,2d000")

    assert replies == [b"E01"]
    assert any("breakpoint command failed" in r.message for r in caplog.records)


def test_read_memory_fills_advertised_packet_size():
    server = make_server()
    server.emu.mem_read = lambda address, size: bytes(range(256)) * (size // 256)
    replies: list[bytes] = []
    server._reply = replies.append

    server._read_memory(f"402000,{_PACKET_SIZE // 2:x}".encode())
    server._read_memory(f"402000,{_PACKET_SIZE // 2 + 1:x}".encode())

    assert len(replies[0]) == _PACKET_SIZE
    assert bytes.fromhex(replies[0].decode()) == bytes(range(256)) * (_PACKET_SIZE // 512)
    assert replies[1] == b"E01"


def test_software_and_hardware_breakpoints_at_one_address_are_separate():
    server = make_server()
    reasons: list[StopReason] = []
    server._request_stop = reasons.append
    server._reply = lambda _payload: None
    server._install_hooks()
    server._change_breakpoint(b"Z0,401000,1")
    server._change_breakpoint(b"Z1,401000,1")

    server._change_breakpoint(b"z0,401000,1")
    server._on_code(None, 0x401000, 1)

    assert [r.kind for r in reasons] == ["hwbreak"]


def test_vkill_replies_ok_and_k_replies_with_an_exit():
    server = make_server()
    replies: list[bytes] = []
    server._reply = replies.append

    assert server._handle_command(b"vKill;1").kill
    assert replies == [b"OK"]
    assert server._handle_command(b"k").kill
    assert replies == [b"OK", b"X09"]


def test_x87_control_registers_read_and_write_the_cpu_state():
    emulator = DummyEmulator()
    emulator.emu_eng = SimpleNamespace(emu=Uc(UC_ARCH_X86, UC_MODE_64))
    server = GdbServer(emulator, 0, "127.0.0.1")
    index = {register.name: i for i, register in enumerate(server._registers)}

    for name, value in (("fctrl", 0x27F), ("fstat", 0x3800), ("ftag", 0x7FFF), ("fioff", 0x401000)):
        server._write_register_value(server._registers[index[name]], value.to_bytes(4, "little"))
        assert server._read_register_value(index[name]) == value.to_bytes(4, "little")


def test_x87_instruction_offset_above_4gb_fits_its_slot():
    emulator = DummyEmulator()
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x180001000, 0x1000)
    uc.mem_write(0x180001000, b"\xd9\xe8")
    uc.emu_start(0x180001000, 0x180001002)
    emulator.emu_eng = SimpleNamespace(emu=uc)
    server = GdbServer(emulator, 0, "127.0.0.1")
    fioff = next(i for i, register in enumerate(server._registers) if register.name == "fioff")

    assert server._read_register_value(fioff) == (0x80001000).to_bytes(4, "little")


def test_x87_operand_pointer_and_segments_come_from_the_cpu_state():
    emulator = DummyEmulator()
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(0x1000, 0x2000)
    uc.mem_write(0x1000, b"\xd9\x04\x25\x00\x20\x00\x00")  # fld dword [0x2000]
    uc.reg_write(UC_X86_REG_DS, 0x2B)
    uc.emu_start(0x1000, 0x1007)
    emulator.emu_eng = SimpleNamespace(emu=uc)
    server = GdbServer(emulator, 0, "127.0.0.1")
    index = {register.name: i for i, register in enumerate(server._registers)}

    assert server._read_register_value(index["foseg"]) == (0x2B).to_bytes(4, "little")
    assert server._read_register_value(index["fooff"]) == (0x2000).to_bytes(4, "little")

    for name, value in (("fiseg", 0x33), ("foseg", 0x53), ("fooff", 0x3000)):
        server._write_register_value(server._registers[index[name]], value.to_bytes(4, "little"))
        assert server._read_register_value(index[name]) == value.to_bytes(4, "little")


def test_breakpoint_of_kind_zero_is_one_byte():
    server = make_server()
    reasons: list[StopReason] = []
    server._request_stop = reasons.append
    replies: list[bytes] = []
    server._reply = replies.append
    server._install_hooks()

    server._change_breakpoint(b"Z1,401000,0")
    assert server.emu.code_hook_ranges() == {(0x401000, 0x401000)}
    server._on_code(None, 0x401000, 1)
    server._change_breakpoint(b"z1,401000,0")
    assert server.emu.code_hook_ranges() == set()
    # A watchpoint of length 0 watches nothing.
    server._change_breakpoint(b"Z2,401000,0")

    assert [r.kind for r in reasons] == ["hwbreak"]
    assert replies == [b"OK", b"OK", b"E01"]
