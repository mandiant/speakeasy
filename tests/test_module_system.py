from speakeasy import Speakeasy
from speakeasy.windows.win32 import Win32Emulator


def test_get_mod_from_addr_finds_primary_module(config, load_test_bin):
    se = Speakeasy(config=config)
    try:
        module = se.load_module(data=load_test_bin("dll_test_x86.dll.xz"))
        found = se.emu.get_mod_from_addr(module.base + 0x100)
    finally:
        se.shutdown()

    assert found is module


def test_get_mod_from_addr_excludes_the_end_of_the_current_module(config, load_test_bin):
    se = Speakeasy(config=config)
    try:
        module = se.load_module(data=load_test_bin("dll_test_x86.dll.xz"))
        se.emu.curr_mod = module
        end = module.base + module.image_size
        last = se.emu.get_mod_from_addr(end - 1)
        past_end = se.emu.get_mod_from_addr(end)
    finally:
        se.shutdown()

    assert last is module
    assert past_end is not module


def test_win32_shellcode_peb_uses_mapped_user_modules(config):
    config["limits"]["instructions"] = 1
    se = Speakeasy(config=config)
    try:
        sc_addr = se.load_shellcode(data=b"\x90\x90", arch="amd64")
        se.run_shellcode(sc_addr)
        emu = se.emu
        assert isinstance(emu, Win32Emulator)
        peb_mods = emu.get_peb_modules()
        peb_names = {mod.name.lower() for mod in peb_mods}
        loaded_names = {mod.name.lower() for mod in emu.modules}
        mapped_headers = [emu.mem_read(mod.base, 2) for mod in peb_mods]
    finally:
        se.shutdown()

    system_names = {mod["name"].lower() for mod in config["modules"]["system"]}
    assert system_names <= loaded_names
    assert system_names.isdisjoint(peb_names)
    assert {"main", "ntdll", "kernel32", "kernelbase", "wininet"} <= peb_names
    assert all(header == b"MZ" for header in mapped_headers)


def test_core_loader_entries_use_the_windows_base_names():
    se = Speakeasy()
    try:
        se.run_shellcode(se.load_shellcode(data=b"\xc3", arch="amd64"))
        entries = se.emu.get_current_process().ldr_entries
        names = [se.read_mem_string(entry.object.BaseDllName.Buffer, width=2) for entry in entries]
    finally:
        se.shutdown()

    assert names[1:4] == ["ntdll.dll", "KERNEL32.DLL", "KERNELBASE.dll"]
