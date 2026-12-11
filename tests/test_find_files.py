from types import SimpleNamespace

import pytest

from speakeasy.config import FilesystemConfig, ModulesConfig, ProcessEnvironmentConfig, SpeakeasyConfig
from speakeasy.windows.fileman import FileManager

pytestmark = pytest.mark.fast


def make_file_manager(file_entries):
    cfg = SpeakeasyConfig(
        filesystem=FilesystemConfig.model_validate({"files": file_entries}),
        modules=ModulesConfig(user=[], system=[]),
        process=ProcessEnvironmentConfig(command_line=""),
    )
    emu = SimpleNamespace(arch=0)
    return FileManager(cfg, emu)


@pytest.fixture()
def fm():
    return make_file_manager(
        [
            {"mode": "full_path", "emu_path": emu_path, "byte_fill": {"byte": "0x00", "size": 0}}
            for emu_path in (
                "c:\\programdata\\mydir\\myfile.bin",
                "c:\\Windows\\system32\\cmd.exe",
                "c:\\Windows\\system32\\svchost.exe",
                "c:\\pagefile.sys",
            )
        ]
    )


def test_root_wildcard_marks_dirs_correctly(fm):
    results = {name: is_dir for name, is_dir in fm.find_matching_entries("C:\\*")}
    assert results["programdata"] is True
    assert results["windows"] is True
    assert results["pagefile.sys"] is False


def test_subdirectory_wildcard(fm):
    results = list(fm.find_matching_entries("c:\\Windows\\system32\\*"))
    names = {name for name, _ in results}
    assert "cmd.exe" in names
    assert "svchost.exe" in names
    assert len(results) == 2


def test_extension_pattern(fm):
    results = list(fm.find_matching_entries("c:\\Windows\\system32\\*.exe"))
    names = {name for name, _ in results}
    assert "cmd.exe" in names
    assert "svchost.exe" in names


def test_no_match(fm):
    results = list(fm.find_matching_entries("D:\\*"))
    assert results == []


def test_deduplicates_directories(fm):
    results = list(fm.find_matching_entries("c:\\Windows\\*"))
    dir_names = [name for name, is_dir in results if is_dir]
    assert dir_names.count("system32") == 1


def test_case_insensitive(fm):
    results_upper = {name for name, _ in fm.find_matching_entries("C:\\WINDOWS\\*")}
    results_lower = {name for name, _ in fm.find_matching_entries("c:\\windows\\*")}
    assert results_upper == results_lower


@pytest.mark.parametrize("ext", ["EXE", ".exe"])
def test_by_ext_entry_matches_regardless_of_case_and_dot(ext):
    fm = make_file_manager([{"mode": "by_ext", "ext": ext, "byte_fill": {"byte": "0x41", "size": 4}}])
    entry = fm.get_emu_file("c:\\temp\\a.exe")
    assert entry is not None
    assert entry.mode == "by_ext"


@pytest.mark.parametrize(
    ("byte", "data"),
    [("0x41", b"AA"), ("41", b"AA"), ("0xff", b"\xff\xff"), ("FF", b"\xff\xff"), ("0", b"\x00\x00")],
)
def test_byte_fill_file_has_the_byte(byte, data):
    fm = make_file_manager([{"mode": "default", "byte_fill": {"byte": byte, "size": 2}}])
    assert fm.get_file_by_path("c:\\temp\\a.bin").get_data() == data
