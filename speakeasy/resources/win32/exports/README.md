# Export manifests

Each `<arch>/<module>.json` file records the export directory of one real Windows binary. When a module has a manifest, speakeasy builds the export table of its synthetic module from the manifest names and ordinals.

The binaries come from the emulation root of [sogen](https://github.com/momo5502/sogen) (`root.zip`), which sogen collects from a GitHub Actions Windows Server 2025 runner, build 10.0.26100. The `x64` files come from `Windows\System32` and the `x86` files from `Windows\SysWOW64`. The root holds only a subset of the system modules: it has no `ntoskrnl.exe`, no `drivers\*.sys` and no `mfc42.dll`. For `mfc42` and `mfc42u`, the files in [`../ordinals`](../ordinals/README.md) give the names of the ordinals. The root also has no `msi.dll`, so the `msi` files come from the `msi.dll` of Windows 11 24H2 (file version 5.0.26100.7309, build 10.0.26100) on the Microsoft symbol server. The `msvbvm60` file comes from `msvbvm60.dll`, the Visual Basic 6 runtime (file version 6.00.9848), on the Microsoft symbol server. Windows 10 1809 to Windows 11 25H2 have this file in `Windows\SysWOW64`. The DLL is 32-bit only, so there is no `x64` file for it. The SHA-256 of each file matches [Winbindex](https://winbindex.m417z.com).

The files were extracted once with `pefile`, from every PE file in those directories that has an export directory. The extraction followed these rules:

1. `module` is the lower-case file stem. It is also the file name.
2. An export address table entry with RVA 0 is skipped.
3. A forwarded export keeps its forwarder string, for example `NTDLL.RtlAcquireSRWLockExclusive`.
4. `kind` is `data` when the RVA is in a section without `IMAGE_SCN_MEM_EXECUTE`. Otherwise it is `function`.
5. Exports are sorted by ordinal, then by name. Each export is on its own line, so diffs stay small.

`export_name` is the Name field of the export directory, for example `KERNEL32.dll`. Speakeasy writes it into the export directory of the synthetic module, because some code finds a module by this name.

There are no files for the CRT modules other than `msvcrt` (`ucrtbase`, `vcruntime*`, `msvcp*`, `msvcr*`, `crtdll`). Speakeasy maps those names to `msvcrt` before it looks for a manifest.

Speakeasy also maps `sspicli` to `secur32` before it looks for a manifest, so it does not build a module from the `sspicli` files. The two DLLs number their exports differently. For an import by ordinal from `sspicli`, speakeasy gets the name from the `sspicli` file and looks up this name in `secur32`.

Speakeasy writes the forwarder strings into the synthetic module only for `wsock32`. For the other files, a forwarded export is an export of the module itself. See `doc/unified-api-addresses.md`.

There is no generator script. To add or correct a module, edit its file or write a new one with the same format:

```json
{
  "module": "ws2_32",
  "file": "ws2_32.dll",
  "export_name": "WS2_32.dll",
  "arch": "x86",
  "file_version": "10.0.26100.32684",
  "timestamp": 314141788,
  "size_of_image": 397312,
  "sha256": "4241d922af646020cac603d7ce1e1e8046f0bfbe751d016aa40ba8127b68f171",
  "exports": [
    {"ordinal": 1, "name": "accept"},
    {"ordinal": 2, "name": "bind"}
  ]
}
```

An export can also have `"forwarder": "<DLL>.<name>"` or `"forwarder": "<DLL>.#<ordinal>"`, and `"kind": "data"`. An export with only an ordinal has no `name`. `timestamp`, `size_of_image` and `sha256` identify the source binary. With `timestamp` and `size_of_image`, the binary can be downloaded again from the Microsoft symbol server. The pydantic models `ExportManifest` and `ManifestExport` in `speakeasy/windows/export_manifest.py` define the format and describe each field. Speakeasy validates a file through these models when it loads it. `tests/test_export_manifests.py` validates every file, and checks that every handler ordinal matches the manifest of its module.
