# Windows API data

The build generates two signature files, which are not committed. `win32json_signatures.json.gz` holds function prototypes, enums and structs from win32metadata (`deps/win32json`, via `scripts/gen_win32_signatures.py`). `phnt_signatures.json.gz` holds native API prototypes from phnt (`deps/phnt`, via `scripts/gen_phnt_signatures.py`).

`exports/` holds the physical export tables of real Windows modules, with names, ordinals and forwarders. It is maintained by hand. See `exports/README.md`.

`apisets.json` maps each API set to its default host module. `scripts/gen_api_set_schema.py` generates it from an `apisetschema.dll`. The committed file comes from the `apisetschema.dll` in the [sogen](https://github.com/momo5502/sogen) emulation root, the same root as the export manifests. Its SHA-256 matches the build 10.0.26100.7309 file of Windows 11 24H2 and Windows Server 2025 in [Winbindex](https://winbindex.m417z.com). An API set without a default host in this schema is not in the file.
