#!/usr/bin/env python3
"""
Generate the API set hosts file from a Windows apisetschema.dll.

The file maps each API set to the default host module that the schema of the DLL gives. Only schema
version 6 (Windows 10 and later) is supported. ``ApiSetSchema`` in
``speakeasy/windows/api_set_schema.py`` defines the output format.

Usage::

    python scripts/gen_api_set_schema.py <path to apisetschema.dll>
"""

import argparse
import hashlib
import json
import ntpath
import struct
import sys
from pathlib import Path

import pefile

from speakeasy.windows.api_set_schema import API_SET_SCHEMA_PATH, ApiSetSchema, get_api_set_key

# API_SET_NAMESPACE: Version, Size, Flags, Count, EntryOffset, HashOffset, HashFactor
NAMESPACE = struct.Struct("<7I")
# API_SET_NAMESPACE_ENTRY: Flags, NameOffset, NameLength, HashedLength, ValueOffset, ValueCount
ENTRY = struct.Struct("<6I")
# API_SET_VALUE_ENTRY: Flags, NameOffset, NameLength, ValueOffset, ValueLength
VALUE = struct.Struct("<5I")


def get_hosts(data: bytes) -> dict[str, str]:
    """
    Get the default host module stem of each API set in the .apiset section data.

    Raises:
        ValueError: if the schema version is not 6, or an entry has an unexpected hashed name.
    """

    def text(offset: int, length: int) -> str:
        return data[offset : offset + length].decode("utf-16le")

    version, _, _, count, entry_offset, _, _ = NAMESPACE.unpack_from(data, 0)
    if version != 6:
        raise ValueError(f"unsupported API set schema version {version}")

    hosts: dict[str, str] = {}
    for index in range(count):
        _, name_offset, name_length, hashed_length, value_offset, value_count = ENTRY.unpack_from(
            data, entry_offset + index * ENTRY.size
        )
        name = text(name_offset, name_length).lower()
        key = text(name_offset, hashed_length).lower()
        if key != get_api_set_key(name):
            raise ValueError(f"hashed name {key!r} of {name!r} does not end before the last version number")
        for value_index in range(value_count):
            _, _, importer_length, host_offset, host_length = VALUE.unpack_from(
                data, value_offset + value_index * VALUE.size
            )
            if importer_length == 0 and host_length:
                hosts[key] = ntpath.splitext(text(host_offset, host_length))[0].lower()
                break
    return dict(sorted(hosts.items()))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("schema", type=Path, help="path to apisetschema.dll")
    ap.add_argument("--output", type=Path, default=API_SET_SCHEMA_PATH, help="output .json path")
    args = ap.parse_args(argv)

    raw = args.schema.read_bytes()
    pe = pefile.PE(data=raw)
    section = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".apiset")
    schema = ApiSetSchema(
        file=args.schema.name.lower(),
        timestamp=pe.FILE_HEADER.TimeDateStamp,
        size_of_image=pe.OPTIONAL_HEADER.SizeOfImage,
        sha256=hashlib.sha256(raw).hexdigest(),
        hosts=get_hosts(section.get_data()),
    )
    args.output.write_text(json.dumps(schema.model_dump(), indent=2) + "\n")
    print(f"wrote {args.output}: {len(schema.hosts)} API sets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
