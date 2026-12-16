"""
Host modules of the Windows API sets.

``resources/win32/apisets.json`` records the API set schema of one Windows build: for each API set,
the module that implements it. ``ApiSetSchema`` defines the file format, and
``scripts/gen_api_set_schema.py`` generates the file from an apisetschema.dll.
"""

from __future__ import annotations

from functools import cache
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

API_SET_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "resources" / "win32" / "apisets.json"


class ApiSetSchema(BaseModel):
    """The default host module of each API set in one apisetschema.dll."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    file: str = Field(min_length=1, description="File name of the source binary, `apisetschema.dll`.")
    timestamp: int = Field(ge=0, description="TimeDateStamp from the PE file header.")
    size_of_image: int = Field(gt=0, description="SizeOfImage from the PE optional header.")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$", description="SHA-256 of the source binary, in lower-case hex.")
    hosts: dict[str, str] = Field(
        description=(
            "Lower-case stem of the default host module, by the key of the API set that `get_api_set_key` gives, "
            "for example `api-ms-win-core-synch-l1-2`: `kernelbase`. An API set without a default host is not in "
            "the map."
        )
    )

    @field_validator("hosts")
    @classmethod
    def _check_hosts(cls, value: dict[str, str]) -> dict[str, str]:
        for key, host in value.items():
            if key != key.lower() or not key.startswith(("api-", "ext-")):
                raise ValueError(f"API set key {key!r} is not lower case or has no api- or ext- prefix")
            if not host or host != host.lower():
                raise ValueError(f"host {host!r} of {key!r} is not a lower-case file stem")
        return value


def get_api_set_key(name: str) -> str:
    """
    Get the key of an API set name in the schema: the lower-case name without `.dll` and its last version number.

    Windows matches an API set by this key, so `api-ms-win-core-synch-l1-2-0` and `api-ms-win-core-synch-l1-2-1`
    are the same set.
    """
    return name.lower().removesuffix(".dll").rpartition("-")[0]


@cache
def get_api_set_schema() -> ApiSetSchema:
    return ApiSetSchema.model_validate_json(API_SET_SCHEMA_PATH.read_text())


def get_api_set_host(name: str) -> str | None:
    """Get the default host module of an API set, or None if the schema has no API set with this name."""
    return get_api_set_schema().hosts.get(get_api_set_key(name))
