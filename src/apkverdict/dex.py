"""Minimal, defensive DEX reader: string table and type names only.

We never execute or fully disassemble code. The string table and the list of
declared type names are enough for indicator, tracker and obfuscation
analysis, and they can be read with strict bounds checking.
"""

from __future__ import annotations

import struct

_MAX_STRINGS = 400_000
_MAX_STRING_BYTES = 65_536


class DexError(ValueError):
    """Raised when a DEX file is malformed."""


def _uleb128(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if offset >= len(data):
            raise DexError("truncated ULEB128 in DEX")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
    raise DexError("ULEB128 value too long in DEX")


def dex_strings(data: bytes, limit: int = _MAX_STRINGS) -> list[str]:
    """Return the DEX string table (MUTF-8 decoded leniently)."""
    if len(data) < 112 or not data.startswith(b"dex\n"):
        raise DexError("not a DEX file")
    string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
    if string_ids_size > limit:
        string_ids_size = limit
    strings: list[str] = []
    for i in range(string_ids_size):
        entry = string_ids_off + i * 4
        if entry + 4 > len(data):
            break
        data_off = struct.unpack_from("<I", data, entry)[0]
        try:
            _utf16_len, pos = _uleb128(data, data_off)
        except DexError:
            continue
        end = data.find(b"\x00", pos, min(len(data), pos + _MAX_STRING_BYTES))
        if end == -1:
            continue
        raw = data[pos:end]
        # MUTF-8 encodes NUL as 0xC0 0x80; a plain UTF-8 decode with
        # replacement is sufficient for indicator matching.
        strings.append(raw.decode("utf-8", errors="replace"))
    return strings


def dex_type_names(data: bytes, strings: list[str]) -> list[str]:
    """Return declared type descriptors such as ``Lcom/example/App;``."""
    if len(data) < 112 or not data.startswith(b"dex\n"):
        raise DexError("not a DEX file")
    type_ids_size, type_ids_off = struct.unpack_from("<II", data, 64)
    names: list[str] = []
    for i in range(min(type_ids_size, _MAX_STRINGS)):
        entry = type_ids_off + i * 4
        if entry + 4 > len(data):
            break
        descriptor_idx = struct.unpack_from("<I", data, entry)[0]
        if descriptor_idx < len(strings):
            names.append(strings[descriptor_idx])
    return names
