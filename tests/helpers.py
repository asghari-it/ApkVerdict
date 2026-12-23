"""Synthetic APK builder for tests: real binary AXML + minimal DEX."""

from __future__ import annotations

import io
import struct
import zipfile


def _utf8_len(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    return bytes([0x80 | (value >> 8), value & 0xFF])


def build_axml(root: tuple) -> bytes:
    """Build binary Android XML from (tag, attrs, children) tuples."""
    strings: list[str] = []

    def intern(text: str) -> int:
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    def collect(node: tuple) -> None:
        tag, attrs, children = node
        intern(tag)
        for key, value in attrs.items():
            intern(key)
            if isinstance(value, str):
                intern(value)
        for child in children:
            collect(child)

    collect(root)

    # String pool chunk (UTF-8)
    offsets: list[int] = []
    blob = b""
    for text in strings:
        offsets.append(len(blob))
        encoded = text.encode("utf-8")
        blob += _utf8_len(len(text)) + _utf8_len(len(encoded)) + encoded + b"\x00"
    while len(blob) % 4:
        blob += b"\x00"
    strings_start = 28 + 4 * len(strings)
    pool_size = strings_start + len(blob)
    pool = struct.pack(
        "<HHIIIIII", 0x0001, 28, pool_size, len(strings), 0, 1 << 8,
        strings_start, 0,
    )
    pool += b"".join(struct.pack("<I", o) for o in offsets)
    pool += blob

    chunks = [pool]

    def emit(node: tuple) -> None:
        tag, attrs, children = node
        attr_bytes = b""
        for key, value in attrs.items():
            if isinstance(value, bool):
                raw, vtype, data = 0xFFFFFFFF, 0x12, int(value)
            elif isinstance(value, int):
                raw, vtype, data = 0xFFFFFFFF, 0x10, value & 0xFFFFFFFF
            else:
                raw, vtype, data = intern(str(value)), 0x03, intern(str(value))
            attr_bytes += struct.pack(
                "<IIIHBBI", 0xFFFFFFFF, intern(key), raw, 8, 0, vtype, data
            )
        size = 36 + len(attr_bytes)
        chunks.append(struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102, 16, size, 0, 0xFFFFFFFF, 0xFFFFFFFF, intern(tag),
            20, 20, len(attrs), 0, 0, 0,
        ) + attr_bytes)
        for child in children:
            emit(child)
        chunks.append(struct.pack(
            "<HHIIIII", 0x0103, 16, 24, 0, 0xFFFFFFFF, 0xFFFFFFFF, intern(tag)
        ))

    emit(root)
    body = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _uleb128(value: int) -> bytes:
    out = b""
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out += bytes([byte | 0x80])
        else:
            out += bytes([byte])
            return out


def build_dex(strings: list[str], type_names: list[str] | None = None) -> bytes:
    type_names = type_names or []
    all_strings = list(strings)
    for name in type_names:
        if name not in all_strings:
            all_strings.append(name)
    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(all_strings)
    data_off = type_ids_off + 4 * len(type_names)
    data = b""
    string_offsets = []
    for text in all_strings:
        string_offsets.append(data_off + len(data))
        encoded = text.encode("utf-8")
        data += _uleb128(len(text)) + encoded + b"\x00"
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, data_off + len(data))  # file_size
    struct.pack_into("<I", header, 36, header_size)
    struct.pack_into("<I", header, 40, 0x12345678)  # endian tag
    struct.pack_into("<II", header, 56, len(all_strings), string_ids_off)
    struct.pack_into("<II", header, 64, len(type_names), type_ids_off)
    body = b"".join(struct.pack("<I", o) for o in string_offsets)
    body += b"".join(
        struct.pack("<I", all_strings.index(name)) for name in type_names
    )
    return bytes(header) + body + data


def build_apk(
    package: str = "com.example.app",
    label: str = "Example",
    permissions: list[str] | None = None,
    dex_strings: list[str] | None = None,
    type_names: list[str] | None = None,
    version_name: str = "1.0",
    version_code: int = 1,
    debuggable: bool = False,
    extra_files: dict[str, bytes] | None = None,
    signed: bool = False,
) -> bytes:
    permissions = permissions or []
    children: list[tuple] = [
        ("uses-sdk", {"minSdkVersion": 24, "targetSdkVersion": 35}, []),
    ]
    for permission in permissions:
        children.append(("uses-permission", {"name": permission}, []))
    children.append((
        "application",
        {"label": label, "debuggable": debuggable, "allowBackup": False},
        [("activity", {"name": ".MainActivity", "exported": True}, [])],
    ))
    manifest = build_axml((
        "manifest",
        {"package": package, "versionName": version_name,
         "versionCode": version_code},
        children,
    ))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr(
            "classes.dex", build_dex(dex_strings or [], type_names or [])
        )
        for name, content in (extra_files or {}).items():
            archive.writestr(name, content)
        if signed:
            # Presence of a v1 signature file is what the analyzer
            # reports as scheme "v1"; calibration tests need a signed
            # app so the unsigned finding does not mask the verdict.
            archive.writestr("META-INF/CERT.RSA", b"synthetic-signature")
    return buffer.getvalue()
