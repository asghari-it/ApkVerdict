"""Parser for Android binary XML (the compiled ``AndroidManifest.xml``).

Implemented from the AXML format specification using only the standard
library. The parser is defensive: every offset and length is bounds-checked,
string-pool sizes are capped, and malformed input raises :class:`AxmlError`
instead of crashing or looping forever. Nothing in the input is executed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

# Chunk types (ResChunk_header.type)
_CHUNK_STRING_POOL = 0x0001
_CHUNK_RESOURCE_MAP = 0x0180
_CHUNK_START_NAMESPACE = 0x0100
_CHUNK_END_NAMESPACE = 0x0101
_CHUNK_START_ELEMENT = 0x0102
_CHUNK_END_ELEMENT = 0x0103
_CHUNK_CDATA = 0x0104

# String pool flags
_UTF8_FLAG = 1 << 8

# Typed value types (Res_value.dataType)
_TYPE_REFERENCE = 0x01
_TYPE_ATTRIBUTE = 0x02
_TYPE_STRING = 0x03
_TYPE_FLOAT = 0x04
_TYPE_INT_DEC = 0x10
_TYPE_INT_HEX = 0x11
_TYPE_BOOLEAN = 0x12

_MAX_STRINGS = 200_000
_MAX_STRING_BYTES = 1_000_000
_MAX_ELEMENTS = 50_000
_MAX_DEPTH = 128


class AxmlError(ValueError):
    """Raised when binary XML is malformed or unsupported."""


@dataclass
class Element:
    """One element of the parsed manifest tree."""

    tag: str
    attributes: dict[str, object] = field(default_factory=dict)
    children: list[Element] = field(default_factory=list)

    def find_all(self, tag: str) -> list[Element]:
        """Return every descendant (including self) with the given tag."""
        found: list[Element] = []
        stack = [self]
        while stack:
            node = stack.pop()
            if node.tag == tag:
                found.append(node)
            stack.extend(reversed(node.children))
        return found

    def attr(self, name: str, default: object = None) -> object:
        return self.attributes.get(name, default)


class _Reader:
    """Bounds-checked little-endian cursor over a bytes buffer."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def u8(self, offset: int) -> int:
        self._check(offset, 1)
        return self.data[offset]

    def u16(self, offset: int) -> int:
        self._check(offset, 2)
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset: int) -> int:
        self._check(offset, 4)
        return struct.unpack_from("<I", self.data, offset)[0]

    def i32(self, offset: int) -> int:
        self._check(offset, 4)
        return struct.unpack_from("<i", self.data, offset)[0]

    def _check(self, offset: int, size: int) -> None:
        if offset < 0 or offset + size > len(self.data):
            raise AxmlError(
                f"unexpected end of binary XML at offset {offset} "
                f"(file is {len(self.data)} bytes)"
            )


def _read_utf8_length(reader: _Reader, offset: int) -> tuple[int, int]:
    """Decode the 1-or-2 byte length prefix used in UTF-8 string pools."""
    first = reader.u8(offset)
    if first & 0x80:
        second = reader.u8(offset + 1)
        return ((first & 0x7F) << 8) | second, offset + 2
    return first, offset + 1


def _parse_string_pool(reader: _Reader, start: int, size: int) -> list[str]:
    if size < 28:
        raise AxmlError("string pool chunk is too small")
    string_count = reader.u32(start + 8)
    # style_count = reader.u32(start + 12)  # styles are not needed here
    flags = reader.u32(start + 16)
    strings_start = reader.u32(start + 20)
    if string_count > _MAX_STRINGS:
        raise AxmlError(f"string pool declares {string_count} strings; refusing")
    offsets_base = start + 28
    strings_base = start + strings_start
    utf8 = bool(flags & _UTF8_FLAG)
    strings: list[str] = []
    for index in range(string_count):
        rel = reader.u32(offsets_base + index * 4)
        pos = strings_base + rel
        if pos >= start + size:
            raise AxmlError("string offset points outside the string pool")
        if utf8:
            # Two length prefixes: UTF-16 length, then UTF-8 byte length.
            _, pos = _read_utf8_length(reader, pos)
            byte_len, pos = _read_utf8_length(reader, pos)
            if byte_len > _MAX_STRING_BYTES:
                raise AxmlError("string in pool is unreasonably large")
            raw = reader.data[pos : pos + byte_len]
            if len(raw) != byte_len:
                raise AxmlError("truncated UTF-8 string in pool")
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            length = reader.u16(pos)
            pos += 2
            if length & 0x8000:
                length = ((length & 0x7FFF) << 16) | reader.u16(pos)
                pos += 2
            if length > _MAX_STRING_BYTES // 2:
                raise AxmlError("string in pool is unreasonably large")
            raw = reader.data[pos : pos + length * 2]
            if len(raw) != length * 2:
                raise AxmlError("truncated UTF-16 string in pool")
            strings.append(raw.decode("utf-16-le", errors="replace"))
    return strings


def _typed_value(reader: _Reader, offset: int, strings: list[str]) -> object:
    """Decode a Res_value (size:u16, res0:u8, dataType:u8, data:u32)."""
    data_type = reader.u8(offset + 3)
    data = reader.u32(offset + 4)
    if data_type == _TYPE_STRING:
        if data < len(strings):
            return strings[data]
        return ""
    if data_type == _TYPE_BOOLEAN:
        return data != 0
    if data_type in (_TYPE_INT_DEC, _TYPE_INT_HEX):
        return reader.i32(offset + 4)
    if data_type == _TYPE_FLOAT:
        return struct.unpack_from("<f", reader.data, offset + 4)[0]
    if data_type in (_TYPE_REFERENCE, _TYPE_ATTRIBUTE):
        # Resource reference such as @2131234567 (app label/icon). Keep the id
        # so callers can tell "reference" apart from a literal string.
        return f"@{data}"
    return data


def parse_axml(data: bytes) -> Element:
    """Parse binary Android XML and return the root element.

    Raises :class:`AxmlError` with a human-readable reason on bad input.
    Plain-text XML (some test fixtures) is also accepted via a fallback.
    """
    if not data:
        raise AxmlError("manifest is empty")
    if data.lstrip()[:1] == b"<":
        return _parse_plain_xml(data)
    reader = _Reader(data)
    if len(data) < 8:
        raise AxmlError("manifest is too small to be binary XML")
    file_type = reader.u16(0)
    if file_type != 0x0003:  # RES_XML_TYPE
        raise AxmlError(f"not binary Android XML (type 0x{file_type:04x})")

    strings: list[str] = []
    root: Element | None = None
    stack: list[Element] = []
    element_count = 0
    offset = reader.u16(2)  # header size of the file chunk
    if offset < 8:
        offset = 8
    while offset + 8 <= len(data):
        chunk_type = reader.u16(offset)
        header_size = reader.u16(offset + 2)
        chunk_size = reader.u32(offset + 4)
        if chunk_size < 8 or offset + chunk_size > len(data) + 8:
            raise AxmlError(f"corrupt chunk at offset {offset}")
        chunk_size = min(chunk_size, len(data) - offset)

        if chunk_type == _CHUNK_STRING_POOL:
            strings = _parse_string_pool(reader, offset, chunk_size)
        elif chunk_type == _CHUNK_START_ELEMENT:
            element_count += 1
            if element_count > _MAX_ELEMENTS:
                raise AxmlError("manifest declares too many elements; refusing")
            if len(stack) >= _MAX_DEPTH:
                raise AxmlError("manifest nesting is too deep; refusing")
            element = _parse_start_element(reader, offset, header_size, strings)
            if stack:
                stack[-1].children.append(element)
            elif root is None:
                root = element
            stack.append(element)
        elif chunk_type == _CHUNK_END_ELEMENT:
            if stack:
                stack.pop()
        # Namespace, resource-map and CDATA chunks need no handling here.
        offset += chunk_size

    if root is None:
        raise AxmlError("no root element found in manifest")
    return root


def _string_at(strings: list[str], index: int) -> str:
    if index == 0xFFFFFFFF or index >= len(strings):
        return ""
    return strings[index]


def _parse_start_element(
    reader: _Reader, offset: int, header_size: int, strings: list[str]
) -> Element:
    # ResXMLTree_node (16 bytes) + ResXMLTree_attrExt (20 bytes)
    base = offset + 16
    name_index = reader.u32(base + 4)
    attribute_start = reader.u16(base + 8)
    attribute_size = reader.u16(base + 10)
    attribute_count = reader.u16(base + 12)
    if attribute_size < 20:
        attribute_size = 20
    tag = _string_at(strings, name_index)
    attributes: dict[str, object] = {}
    attr_base = base + attribute_start
    for i in range(attribute_count):
        pos = attr_base + i * attribute_size
        # ResXMLTree_attribute: ns, name, rawValue, Res_value typedValue
        attr_name = _string_at(strings, reader.u32(pos + 4))
        raw_value_index = reader.u32(pos + 8)
        if raw_value_index != 0xFFFFFFFF:
            value: object = _string_at(strings, raw_value_index)
        else:
            value = _typed_value(reader, pos + 12, strings)
        if attr_name:
            attributes[attr_name] = value
    return Element(tag=tag, attributes=attributes)


def _parse_plain_xml(data: bytes) -> Element:
    """Fallback for plain-text manifests (fixtures and rare tooling output)."""
    import xml.etree.ElementTree as ET

    try:
        root = ET.fromstring(data.decode("utf-8", errors="replace"))
    except ET.ParseError as exc:
        raise AxmlError(f"manifest is neither binary nor valid XML: {exc}") from exc

    def convert(node: ET.Element) -> Element:
        attrs: dict[str, object] = {}
        for key, value in node.attrib.items():
            short = key.rsplit("}", 1)[-1]
            if value in ("true", "false"):
                attrs[short] = value == "true"
            elif value.lstrip("-").isdigit():
                attrs[short] = int(value)
            else:
                attrs[short] = value
        return Element(
            tag=node.tag.rsplit("}", 1)[-1],
            attributes=attrs,
            children=[convert(child) for child in node],
        )

    return convert(root)
