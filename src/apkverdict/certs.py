"""Signing-certificate extraction from APKs, standard library only.

Supports the three places Android keeps signer certificates:

* APK Signature Scheme v2/v3 blocks (the ``APK Sig Block 42`` region), and
* legacy v1 JAR signing (``META-INF/*.RSA|*.DSA|*.EC`` PKCS#7 files).

Certificates are parsed with a small, bounds-checked ASN.1 DER reader.
We report identity facts (subject, issuer, validity, fingerprint); we do
not claim cryptographic verification of the whole APK signature — that is
``apksigner``'s job, and the report says so honestly.
"""

from __future__ import annotations

import hashlib
import struct
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime

_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_V2_BLOCK_ID = 0x7109871A
_V3_BLOCK_ID = 0xF05368C0
_V31_BLOCK_ID = 0x1B93AD61

_OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA",
    "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.3.101.112": "Ed25519",
}


@dataclass
class Certificate:
    subject: str
    issuer: str
    serial: str
    not_before: str
    not_after: str
    sha256: str
    signature_algorithm: str
    self_signed: bool
    debug_key: bool
    expired: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "serial": self.serial,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "sha256": self.sha256,
            "signature_algorithm": self.signature_algorithm,
            "self_signed": self.self_signed,
            "debug_key": self.debug_key,
            "expired": self.expired,
        }


# --------------------------------------------------------------------------
# Minimal ASN.1 DER reader
# --------------------------------------------------------------------------


class _DerError(ValueError):
    pass


def _read_tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (tag, content_offset, content_length) for one DER element."""
    if offset + 2 > len(data):
        raise _DerError("truncated DER")
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag; not expected in certificates
        raise _DerError("unsupported multi-byte DER tag")
    first_len = data[offset]
    offset += 1
    if first_len & 0x80:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or num_bytes > 4 or offset + num_bytes > len(data):
            raise _DerError("invalid DER length")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    else:
        length = first_len
    if offset + length > len(data):
        raise _DerError("DER element overruns buffer")
    return tag, offset, length


def _children(data: bytes, offset: int, length: int) -> list[tuple[int, int, int]]:
    items: list[tuple[int, int, int]] = []
    pos = offset
    end = offset + length
    while pos < end:
        tag, content_off, content_len = _read_tlv(data, pos)
        items.append((tag, content_off, content_len))
        pos = content_off + content_len
    return items


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _decode_string(tag: int, raw: bytes) -> str:
    if tag == 0x1E:  # BMPString
        return raw.decode("utf-16-be", errors="replace")
    if tag in (0x0C, 0x16, 0x13, 0x14, 0x1A, 0x1C):
        return raw.decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _parse_name(data: bytes, offset: int, length: int) -> str:
    """Parse an X.501 Name into ``CN=..., O=..., C=...`` form."""
    parts: list[str] = []
    for set_tag, set_off, set_len in _children(data, offset, length):
        if set_tag != 0x31:  # SET
            continue
        for seq_tag, seq_off, seq_len in _children(data, set_off, set_len):
            if seq_tag != 0x30:
                continue
            items = _children(data, seq_off, seq_len)
            if len(items) != 2:
                continue
            oid_tag, oid_off, oid_len = items[0]
            val_tag, val_off, val_len = items[1]
            oid = _decode_oid(data[oid_off : oid_off + oid_len])
            label = _OID_NAMES.get(oid, oid)
            value = _decode_string(val_tag, data[val_off : val_off + val_len])
            parts.append(f"{label}={value}")
    return ", ".join(parts)


def _parse_time(tag: int, raw: bytes) -> datetime | None:
    text = raw.decode("ascii", errors="replace").strip()
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            return datetime(
                year, int(text[2:4]), int(text[4:6]),
                int(text[6:8]), int(text[8:10]), int(text[10:12]),
                tzinfo=UTC,
            )
        if tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
            return datetime(
                int(text[0:4]), int(text[4:6]), int(text[6:8]),
                int(text[8:10]), int(text[10:12]), int(text[12:14]),
                tzinfo=UTC,
            )
    except (ValueError, IndexError):
        return None
    return None


def parse_certificate(der: bytes) -> Certificate | None:
    """Parse one X.509 certificate; return ``None`` if it is not parseable."""
    try:
        tag, content_off, content_len = _read_tlv(der, 0)
        if tag != 0x30:
            return None
        top = _children(der, content_off, content_len)
        if len(top) < 3:
            return None
        tbs_tag, tbs_off, tbs_len = top[0]
        if tbs_tag != 0x30:
            return None
        fields = _children(der, tbs_off, tbs_len)
        index = 0
        if fields and fields[0][0] == 0xA0:  # explicit version [0]
            index = 1
        if len(fields) < index + 6:
            return None
        _, serial_off, serial_len = fields[index]
        serial = der[serial_off : serial_off + serial_len].hex()
        alg_items = _children(der, fields[index + 1][1], fields[index + 1][2])
        algorithm = ""
        if alg_items:
            _, oid_off, oid_len = alg_items[0]
            oid = _decode_oid(der[oid_off : oid_off + oid_len])
            algorithm = _OID_NAMES.get(oid, oid)
        issuer = _parse_name(der, fields[index + 2][1], fields[index + 2][2])
        validity = _children(der, fields[index + 3][1], fields[index + 3][2])
        not_before = not_after = None
        if len(validity) == 2:
            not_before = _parse_time(
                validity[0][0], der[validity[0][1] : validity[0][1] + validity[0][2]]
            )
            not_after = _parse_time(
                validity[1][0], der[validity[1][1] : validity[1][1] + validity[1][2]]
            )
        subject = _parse_name(der, fields[index + 4][1], fields[index + 4][2])
    except (_DerError, IndexError):
        return None

    now = datetime.now(UTC)
    fingerprint = hashlib.sha256(der).hexdigest()
    return Certificate(
        subject=subject,
        issuer=issuer,
        serial=serial,
        not_before=not_before.date().isoformat() if not_before else "",
        not_after=not_after.date().isoformat() if not_after else "",
        sha256=":".join(
            fingerprint[i : i + 2].upper() for i in range(0, len(fingerprint), 2)
        ),
        signature_algorithm=algorithm,
        self_signed=bool(subject) and subject == issuer,
        debug_key="Android Debug" in subject,
        expired=bool(not_after and not_after < now),
    )


# --------------------------------------------------------------------------
# APK signature block (v2/v3) and v1 PKCS#7 extraction
# --------------------------------------------------------------------------


def _length_prefixed(data: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(data):
        raise _DerError("truncated length-prefixed field")
    length = struct.unpack_from("<I", data, offset)[0]
    start = offset + 4
    if length > len(data) - start:
        raise _DerError("length-prefixed field overruns buffer")
    return data[start : start + length], start + length


def _certs_from_signer_block(block: bytes) -> list[bytes]:
    """Extract X.509 certificates from a v2/v3 signer block."""
    certs: list[bytes] = []
    try:
        offset = 0
        while offset < len(block):
            signer, offset = _length_prefixed(block, offset)
            signed_data, _ = _length_prefixed(signer, 0)
            # signed_data := digests(seq) || certificates(seq) || attrs(seq)
            _digests, pos = _length_prefixed(signed_data, 0)
            cert_seq, _ = _length_prefixed(signed_data, pos)
            cert_pos = 0
            while cert_pos < len(cert_seq):
                cert, cert_pos = _length_prefixed(cert_seq, cert_pos)
                if cert:
                    certs.append(cert)
    except _DerError:
        return certs
    return certs


def _find_signing_block(raw: bytes) -> dict[int, bytes]:
    """Locate the APK Signing Block and return its id->value pairs."""
    # End of Central Directory record: search from the tail.
    eocd = raw.rfind(b"PK\x05\x06")
    if eocd == -1 or eocd + 22 > len(raw):
        return {}
    cd_offset = struct.unpack_from("<I", raw, eocd + 16)[0]
    footer_size = 24  # size-of-block (8) + magic (16)
    if cd_offset < footer_size or cd_offset > len(raw):
        return {}
    footer = raw[cd_offset - footer_size : cd_offset]
    if footer[8:] != _SIG_BLOCK_MAGIC:
        return {}
    block_size = struct.unpack_from("<Q", footer, 0)[0]
    block_start = cd_offset - (block_size + 8)
    if block_start < 0 or block_size > len(raw):
        return {}
    pairs: dict[int, bytes] = {}
    pos = block_start + 8  # skip leading size field
    end = cd_offset - footer_size
    while pos + 12 <= end:
        pair_len = struct.unpack_from("<Q", raw, pos)[0]
        if pair_len < 4 or pos + 8 + pair_len > end + 8:
            break
        pair_id = struct.unpack_from("<I", raw, pos + 8)[0]
        pairs[pair_id] = raw[pos + 12 : pos + 8 + pair_len]
        pos += 8 + pair_len
    return pairs


def _certs_from_pkcs7(data: bytes) -> list[bytes]:
    """Extract certificates from a PKCS#7 SignedData blob (v1 signing)."""
    certs: list[bytes] = []
    try:
        tag, content_off, content_len = _read_tlv(data, 0)
        if tag != 0x30:
            return certs
        top = _children(data, content_off, content_len)
        for item_tag, item_off, item_len in top:
            if item_tag != 0xA0:  # [0] EXPLICIT SignedData
                continue
            signed = _children(data, item_off, item_len)
            for sd_tag, sd_off, sd_len in signed:
                if sd_tag != 0x30:
                    continue
                for part_tag, part_off, part_len in _children(data, sd_off, sd_len):
                    if part_tag == 0xA0:  # [0] IMPLICIT certificate set
                        pos = part_off
                        end = part_off + part_len
                        while pos < end:
                            cert_tag, cert_off, cert_len = _read_tlv(data, pos)
                            if cert_tag == 0x30:
                                certs.append(data[pos : cert_off + cert_len])
                            pos = cert_off + cert_len
    except _DerError:
        return certs
    return certs


@dataclass
class SigningInfo:
    schemes: list[str]
    certificates: list[Certificate]

    def to_dict(self) -> dict[str, object]:
        return {
            "schemes": self.schemes,
            "certificates": [c.to_dict() for c in self.certificates],
        }


def extract_signing_info(raw: bytes, archive: zipfile.ZipFile) -> SigningInfo:
    """Collect signature schemes and signer certificates from an APK."""
    schemes: list[str] = []
    cert_ders: list[bytes] = []

    pairs = _find_signing_block(raw)
    for block_id, label in (
        (_V2_BLOCK_ID, "v2"),
        (_V3_BLOCK_ID, "v3"),
        (_V31_BLOCK_ID, "v3.1"),
    ):
        if block_id in pairs:
            schemes.append(label)
            cert_ders.extend(_certs_from_signer_block(pairs[block_id]))

    v1_files = [
        name
        for name in archive.namelist()
        if name.upper().startswith("META-INF/")
        and name.upper().rsplit(".", 1)[-1] in ("RSA", "DSA", "EC")
    ]
    if v1_files:
        schemes.append("v1")
        for name in v1_files[:4]:
            try:
                info = archive.getinfo(name)
                if info.file_size <= 1_000_000:
                    cert_ders.extend(_certs_from_pkcs7(archive.read(name)))
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                continue

    certificates: list[Certificate] = []
    seen: set[str] = set()
    for der in cert_ders:
        digest = hashlib.sha256(der).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        cert = parse_certificate(der)
        if cert is not None:
            certificates.append(cert)
    return SigningInfo(schemes=schemes, certificates=certificates)
