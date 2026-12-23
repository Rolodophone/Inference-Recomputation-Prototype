"""TLS 1.3 record decryption from exported keys (SSLKEYLOGFILE format).

Slots in between reassembly and HTTP parsing. This module is pure crypto: it
knows nothing about pcaps, connections or sequence-number bookkeeping. The TLS
stream layer owns per-direction state and decides which secret and sequence
number apply to each record.

Scope, deliberately narrow:
- TLS 1.3 only, the two AES-GCM suites: TLS_AES_128_GCM_SHA256 (0x1301,
  BoringSSL/Go default) and TLS_AES_256_GCM_SHA384 (0x1302, OpenSSL default);
- no 0-RTT, no KeyUpdate (so only the handshake and *_TRAFFIC_SECRET_0
  secrets are kept).

Every failure raises `TLSException`; the TLS stream layer catches it and returns a
`TLSFailure`, which becomes a finding (fail closed).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

RECORD_HEADER = struct.Struct("!BHH")  # type, legacy_record_version, length
APPLICATION_DATA = 23
_MAX_PLAINTEXT = 2**14  # RFC 8446 §5.1
_MAX_CIPHERTEXT = 2**14 + 256  # RFC 8446 §5.2
_TAG_LEN = 16
_IV_LEN = 12  # RFC 8446 §5.3: iv_length = max(8, N_MIN) = 12 for AES-GCM
_CLIENT_RANDOM_LEN = 32


FailureType = Literal["malformed_tls", "decrypt_error", "tls_alert"]

class TLSException(Exception):
    def __init__(self, type: FailureType, detail: str = ""):
        super().__init__(type, detail)
        self.type: FailureType = type
        self.detail = detail


@dataclass(frozen=True)
class CipherSuite:
    code: int
    name: str
    hash: hashes.HashAlgorithm
    key_len: int


TLS_AES_128_GCM_SHA256 = CipherSuite(0x1301, "TLS_AES_128_GCM_SHA256", hashes.SHA256(), 16)
TLS_AES_256_GCM_SHA384 = CipherSuite(0x1302, "TLS_AES_256_GCM_SHA384", hashes.SHA384(), 32)
SUITES: dict[int, CipherSuite] = {s.code: s for s in (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384)}


@dataclass(frozen=True)
class Secrets:
    """One connection's exported traffic secrets; None where not logged."""

    client_hs: bytes | None = None
    server_hs: bytes | None = None
    client_app0: bytes | None = None
    server_app0: bytes | None = None


# Key-log label -> Secrets field. Other well-formed labels (EXPORTER_SECRET,
# early secrets, TLS 1.2 CLIENT_RANDOM) are ignored: we never use them.
_LABELS = {
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET": "client_hs",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET": "server_hs",
    "CLIENT_TRAFFIC_SECRET_0": "client_app0",
    "SERVER_TRAFFIC_SECRET_0": "server_app0",
}


class KeyLog:
    """Parsed SSLKEYLOGFILE, looked up by ClientHello.random.

    Malformed lines are skipped and their 1-based line numbers recorded in
    `malformed`, so one bad line cannot take out every connection. A
    connection whose secrets were on a bad line simply has no key.
    Conflicting duplicates are not resolved: `lookup` raises `TLSException` for
    that client_random.
    """

    def __init__(
        self,
        entries: dict[bytes, Secrets],
        conflicts: frozenset[bytes] = frozenset(),
        malformed: list[int] | None = None,
    ):
        self._entries = entries
        self._conflicts = conflicts
        self.malformed = malformed or []

    @classmethod
    def from_path(cls, path: str | Path) -> KeyLog:
        # Non-ASCII bytes become U+FFFD, which then fails hex parsing.
        return cls.from_text(Path(path).read_text(encoding="ascii", errors="replace"))

    @classmethod
    def from_text(cls, text: str) -> KeyLog:
        fields: dict[bytes, dict[str, bytes]] = {}
        conflicts: set[bytes] = set()
        malformed: list[int] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 3:
                malformed.append(lineno)
                continue
            label, cr_hex, secret_hex = parts
            try:
                client_random = bytes.fromhex(cr_hex)
                secret = bytes.fromhex(secret_hex)
            except ValueError:
                malformed.append(lineno)
                continue
            if len(client_random) != _CLIENT_RANDOM_LEN or not secret:
                malformed.append(lineno)
                continue
            name = _LABELS.get(label)
            if name is None:
                continue
            existing = fields.setdefault(client_random, {})
            if name in existing and existing[name] != secret:
                conflicts.add(client_random)
            existing[name] = secret
        entries = {cr: Secrets(**f) for cr, f in fields.items()}
        return cls(entries, frozenset(conflicts), malformed)

    def lookup(self, client_random: bytes) -> Secrets | None:
        """Secrets for this connection, or None if the log has none (yet)."""
        if client_random in self._conflicts:
            raise TLSException("decrypt_error", f"conflicting key log entries for {client_random.hex()}")
        return self._entries.get(client_random)


def hkdf_expand_label(
    secret: bytes, label: bytes, context: bytes, length: int, hash: hashes.HashAlgorithm
) -> bytes:
    """HKDF-Expand-Label, RFC 8446 §7.1."""
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack("!H", length)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return HKDFExpand(algorithm=hash, length=length, info=hkdf_label).derive(secret)


def derive_key_iv(secret: bytes, suite: CipherSuite) -> tuple[bytes, bytes]:
    """Traffic key and IV from a traffic secret, RFC 8446 §7.3."""
    if len(secret) != suite.hash.digest_size:
        raise TLSException("decrypt_error", f"{len(secret)}-byte secret for {suite.name}")
    key = hkdf_expand_label(secret, b"key", b"", suite.key_len, suite.hash)
    iv = hkdf_expand_label(secret, b"iv", b"", _IV_LEN, suite.hash)
    return key, iv


def decrypt_record(key: bytes, iv: bytes, seq: int, record: bytes) -> tuple[int, bytes]:
    """Decrypt one whole record (header included) -> (inner content type, content).

    Nonce = iv XOR seq (RFC 8446 §5.3); AAD = the 5-byte header (§5.2); the
    inner content type is the last non-zero byte of the plaintext.
    """
    if len(record) < RECORD_HEADER.size:
        raise TLSException("malformed_tls", f"record of {len(record)} bytes has no header")
    outer_type, _version, length = RECORD_HEADER.unpack_from(record)
    if outer_type != APPLICATION_DATA:
        raise TLSException("malformed_tls", f"outer type {outer_type}, expected {APPLICATION_DATA}")
    if length != len(record) - RECORD_HEADER.size:
        raise TLSException("malformed_tls", f"header length {length}, got {len(record) - RECORD_HEADER.size} bytes")
    if length > _MAX_CIPHERTEXT:
        raise TLSException("malformed_tls", f"ciphertext length {length} > {_MAX_CIPHERTEXT}")
    if length < _TAG_LEN + 1:
        raise TLSException("malformed_tls", f"ciphertext length {length} too short")
    if not 0 <= seq < 2**64:
        raise TLSException("malformed_tls", f"sequence number {seq} out of range")

    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(_IV_LEN, "big")))
    try:
        inner = AESGCM(key).decrypt(nonce, record[RECORD_HEADER.size :], record[: RECORD_HEADER.size])
    except InvalidTag:
        raise TLSException("decrypt_error", f"tag mismatch at seq {seq}") from None

    stripped = inner.rstrip(b"\x00")
    if not stripped:
        raise TLSException("malformed_tls", "inner plaintext is all padding, no content type")
    content = stripped[:-1]
    if len(content) > _MAX_PLAINTEXT:
        raise TLSException("malformed_tls", f"plaintext length {len(content)} > {_MAX_PLAINTEXT}")
    return stripped[-1], content
