"""`TLSDecryptionProcessor` handles unpacking and decrypting TLS records for a single connection. A
`KeyLog` must be provided (see `KeyLog.from_path`)
"""

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Iterator, Literal, Tuple

from app.decrypt import KeyLog, decrypt_record, derive_key_iv, CipherSuite, SUITES, \
    TLSException, FailureType

_RECORD_HEADER_SIZE = 5
_MAX_RECORD_BODY_LENGTH = 2**14 + 256
_HANDSHAKE_MSG_HEADER_SIZE = 4
_HRR_RANDOM = 0xCF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C.to_bytes(32, "big")


class _TLSRecordType(IntEnum):
    CHANGE_CIPHER_SPEC = 20
    ALERT = 21
    HANDSHAKE = 22
    APPLICATION_DATA = 23

@dataclass(frozen=True)
class _TLSRecord:
    outer_type: _TLSRecordType
    length: int
    body: bytes
    """Still encrypted"""
    raw: bytes
    """Whole record, including header"""

class _HandshakeMessageType(IntEnum):
    CLIENT_HELLO = 1
    SERVER_HELLO = 2
    NEW_SESSION_TICKET = 4
    END_OF_EARLY_DATA = 5
    ENCRYPTED_EXTENSIONS = 8
    CERTIFICATE = 11
    CERTIFICATE_REQUEST = 13
    CERTIFICATE_VERIFY = 15
    FINISHED = 20
    KEY_UPDATE = 24
    MESSAGE_HASH = 254

@dataclass(frozen=True)
class _HandshakeMessage:
    type: _HandshakeMessageType
    length: int
    body: bytes
    raw: bytes
    """Whole record, including header"""

class _HandshakeExtensionType(IntEnum):
    SERVER_NAME = 0
    STATUS_REQUEST = 5
    SUPPORTED_GROUPS = 10
    SIGNATURE_ALGORITHMS = 13
    USE_SRTP = 14
    HEARTBEAT = 15
    APPLICATION_LAYER_PROTOCOL_NEGOTIATION = 16
    CLIENT_CERTIFICATE_TYPE = 19
    SERVER_CERTIFICATE_TYPE = 20
    PADDING = 21
    COMPRESS_CERTIFICATE = 27
    RECORD_SIZE_LIMIT = 28
    DELEGATED_CREDENTIAL = 34
    SUPPORTED_EKT_CIPHERS = 39
    PRE_SHARED_KEY = 41
    EARLY_DATA = 42
    SUPPORTED_VERSIONS = 43
    COOKIE = 44
    PSK_KEY_EXCHANGE_MODES = 45
    CERTIFICATE_AUTHORITIES = 47
    OID_FILTERS = 48
    POST_HANDSHAKE_AUTH = 49
    SIGNATURE_ALGORITHMS_CERT = 50
    KEY_SHARE = 51
    TRANSPARENCY_INFO = 52
    EXTERNAL_ID_HASH = 55
    EXTERNAL_SESSION_ID = 56
    QUIC_TRANSPORT_PARAMETERS = 57
    TICKET_REQUEST = 58
    ECH_OUTER_EXTENSIONS = 64768
    ENCRYPTED_CLIENT_HELLO = 65037

@dataclass
class _DirectionState:
    from_client: bool
    phase: Literal["handshake", "application"] = "handshake"
    buf: bytearray = field(default_factory=bytearray)
    handshake_buf: bytearray = field(default_factory=bytearray)
    key: bytes | None = None
    iv: bytes | None = None
    seq: int = 0

@dataclass(frozen=True)
class TLSFailure:
    type: FailureType
    detail: str = ""
    partial_bytes: bytes = b""


class TLSDecryptionProcessor:
    """Takes in the encrypted byte streams (TLS records) and gives you plaintext byte streams.
    Assumes TLS 1.3.

    TLS records can be split across multiple TCP segments, so the last record in each chunk may be
    decrypted and outputted on the next feed.

    If malformed TLS is encountered, there is an exception in decryption or a non-zero TLS alert is
    sent, `feed_data` will return `TLSFailure`, and the rest of the stream is unparseable.
    """

    def __init__(self, keylog: KeyLog) -> None:
        self.failed = False
        self._keylog = keylog
        self._client_random: bytes | None = None
        self._cipher_suite: CipherSuite | None = None
        self._client_state = _DirectionState(from_client=True)
        self._server_state = _DirectionState(from_client=False)

    def feed_data(self, data: bytes, from_client: bool) -> bytes | TLSFailure:
        """Takes in a chunk of a stream of TLS records, and outputs the decrypted
        application content, or `TLSFailure` if malformed TLS is encountered, there is an
        exception in decryption or a non-zero TLS alert is sent. Further calls after a failure
        return an empty byte string.
        """
        if self.failed:
            return b""

        state = self._client_state if from_client else self._server_state
        output = bytearray()

        try:
            for record in self._feed_to_records(data, state.buf):
                if record.outer_type == _TLSRecordType.CHANGE_CIPHER_SPEC:
                    # Obsolete CCS record - check that it only contains 01 and ignore
                    if record.body != b"\x01":
                        raise TLSException("malformed_tls",
                                          "ChangeCipherSpec records must contain only 01")

                elif record.outer_type == _TLSRecordType.ALERT:
                    # Plaintext alert - Handshake failed or client immediately closed connection (or
                    # malformed TLS) - report alert code unless it's 0 (graceful close)
                    self._handle_alert(record.body)

                elif record.outer_type == _TLSRecordType.HANDSHAKE:
                    # Plaintext handshake - save client random and cipher suite
                    self._handle_plaintext_handshake(record, state)

                else:
                    # Application data outer type
                    ret = self._handle_encrypted_record(record, state)
                    if isinstance(ret, bytes):
                        output += ret

        except TLSException as e:
            self.failed = True
            return TLSFailure(e.type, e.detail, bytes(output))

        return bytes(output)

    def _handle_alert(self, record_body: bytes) -> None:
        # Also reporting user_canceled (code 90), but unsure if we should
        if len(record_body) != 2:
            raise TLSException("malformed_tls", "alert records must be only 2 bytes")
        if record_body[1] != 0x00:
            raise TLSException("tls_alert", f"TLS alert code {record_body[1]}")

    def _handle_plaintext_handshake(self, record: _TLSRecord, state: _DirectionState) -> None:
        # Plaintext handshake - save client random and cipher suite
        for msg in self._handshake_messages(record.body, state.handshake_buf):
            cur = _StructCursor(msg.body)
            try:
                if msg.type == _HandshakeMessageType.CLIENT_HELLO:
                    cur.take(2)
                    self._client_random = cur.take(32)

                elif msg.type == _HandshakeMessageType.SERVER_HELLO:
                    cur.take(2)
                    random = cur.take(32)
                    if random == _HRR_RANDOM:
                        continue  # Actually a hello retry request - ignore
                    cur.vec8()
                    if (cipher_suite := cur.u16()) in SUITES.keys():
                        self._cipher_suite = SUITES[cipher_suite]
                    else:
                        raise TLSException("malformed_tls", f"Unsupported cipher suite: "
                                                           f"{cipher_suite}")
                    cur.take(1)
                    extensions = cur.vec16()

                    ext_cur = _StructCursor(extensions)
                    tls13 = False
                    while ext_cur.pos < len(extensions):
                        ext_type = ext_cur.u16()
                        ext_body = ext_cur.vec16()
                        if ext_type == _HandshakeExtensionType.SUPPORTED_VERSIONS:
                            # This is a server hello so supported versions just contains the
                            # single version chosen by the server
                            if ext_body == b"\x03\x04":  # TLS 1.3
                                tls13 = True

                    if not tls13:
                        raise TLSException("malformed_tls", "Only TLS 1.3 is supported")
                else:
                    raise TLSException("malformed_tls", f"Unknown plaintext handshake "
                                                       f"message type: {msg.type}")
            except IndexError:
                # Cursor exceeded buffer length
                raise TLSException("malformed_tls", "Invalid handshake message")

    def _handle_encrypted_record(self, record: _TLSRecord, state: _DirectionState) -> bytes | None:
        key, iv = state.key, state.iv  # IntelliJ type checker workaround
        if key is None or iv is None:
            # First encrypted handshake record or first actual application data record
            key, iv = self._update_key(state)

        type_record = decrypt_record(key, iv, state.seq, record.raw)
        try:
            inner_type = _TLSRecordType(type_record[0])
        except ValueError:
            raise TLSException("malformed_tls", "Unknown record type")
        record_plaintext = type_record[1]

        state.seq += 1

        if inner_type == _TLSRecordType.CHANGE_CIPHER_SPEC:
            raise TLSException("malformed_tls", "ChangeCipherSpec records can't be encrypted")

        elif inner_type == _TLSRecordType.ALERT:
            self._handle_alert(record_plaintext)
            return None

        elif inner_type == _TLSRecordType.HANDSHAKE:
            for msg in self._handshake_messages(record_plaintext, state.handshake_buf):
                if msg.type == _HandshakeMessageType.FINISHED:
                    # Switch to traffic keys
                    state.phase = "application"
                    state.key = state.iv = None  # Keys update lazily on next application data
                    state.seq = 0
            return None

        else:
            # Application data inner type
            if state.phase == "handshake":
                raise TLSException("malformed_tls", "Application data before handshake finished")
            return record_plaintext

    def _update_key(self, state: _DirectionState) -> Tuple[bytes, bytes]:
        if self._client_random is None:
            raise TLSException("malformed_tls", "Application data before ClientHello")
        if self._cipher_suite is None:
            raise TLSException("malformed_tls", "Application data before ServerHello")

        secrets = self._keylog.lookup(self._client_random)
        if secrets is None:
            # TODO Allow more time for secrets to arrive instead of failing immediately
            raise TLSException("decrypt_error", "Secret not found in keylog")

        if state.phase == "handshake":
            secret = secrets.client_hs if state.from_client else secrets.server_hs
        else:
            secret = secrets.client_app0 if state.from_client else secrets.server_app0
        if secret is None:
            # TODO Allow more time for secrets to arrive instead of failing immediately
            raise TLSException("decrypt_error", "Secret not found in keylog")

        key, iv = derive_key_iv(secret, self._cipher_suite)
        state.key, state.iv = key, iv
        return key, iv

    def _feed_to_records(self, data: bytes, buf: bytearray) -> Iterator[_TLSRecord]:
        buf += data

        while True:
            if len(buf) < _RECORD_HEADER_SIZE:
                break  # Not even a full record header yet

            type_int = buf[0]
            try:
                record_type = _TLSRecordType(type_int)
            except ValueError:
                raise TLSException("malformed_tls", "Unknown record type")

            record_body_length = int.from_bytes(buf[3:5], byteorder="big")
            if record_body_length > _MAX_RECORD_BODY_LENGTH:
                raise TLSException("malformed_tls", "Max record body length exceeded")

            if len(buf) < _RECORD_HEADER_SIZE + record_body_length:
                break  # Halfway through the next record

            record = bytes(buf[:_RECORD_HEADER_SIZE + record_body_length])
            del buf[:_RECORD_HEADER_SIZE + record_body_length]
            yield _TLSRecord(record_type, record_body_length, record[_RECORD_HEADER_SIZE:], record)

    def _handshake_messages(self, record_body: bytes, handshake_buf: bytearray
                            ) -> Iterator[_HandshakeMessage]:
        """Do not call with records that aren't of type ``handshake``."""

        handshake_buf += record_body

        while True:
            if len(handshake_buf) < _HANDSHAKE_MSG_HEADER_SIZE:
                break  # Not even a full message header yet

            type_int = handshake_buf[0]
            try:
                msg_type = _HandshakeMessageType(type_int)
            except ValueError:
                raise TLSException("malformed_tls", "Unknown handshake message type")

            msg_body_length = int.from_bytes(handshake_buf[1:4], byteorder="big")

            if len(handshake_buf) < _HANDSHAKE_MSG_HEADER_SIZE + msg_body_length:
                break  # Halfway through the next message

            msg = bytes(handshake_buf[:_HANDSHAKE_MSG_HEADER_SIZE + msg_body_length])
            del handshake_buf[:_HANDSHAKE_MSG_HEADER_SIZE + msg_body_length]
            yield _HandshakeMessage(msg_type, msg_body_length, msg[_HANDSHAKE_MSG_HEADER_SIZE:],
                                    msg)


class _StructCursor:
    """Raises `IndexError` if there aren't enough bytes left in the buffer"""
    def __init__(self, buf: bytes) -> None:
        self.pos: int = 0
        self._buf: bytes = buf

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self._buf):
            raise IndexError("Buffer length exceeded")
        result = self._buf[self.pos : self.pos + n]
        self.pos += n
        return result

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2))

    def vec8(self) -> bytes:
        length = self.u8()
        return self.take(length)

    def vec16(self) -> bytes:
        length = self.u16()
        return self.take(length)
