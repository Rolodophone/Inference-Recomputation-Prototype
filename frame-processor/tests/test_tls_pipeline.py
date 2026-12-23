"""End-to-end over TLS: real TLS 1.3 connections in, tap messages out.

Python's own TLS stack plays both ends in memory (no sockets) and exports its
secrets to a key log, as the backend does. OpenSSL picks 0x1302 here; 0x1301 is
covered by the RFC 8448 vectors in test_decrypt.py.
"""

from __future__ import annotations

import datetime
import json
import ssl
from dataclasses import dataclass, replace
from itertools import chain, zip_longest
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import config, main
from app.capture import TcpSegment
from app.main import process_segments
from tests.helpers import conversation, http_request, http_response_json

SERVER = ("10.0.0.2", 8443)
MODEL = "Qwen/Qwen2.5-0.5B-Instruct"
# Smaller than the records carrying the certificate, request and response, so
# records are split across segments.
MSS = 200


@dataclass
class TlsConversation:
    segments: list[TcpSegment]
    client_random: bytes


@pytest.fixture
def findings():
    """Findings the pipeline files while the test runs."""
    filed = []
    main.set_finding_sink(filed.append)
    yield filed
    main.set_finding_sink(None)


@pytest.fixture
def keylog(tmp_path, monkeypatch) -> Path:
    """The key log the TLS server writes and the pipeline is configured to read."""
    path = tmp_path / "keys.log"
    monkeypatch.setattr(config, "FRAME_PROCESSOR_KEYLOG_PATH", str(path))
    return path


@pytest.fixture
def server_context(tmp_path, keylog) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "backend")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem = tmp_path / "server.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(pem)
    context.keylog_filename = str(keylog)
    return context


def _tls_flights(
    server_context: ssl.SSLContext, request: bytes, response: bytes
) -> list[tuple[bool, bytes]]:
    """One HTTPS exchange as (from_client, ciphertext) flights, in wire order."""
    client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_context.check_hostname = False
    client_context.verify_mode = ssl.CERT_NONE

    to_client, to_server = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context.wrap_bio(to_client, to_server)
    server = server_context.wrap_bio(to_server, to_client, server_side=True)
    flights: list[tuple[bool, bytes]] = []

    def send(from_client: bool) -> None:
        """Record what one side wrote, then hand it to the other side."""
        bio = to_server if from_client else to_client
        data = bio.read()
        flights.append((from_client, data))
        bio.write(data)

    def read_exactly(side: ssl.SSLObject, expected: bytes) -> None:
        received = b""
        while len(received) < len(expected):
            received += side.read(len(expected) - len(received))
        assert received == expected

    with pytest.raises(ssl.SSLWantReadError):
        client.do_handshake()
    send(from_client=True)  # ClientHello
    with pytest.raises(ssl.SSLWantReadError):
        server.do_handshake()
    send(from_client=False)  # ServerHello .. Finished
    client.do_handshake()
    client.write(request)
    send(from_client=True)  # Finished, request
    server.do_handshake()
    read_exactly(server, request)
    server.write(response)
    send(from_client=False)  # NewSessionTickets, response
    read_exactly(client, response)
    with pytest.raises(ssl.SSLWantReadError):
        client.unwrap()
    send(from_client=True)  # close_notify
    server.unwrap()
    send(from_client=False)  # close_notify
    return flights


def tls_conversation(
    server_context: ssl.SSLContext, client_port: int, request: bytes, response: bytes
) -> TlsConversation:
    """A complete TCP connection carrying one HTTPS exchange."""
    client = ("10.0.0.1", client_port)
    next_seq = {True: 1000, False: 5000}
    segments: list[TcpSegment] = []

    def add(from_client: bool, payload: bytes = b"", *, syn=False, ack=True, fin=False) -> None:
        src, dst = (client, SERVER) if from_client else (SERVER, client)
        segments.append(
            TcpSegment(
                ts=0.0, src=src[0], sport=src[1], dst=dst[0], dport=dst[1],
                seq=next_seq[from_client], syn=syn, ack=ack, fin=fin, rst=False, payload=payload,
            )
        )
        next_seq[from_client] += len(payload) + syn + fin

    flights = _tls_flights(server_context, request, response)
    add(True, syn=True, ack=False)
    add(False, syn=True)
    for from_client, data in flights:
        for i in range(0, len(data), MSS):
            add(from_client, data[i : i + MSS])
    add(True, fin=True)
    add(False, fin=True)

    # Record header (5), handshake header (4), legacy_version (2), then random.
    client_random = flights[0][1][11:43]
    return TlsConversation(segments, client_random)


def interleave(*conversations: TlsConversation) -> list[TcpSegment]:
    """Alternate the connections segment by segment, timestamped 1ms apart."""
    rounds = zip_longest(*(c.segments for c in conversations))
    merged = [seg for seg in chain.from_iterable(rounds) if seg is not None]
    return [replace(seg, ts=1700000000.0 + i / 1000) for i, seg in enumerate(merged)]


def chat_exchange(name: str, token_ids: list[int]) -> tuple[bytes, bytes]:
    """A chat completion whose prompt, output and token IDs are its own."""
    request = {"model": MODEL, "messages": [{"role": "user", "content": f"prompt {name}"}]}
    response = {
        "id": f"chatcmpl-{name}",
        "object": "chat.completion",
        "model": MODEL,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": f"answer {name}"},
                "finish_reason": "stop",
                "token_ids": token_ids,
            }
        ],
        "usage": {"prompt_tokens": 2, "completion_tokens": len(token_ids)},
    }
    return (
        http_request("/v1/chat/completions", json.dumps(request).encode()),
        http_response_json(json.dumps(response).encode()),
    )


@pytest.fixture
def two_connections(server_context) -> tuple[TlsConversation, TlsConversation]:
    return (
        tls_conversation(server_context, 51000, *chat_exchange("a", [1, 2])),
        tls_conversation(server_context, 51001, *chat_exchange("b", [3, 4, 5])),
    )


def test_interleaved_tls_connections_are_each_decrypted(two_connections, findings):
    messages = list(process_segments(interleave(*two_connections)))

    assert findings == []
    by_id = {m["session"]["response_id"]: m for m in messages}
    assert len(messages) == 2
    assert set(by_id) == {"chatcmpl-a", "chatcmpl-b"}
    for name, token_ids in (("a", [1, 2]), ("b", [3, 4, 5])):
        message = by_id[f"chatcmpl-{name}"]
        assert message["tap"]["endpoint"] == "/v1/chat/completions"
        assert message["tap"]["observed_on"] == "10.0.0.2:8443"
        assert message["model"]["name"] == MODEL
        assert message["request"]["prompt_text"] == f"user: prompt {name}"
        assert message["response"]["output_text"] == f"answer {name}"
        assert message["response"]["output_token_ids"] == token_ids


def test_withheld_key_fails_only_its_own_connection(two_connections, keylog, findings):
    withheld, exported = two_connections
    lines = keylog.read_text().splitlines(keepends=True)
    kept = [line for line in lines if withheld.client_random.hex() not in line.lower()]
    assert len(kept) < len(lines)
    keylog.write_text("".join(kept))

    messages = list(process_segments(interleave(withheld, exported)))

    assert [m["session"]["response_id"] for m in messages] == ["chatcmpl-b"]
    assert [f.kind for f in findings] == ["tls-failure"]
    assert "Secret not found" in findings[0].detail


def test_plain_http_is_a_finding_when_a_keylog_is_set(keylog, findings):
    keylog.touch()

    assert list(process_segments(conversation(*chat_exchange("a", [1, 2])))) == []

    assert [f.kind for f in findings] == ["tls-failure"]


def test_missing_keylog_file_is_a_startup_error(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "FRAME_PROCESSOR_MODE", "pcap")
    monkeypatch.setattr(config, "FRAME_PROCESSOR_PCAP_PATH", "unused.pcap")
    monkeypatch.setattr(config, "FRAME_PROCESSOR_KEYLOG_PATH", str(tmp_path / "missing.log"))

    assert main.main() == 2
