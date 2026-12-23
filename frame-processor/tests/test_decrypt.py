"""TLS 1.3 decryption primitives against RFC 8448 §3 (simple 1-RTT) vectors.

RFC 8448 uses TLS_AES_128_GCM_SHA256 (0x1301).
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest
from cryptography.hazmat.primitives import hashes

from app.decrypt import (
    SUITES,
    TLS_AES_128_GCM_SHA256,
    TLS_AES_256_GCM_SHA384,
    KeyLog,
    TLSException,
    decrypt_record,
    derive_key_iv,
    hkdf_expand_label,
)


def h(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", "").replace("\n", ""))


@contextmanager
def raises_tls_error(type, detail=""):
    with pytest.raises(TLSException) as exc:
        yield
    assert exc.value.type == type
    assert detail in exc.value.detail


# RFC 8448 §3 values.
HANDSHAKE_SECRET = h("1d c8 26 e9 36 06 aa 6f dc 0a ad c1 2f 74 1b 01 04 6a a6 b9 9f 69 1e d2 21 a9 f0 ca 04 3f be ac")
CH_SH_HASH = h("86 0c 06 ed c0 78 58 ee 8e 78 f0 e7 42 8c 58 ed d6 b4 3f 2c a3 e6 e9 5f 02 ed 06 3c f0 e1 ca d8")
SERVER_HS_SECRET = h("b6 7b 7d 69 0c c1 6c 4e 75 e5 42 13 cb 2d 37 b4 e9 c9 12 bc de d9 10 5d 42 be fd 59 d3 91 ad 38")
SERVER_HS_KEY = h("3f ce 51 60 09 c2 17 27 d0 f2 e4 e8 6e e4 03 bc")
SERVER_HS_IV = h("5d 31 3e b2 67 12 76 ee 13 00 0b 30")

CLIENT_APP_SECRET = h("9e 40 64 6c e7 9a 7f 9d c0 5a f8 88 9b ce 65 52 87 5a fa 0b 06 df 00 87 f7 92 eb b7 c1 75 04 a5")
CLIENT_APP_KEY = h("17 42 2d da 59 6e d5 d9 ac d8 90 e3 c6 3f 50 51")
CLIENT_APP_IV = h("5b 78 92 3d ee 08 57 90 33 e5 23 d9")
SERVER_APP_SECRET = h("a1 1a f9 f0 55 31 f8 56 ad 47 11 6b 45 a9 50 32 82 04 b4 f4 4b fb 6b 3a 4b 4f 1f 3f cb 63 16 43")
SERVER_APP_KEY = h("9f 02 28 3b 6c 9c 07 ef c2 6b b9 f2 ac 92 e3 56")
SERVER_APP_IV = h("cf 78 2b 88 dd 83 54 9a ad f1 e9 84")

APP_PAYLOAD = bytes(range(50))
# Client's first application record (seq 0).
CLIENT_APP_RECORD = h("""17 03 03 00 43 a2 3f 70 54 b6 2c 94
    d0 af fa fe 82 28 ba 55 cb ef ac ea 42 f9 14 aa 66 bc ab 3f 2b
    98 19 a8 a5 b4 6b 39 5b d5 4a 9a 20 44 1e 2b 62 97 4e 1f 5a 62
    92 a2 97 70 14 bd 1e 3d ea e6 3a ee bb 21 69 49 15 e4""")
# Server's second application record (seq 1, after NewSessionTicket).
SERVER_APP_RECORD = h("""17 03 03 00 43 2e 93 7e 11 ef 4a c7
    40 e5 38 ad 36 00 5f c4 a4 69 32 fc 32 25 d0 5f 82 aa 1b 36 e3
    0e fa f9 7d 90 e6 df fc 60 2d cb 50 1a 59 a8 fc c4 9c 4b f2 e5
    f0 a2 1c 00 47 c2 ab f3 32 54 0d d0 32 e1 67 c2 95 5d""")

# --- HKDF-Expand-Label / key derivation ---------------------------------


def test_expand_label_with_context():
    # Derive-Secret(Handshake Secret, "s hs traffic", CH..SH) per §7.1.
    out = hkdf_expand_label(HANDSHAKE_SECRET, b"s hs traffic", CH_SH_HASH, 32, hashes.SHA256())
    assert out == SERVER_HS_SECRET


@pytest.mark.parametrize(
    ("secret", "key", "iv"),
    [
        (SERVER_HS_SECRET, SERVER_HS_KEY, SERVER_HS_IV),
        (CLIENT_APP_SECRET, CLIENT_APP_KEY, CLIENT_APP_IV),
        (SERVER_APP_SECRET, SERVER_APP_KEY, SERVER_APP_IV),
    ],
)
def test_derive_key_iv(secret, key, iv):
    assert derive_key_iv(secret, TLS_AES_128_GCM_SHA256) == (key, iv)


def test_supported_suites():
    assert set(SUITES) == {0x1301, 0x1302}


def test_derive_rejects_secret_of_wrong_length():
    with raises_tls_error("decrypt_error", "-byte secret for"):
        derive_key_iv(SERVER_APP_SECRET, TLS_AES_256_GCM_SHA384)  # 32 bytes, needs 48


# --- Record decryption ---------------------------------------------------


def test_decrypt_client_record_seq0():
    assert decrypt_record(CLIENT_APP_KEY, CLIENT_APP_IV, 0, CLIENT_APP_RECORD) == (23, APP_PAYLOAD)


def test_decrypt_server_record_seq1():
    assert decrypt_record(SERVER_APP_KEY, SERVER_APP_IV, 1, SERVER_APP_RECORD) == (23, APP_PAYLOAD)


def test_wrong_seq_fails_auth():
    with raises_tls_error("decrypt_error", "tag mismatch"):
        decrypt_record(SERVER_APP_KEY, SERVER_APP_IV, 0, SERVER_APP_RECORD)


def test_wrong_key_fails_auth():
    with raises_tls_error("decrypt_error", "tag mismatch"):
        decrypt_record(SERVER_APP_KEY, CLIENT_APP_IV, 0, CLIENT_APP_RECORD)


def test_tampered_ciphertext_fails_auth():
    rec = bytearray(CLIENT_APP_RECORD)
    rec[10] ^= 1
    with raises_tls_error("decrypt_error", "tag mismatch"):
        decrypt_record(CLIENT_APP_KEY, CLIENT_APP_IV, 0, bytes(rec))


def test_tampered_header_fails_auth():
    # Header is the AAD: changing legacy_record_version must break the tag.
    rec = bytearray(CLIENT_APP_RECORD)
    rec[2] = 0x01
    with raises_tls_error("decrypt_error", "tag mismatch"):
        decrypt_record(CLIENT_APP_KEY, CLIENT_APP_IV, 0, bytes(rec))


@pytest.mark.parametrize(
    "record",
    [
        b"\x17\x03",  # no full header
        b"\x16" + CLIENT_APP_RECORD[1:],  # outer type not application_data
        CLIENT_APP_RECORD[:-1],  # length field disagrees with bytes
        CLIENT_APP_RECORD + b"\x00",
        b"\x17\x03\x03\x00\x10" + bytes(16),  # shorter than tag + type byte
        b"\x17\x03\x03" + (2**14 + 257).to_bytes(2, "big") + bytes(2**14 + 257),
    ],
)
def test_malformed_records(record):
    with raises_tls_error("malformed_tls"):
        decrypt_record(CLIENT_APP_KEY, CLIENT_APP_IV, 0, record)


def _encrypt(key, iv, seq, inner):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    header = b"\x17\x03\x03" + (len(inner) + 16).to_bytes(2, "big")
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
    return header + AESGCM(key).encrypt(nonce, inner, header)


def test_padding_is_stripped():
    rec = _encrypt(CLIENT_APP_KEY, CLIENT_APP_IV, 5, b"hi\x17" + bytes(20))
    assert decrypt_record(CLIENT_APP_KEY, CLIENT_APP_IV, 5, rec) == (23, b"hi")


def test_all_zero_plaintext_is_malformed():
    rec = _encrypt(CLIENT_APP_KEY, CLIENT_APP_IV, 0, bytes(8))
    with raises_tls_error("malformed_tls"):
        decrypt_record(CLIENT_APP_KEY, CLIENT_APP_IV, 0, rec)


def test_oversized_plaintext_is_malformed():
    rec = _encrypt(CLIENT_APP_KEY, CLIENT_APP_IV, 0, bytes([1]) * (2**14 + 1) + b"\x17")
    with raises_tls_error("malformed_tls"):
        decrypt_record(CLIENT_APP_KEY, CLIENT_APP_IV, 0, rec)


# --- Key log -------------------------------------------------------------

CR_A = "aa" * 32
CR_B = "bb" * 32


def test_keylog_parses_and_looks_up():
    log = KeyLog.from_text(
        f"""# comment

CLIENT_HANDSHAKE_TRAFFIC_SECRET {CR_A} 01
SERVER_HANDSHAKE_TRAFFIC_SECRET {CR_A} 02
CLIENT_TRAFFIC_SECRET_0 {CR_A} 03
SERVER_TRAFFIC_SECRET_0 {CR_A} 04
EXPORTER_SECRET {CR_A} 05
"""
    )
    s = log.lookup(bytes.fromhex(CR_A))
    assert (s.client_hs, s.server_hs, s.client_app0, s.server_app0) == (b"\x01", b"\x02", b"\x03", b"\x04")
    assert log.malformed == []


def test_keylog_unknown_client_random_is_none():
    log = KeyLog.from_text(f"CLIENT_TRAFFIC_SECRET_0 {CR_A} 03\n")
    assert log.lookup(bytes.fromhex(CR_B)) is None


def test_keylog_partial_entry_leaves_missing_fields_none():
    s = KeyLog.from_text(f"CLIENT_TRAFFIC_SECRET_0 {CR_A} 03\n").lookup(bytes.fromhex(CR_A))
    assert s.client_app0 == b"\x03" and s.server_app0 is None


def test_keylog_malformed_lines_are_skipped_and_recorded():
    log = KeyLog.from_text(
        f"""CLIENT_TRAFFIC_SECRET_0 {CR_A} 03
CLIENT_TRAFFIC_SECRET_0 {CR_B}
CLIENT_TRAFFIC_SECRET_0 {CR_B} zz
CLIENT_TRAFFIC_SECRET_0 abcd 03
CLIENT_TRAFFIC_SECRET_0 {CR_B} 03 extra
SERVER_TRAFFIC_SECRET_0 {CR_A} 04
"""
    )
    assert log.malformed == [2, 3, 4, 5]
    assert log.lookup(bytes.fromhex(CR_A)).server_app0 == b"\x04"
    assert log.lookup(bytes.fromhex(CR_B)) is None


def test_keylog_identical_duplicate_is_fine():
    log = KeyLog.from_text(f"CLIENT_TRAFFIC_SECRET_0 {CR_A} 03\nCLIENT_TRAFFIC_SECRET_0 {CR_A} 03\n")
    assert log.lookup(bytes.fromhex(CR_A)).client_app0 == b"\x03"


def test_keylog_conflicting_duplicate_raises_for_that_connection_only():
    log = KeyLog.from_text(
        f"""CLIENT_TRAFFIC_SECRET_0 {CR_A} 03
CLIENT_TRAFFIC_SECRET_0 {CR_A} 99
CLIENT_TRAFFIC_SECRET_0 {CR_B} 03
"""
    )
    with raises_tls_error("decrypt_error", "conflicting"):
        log.lookup(bytes.fromhex(CR_A))
    assert log.lookup(bytes.fromhex(CR_B)).client_app0 == b"\x03"


def test_keylog_from_path_non_ascii_is_malformed(tmp_path):
    p = tmp_path / "keys.log"
    p.write_bytes(f"CLIENT_TRAFFIC_SECRET_0 {CR_A} 0\xe93\n".encode("latin-1"))
    assert KeyLog.from_path(p).malformed == [1]


# --- Real captures: curl -> https_server.py (7 Dec) ---------------------
# Records from amodo-prototype-tls/capture.pcap (0x1301, curl forced with
# --tls13-ciphers) and capture-1302.pcap (0x1302, defaults); secrets from
# keys.log. tshark decrypts both captures to the same request.

CURL_REQUEST = b"GET / HTTP/1.1\r\nHost: 10.0.0.2:8443\r\nUser-Agent: curl/8.23.0\r\nAccept: */*\r\n\r\n"

CAPTURES = {
    0x1301: dict(
        keylog="""\
CLIENT_HANDSHAKE_TRAFFIC_SECRET 9df4fe7b09bee69262e51bbde873154fc9c6428657e366f13d0b0ea1a78f3e99 0138c10084a6b2425cd45a72f325ed79d6af3a02c2fb8a8150bee71a390bb930
CLIENT_TRAFFIC_SECRET_0 9df4fe7b09bee69262e51bbde873154fc9c6428657e366f13d0b0ea1a78f3e99 47feef0d0bfcfa40efe65eec25ad9ecfc61a27b9c3aba091d6b3e9123da87b6a
""",
        client_random=h("9df4fe7b09bee69262e51bbde873154fc9c6428657e366f13d0b0ea1a78f3e99"),
        # Client Finished, under the client handshake key, seq 0.
        finished=h(
            "1703030035ccb6702579f026afc1bd9e6e972f88795da25f5e974616d5015c43e3edd84e9149e5ba5d11bc1585d318ae4df8e38f39f7bd60b811"
        ),
        # Client's HTTP request, under the client application key, seq 0.
        request=h(
            "170303005e190f5b588693e9df83e1f1b6877a554fc9f19e30f5de9c1dd92f2c001306b69e05bf73ed655034e9544d04f0192e345d1d"
            "1120e11da48ab40881cccd427f9ed8a0749d2a01614329fea55e0cb2c1b50a49dad4061d11cfb75854932a7c2d"
        ),
    ),
    0x1302: dict(
        keylog="""\
CLIENT_HANDSHAKE_TRAFFIC_SECRET 1696fb36a778109e25eb6a2a0040e10fb3b5d4c6a3a81f04df60024c31d3f26b f2524c63d3c579102fad7481a7fa7daa9a20a9b3c8e80a3c9d9a62f0b0a5bad0ccfeecfa25b8950e2d1ab2303f234f4b
CLIENT_TRAFFIC_SECRET_0 1696fb36a778109e25eb6a2a0040e10fb3b5d4c6a3a81f04df60024c31d3f26b d2a733bff36783a6b7e3dc25c7416cb964d81369511223a73a3b5f988656ee54879dc2ff98ac724cb93e3668b830a196
""",
        client_random=h("1696fb36a778109e25eb6a2a0040e10fb3b5d4c6a3a81f04df60024c31d3f26b"),
        finished=h(
            "1703030045d29e31c7978bec88c51552d9de0a0feeb40002e6a22391736eda3a0bb774aeb9af7d1723948e42e9c918a937f59c66"
            "94f9bdccc84a91d54d4f869d8672d2d94e0530023809"
        ),
        request=h(
            "170303005eeaacb577252b0a300c12f0f409e2579f58426a31cd2c81c91099820707fdb9c47c879f629e32bfc042c6c48acd1b6752"
            "b5f723281554afde59be361e0e3dbf1d4b331fe7d23c6da4abac2e103de09217c746f706c3251fc1fcbfe4801817"
        ),
    ),
}


def _capture(code):
    cap = CAPTURES[code]
    return cap, KeyLog.from_text(cap["keylog"]).lookup(cap["client_random"]), SUITES[code]


@pytest.mark.parametrize("code", sorted(CAPTURES))
def test_capture_client_finished(code):
    cap, secrets, suite = _capture(code)
    key, iv = derive_key_iv(secrets.client_hs, suite)
    inner_type, content = decrypt_record(key, iv, 0, cap["finished"])
    assert inner_type == 22  # handshake
    # Finished; verify_data is one hash output long.
    assert content[:4] == bytes([0x14, 0, 0, suite.hash.digest_size])
    assert len(content) == 4 + suite.hash.digest_size


@pytest.mark.parametrize("code", sorted(CAPTURES))
def test_capture_client_request(code):
    cap, secrets, suite = _capture(code)
    key, iv = derive_key_iv(secrets.client_app0, suite)
    assert decrypt_record(key, iv, 0, cap["request"]) == (23, CURL_REQUEST)


@pytest.mark.parametrize("code", sorted(CAPTURES))
def test_capture_handshake_key_does_not_open_app_record(code):
    cap, secrets, suite = _capture(code)
    key, iv = derive_key_iv(secrets.client_hs, suite)
    with raises_tls_error("decrypt_error", "tag mismatch"):
        decrypt_record(key, iv, 0, cap["request"])


def test_capture_wrong_suite_is_rejected():
    # 0x1302 secrets are 48 bytes; deriving them as 0x1301 must not proceed.
    _, secrets, _ = _capture(0x1302)
    with raises_tls_error("decrypt_error", "-byte secret for"):
        derive_key_iv(secrets.client_app0, SUITES[0x1301])
