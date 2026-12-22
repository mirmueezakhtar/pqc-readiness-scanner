"""Asks a TLS server if it supports the hybrid key exchange X25519MLKEM768.

Python can not show which group was used, and older OpenSSL versions do not offer the
hybrid group at all. So this sends one small ClientHello that offers only this group and
no key share yet. A TLS 1.3 server that supports it answers with a HelloRetryRequest that
names the group (RFC 8446, 4.1.4). All others answer with an alert. No session is opened.
"""

from __future__ import annotations

import os
import socket
import struct

X25519MLKEM768 = 0x11EC
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def _vec(data: bytes, size: int) -> bytes:
    return len(data).to_bytes(size, "big") + data


def _ext(kind: int, data: bytes) -> bytes:
    return struct.pack("!H", kind) + _vec(data, 2)


def client_hello(host: str, group: int = X25519MLKEM768) -> bytes:
    name = b"\0" + _vec(host.encode("idna"), 2)
    extensions = b"".join([
        _ext(0, _vec(name, 2)),                                       # server name
        _ext(10, _vec(struct.pack("!H", group), 2)),                  # supported groups
        _ext(13, _vec(struct.pack("!8H", 0x0403, 0x0804, 0x0807, 0x0805, 0x0806, 0x0503, 0x0401, 0x0904), 2)),  # signatures
        _ext(43, _vec(b"\x03\x04", 1)),                               # only TLS 1.3
        _ext(51, _vec(b"", 2)),                                       # empty key share: please tell me the group
    ])
    body = b"\x03\x03" + os.urandom(32) + _vec(os.urandom(32), 1) + _vec(b"\x13\x01\x13\x02\x13\x03", 2) + b"\x01\0" + _vec(extensions, 2)
    return b"\x16\x03\x01" + _vec(b"\x01" + _vec(body, 3), 2)


def retry_group(record: bytes) -> int | None:
    """The group named in a HelloRetryRequest, None for every other answer."""
    if record[:1] != b"\x16" or record[5:6] != b"\x02" or record[11:43] != RETRY:
        return None
    at = 43
    at += 1 + record[at] + 2 + 1        # session id, cipher, compression
    end = at + 2 + int.from_bytes(record[at:at + 2], "big")
    at += 2
    while at + 4 <= min(end, len(record)):
        kind, size = struct.unpack_from("!HH", record, at)
        if kind == 51 and size == 2:
            return int.from_bytes(record[at + 4:at + 6], "big")
        at += 4 + size
    return None


def supports_hybrid(host: str, port: int = 443, timeout: float = 8) -> bool:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.sendall(client_hello(host))
        data = b""
        try:
            while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        except ConnectionResetError:
            return False  # some servers just close
    try:
        return retry_group(data) == X25519MLKEM768
    except (IndexError, struct.error):
        return False
