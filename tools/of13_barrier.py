#!/usr/bin/env python3
"""Minimal, fail-closed OpenFlow 1.3 barrier acknowledgement probe."""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys


OF13 = 4
HELLO = 0
FEATURES_REQUEST, FEATURES_REPLY = 5, 6
BARRIER_REQUEST, BARRIER_REPLY = 20, 21


def message(kind: int, xid: int) -> bytes:
    return struct.pack("!BBHI", OF13, kind, 8, xid)


def receive_exact(connection: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    while size:
        chunk = connection.recv(size)
        if not chunk:
            raise RuntimeError("OpenFlow peer closed before its reply")
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def receive(connection: socket.socket, expected_kind: int, expected_xid: int | None, *, allow_higher_version: bool = False) -> None:
    header = receive_exact(connection, 8)
    version, kind, length, xid = struct.unpack("!BBHI", header)
    version_matches = version >= OF13 if allow_higher_version else version == OF13
    if not version_matches or kind != expected_kind or (expected_xid is not None and xid != expected_xid) or length < 8:
        raise RuntimeError(f"unexpected OpenFlow reply version={version} type={kind} length={length} xid={xid}")
    if length > 8:
        receive_exact(connection, length - 8)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    args = parser.parse_args()
    if not args.socket.startswith("/var/run/openvswitch/") or not args.socket.endswith(".mgmt"):
        raise SystemExit("refusing a non-local OVS management socket")
    if not os.path.exists(args.socket):
        raise SystemExit(f"socket not found: {args.socket}")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(args.socket)
        connection.sendall(message(HELLO, 0))
        receive(connection, HELLO, None, allow_higher_version=True)
        connection.sendall(message(FEATURES_REQUEST, 1))
        receive(connection, FEATURES_REPLY, 1)
        connection.sendall(message(BARRIER_REQUEST, 2))
        receive(connection, BARRIER_REPLY, 2)
    print("OF13_BARRIER_REPLY: PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
