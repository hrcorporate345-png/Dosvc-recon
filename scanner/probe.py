"""Raw TCP probe for Windows Delivery Optimization (DoSvc) peer port 7680.

Notes on the protocol (reverse-engineered publicly by Sygnia / remyhax):
- DoSvc opens TCP 7680 only while it has active peer traffic.
- It sends NO banner on connect. A response appears only after a valid
  frame: htonl(len("Swarm protocol")) || "Swarm protocol" || infohash[32] || peer_id[20]
- Therefore this probe records two phases separately: empty banner read
  and post-handshake read, both as observed byte counts.
"""
from __future__ import annotations

import secrets
import socket
import struct
import time
from dataclasses import dataclass, asdict

SWARM_MAGIC = b"Swarm protocol"
INFOHASH_LEN = 32
PEER_ID_LEN = 20
DO_PORT = 7680


@dataclass
class ProbeResult:
    host: str
    port: int
    tcp_open: bool
    connect_rtt_ms: float | None
    banner_bytes: int
    handshake_sent: bool
    response_bytes: int
    response_preview_hex: str
    error: str | None
    duration_ms: float

    def to_dict(self) -> dict:
        return asdict(self)


def handshake_frame(infohash: bytes | None = None, peer_id: bytes | None = None) -> bytes:
    """Build a Swarm-protocol handshake frame with random infohash/peer-id."""
    infohash = infohash or secrets.token_bytes(INFOHASH_LEN)
    peer_id = peer_id or secrets.token_bytes(PEER_ID_LEN)
    return struct.pack(">I", len(SWARM_MAGIC)) + SWARM_MAGIC + infohash + peer_id


def probe_dosvc(host: str, port: int = DO_PORT, timeout: float = 4.0) -> ProbeResult:
    started = time.perf_counter()
    rtt_ms = None
    banner = b""
    reply = b""
    hs_sent = False
    err = None

    try:
        t0 = time.perf_counter()
        sock = socket.create_connection((host, port), timeout=timeout)
        rtt_ms = round((time.perf_counter() - t0) * 1000, 2)
        sock.settimeout(timeout)
        try:
            banner = sock.recv(64)          # expected empty for DoSvc
        except socket.timeout:
            banner = b""
        sock.sendall(handshake_frame())     # actually send frame
        hs_sent = True
        try:
            reply = sock.recv(256)          # empty until valid swarm hash
        except socket.timeout:
            reply = b""
        sock.close()
    except OSError as exc:
        err = f"{type(exc).__name__}: {exc}"

    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    return ProbeResult(
        host=host,
        port=port,
        tcp_open=(err is None),
        connect_rtt_ms=rtt_ms,
        banner_bytes=len(banner),
        handshake_sent=hs_sent,
        response_bytes=len(reply),
        response_preview_hex=reply[:32].hex(),
        error=err,
        duration_ms=duration_ms,
    )
