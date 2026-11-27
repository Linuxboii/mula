"""A minimal DNS client: message encode/decode over UDP (with TCP fallback).

No third-party libraries. The encoder and decoder are pure functions so they
can be unit-tested against crafted bytes; the resolver adds the socket I/O.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

# Resource record / query types.
TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
    "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257,
}
TYPE_NAMES = {v: k for k, v in TYPES.items()}

CLASS_IN = 1

# DNS response codes.
RCODES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    4: "NOTIMP", 5: "REFUSED",
}


class DNSError(Exception):
    """Raised on malformed messages or failed lookups."""


@dataclass
class Question:
    name: str
    qtype: int
    qclass: int = CLASS_IN


@dataclass
class ResourceRecord:
    name: str
    rtype: int
    rclass: int
    ttl: int
    data: str  # human-readable rdata


@dataclass
class Message:
    id: int
    flags: int
    questions: list[Question] = field(default_factory=list)
    answers: list[ResourceRecord] = field(default_factory=list)
    authority: list[ResourceRecord] = field(default_factory=list)
    additional: list[ResourceRecord] = field(default_factory=list)

    @property
    def rcode(self) -> int:
        return self.flags & 0x0F

    @property
    def truncated(self) -> bool:
        return bool((self.flags >> 9) & 1)

    @property
    def rcode_name(self) -> str:
        return RCODES.get(self.rcode, f"RCODE{self.rcode}")


# --- Name coding --------------------------------------------------------------

def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if label == "":
            continue
        raw = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode("ascii")
        if len(raw) > 63:
            raise DNSError(f"label too long: {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) name, returning (name, next_offset)."""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen: set[int] = set()

    while True:
        if offset >= len(data):
            raise DNSError("name runs past end of message")
        if offset in seen:
            raise DNSError("compression loop detected")
        seen.add(offset)

        length = data[offset]
        if length & 0xC0 == 0xC0:  # pointer
            if offset + 1 >= len(data):
                raise DNSError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            offset = pointer
            jumped = True
            continue
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length

    return ".".join(labels), next_offset


# --- Message coding -----------------------------------------------------------

def build_query(name: str, qtype: int, qid: int = 0, recursion: bool = True) -> bytes:
    flags = 0x0100 if recursion else 0x0000  # RD bit
    header = struct.pack(">HHHHHH", qid & 0xFFFF, flags, 1, 0, 0, 0)
    question = encode_name(name) + struct.pack(">HH", qtype, CLASS_IN)
    return header + question


def _parse_rdata(rtype: int, data: bytes, rdoffset: int, rdlength: int) -> str:
    end = rdoffset + rdlength
    if rtype == TYPES["A"]:
        return socket.inet_ntop(socket.AF_INET, data[rdoffset:rdoffset + 4])
    if rtype == TYPES["AAAA"]:
        return socket.inet_ntop(socket.AF_INET6, data[rdoffset:rdoffset + 16])
    if rtype in (TYPES["NS"], TYPES["CNAME"], TYPES["PTR"]):
        name, _ = decode_name(data, rdoffset)
        return name or "."
    if rtype == TYPES["MX"]:
        pref = struct.unpack_from(">H", data, rdoffset)[0]
        exch, _ = decode_name(data, rdoffset + 2)
        # A "0 ." exchange is a null MX (RFC 7505): the domain accepts no mail.
        return f"{pref} {exch or '.'}"
    if rtype == TYPES["TXT"]:
        chunks = []
        pos = rdoffset
        while pos < end:
            slen = data[pos]
            pos += 1
            chunks.append(data[pos:pos + slen].decode("utf-8", "replace"))
            pos += slen
        return "".join(chunks)
    if rtype == TYPES["SOA"]:
        mname, pos = decode_name(data, rdoffset)
        rname, pos = decode_name(data, pos)
        serial, refresh, retry, expire, minimum = struct.unpack_from(">IIIII", data, pos)
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype == TYPES["CAA"]:
        flags = data[rdoffset]
        taglen = data[rdoffset + 1]
        tag = data[rdoffset + 2:rdoffset + 2 + taglen].decode("ascii", "replace")
        value = data[rdoffset + 2 + taglen:end].decode("ascii", "replace")
        return f'{flags} {tag} "{value}"'
    # Fallback: hex of raw rdata.
    return data[rdoffset:end].hex()


def _parse_rr(data: bytes, offset: int) -> tuple[ResourceRecord, int]:
    name, offset = decode_name(data, offset)
    rtype, rclass, ttl, rdlength = struct.unpack_from(">HHIH", data, offset)
    offset += 10
    rdata = _parse_rdata(rtype, data, offset, rdlength)
    offset += rdlength
    return ResourceRecord(name, rtype, rclass, ttl, rdata), offset


def parse_message(data: bytes) -> Message:
    if len(data) < 12:
        raise DNSError("message shorter than DNS header")
    qid, flags, qd, an, ns, ar = struct.unpack_from(">HHHHHH", data, 0)
    msg = Message(id=qid, flags=flags)
    offset = 12

    for _ in range(qd):
        name, offset = decode_name(data, offset)
        qtype, qclass = struct.unpack_from(">HH", data, offset)
        offset += 4
        msg.questions.append(Question(name, qtype, qclass))

    for count, bucket in ((an, msg.answers), (ns, msg.authority), (ar, msg.additional)):
        for _ in range(count):
            rr, offset = _parse_rr(data, offset)
            bucket.append(rr)

    return msg


# --- Resolver -----------------------------------------------------------------

class Resolver:
    """Sends queries to a single recursive resolver over UDP (TCP on truncation)."""

    def __init__(self, server: str = "1.1.1.1", port: int = 53, timeout: float = 4.0):
        self.server = server
        self.port = port
        self.timeout = timeout

    def query(self, name: str, rtype: str | int) -> Message:
        qtype = TYPES[rtype] if isinstance(rtype, str) else rtype
        qid = struct.unpack(">H", _rand2())[0]
        packet = build_query(name, qtype, qid)

        reply = self._udp_exchange(packet)
        msg = parse_message(reply)
        if msg.truncated:
            msg = parse_message(self._tcp_exchange(packet))
        return msg

    def _udp_exchange(self, packet: bytes) -> bytes:
        family = socket.AF_INET6 if ":" in self.server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(packet, (self.server, self.port))
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout as exc:
                raise DNSError(f"timeout querying {self.server}") from exc
            return data

    def _tcp_exchange(self, packet: bytes) -> bytes:
        family = socket.AF_INET6 if ":" in self.server else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect((self.server, self.port))
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            length_bytes = _recv_exact(sock, 2)
            (length,) = struct.unpack(">H", length_bytes)
            return _recv_exact(sock, length)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise DNSError("connection closed early")
        buf.extend(chunk)
    return bytes(buf)


def _rand2() -> bytes:
    import os
    return os.urandom(2)
