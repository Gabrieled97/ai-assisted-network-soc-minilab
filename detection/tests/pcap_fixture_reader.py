# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent, deliberately restricted reader for the supplied test fixtures.

THIS IS NOT THE PRODUCTION EXTRACTOR. Production uses TShark. This reader
supports one little-endian PCAPNG section, Ethernet/ARP/IPv4, unfragmented TCP
and ICMP, and exact decimal timestamp resolutions. Optional HTTP decoding
accepts one complete GET/POST exchange per flow, with sequential TCP payload
and Content-Length responses. It rejects unsupported framing instead of
pretending to be a complete PCAPNG, TCP or HTTP implementation.

No CSV or TShark manifest is generated here. Packet identities refer to the
actual input bytes, while the tests explicitly label the decoding method.
"""
from collections import defaultdict
from dataclasses import replace
from decimal import Decimal
import hashlib
import ipaddress
from pathlib import Path
import struct

from src.models import Packet


class UnsupportedFixture(ValueError):
    """The restricted test reader cannot establish an unambiguous result."""


def _require(condition, message):
    if not condition:
        raise UnsupportedFixture(message)


def _options(data):
    offset = 0
    while offset < len(data):
        _require(offset + 4 <= len(data), "Truncated PCAPNG option")
        code, length = struct.unpack_from("<HH", data, offset)
        offset += 4
        _require(offset + length <= len(data), "Truncated PCAPNG option value")
        value = data[offset:offset + length]
        offset += (length + 3) & ~3
        if code == 0:
            _require(length == 0, "Invalid end-of-options")
            return
        yield code, value


def _frames(raw):
    offset, section_count, frame = 0, 0, 0
    interfaces = []
    while offset < len(raw):
        _require(offset + 12 <= len(raw), "Truncated PCAPNG block")
        kind, size = struct.unpack_from("<II", raw, offset)
        _require(size >= 12 and size % 4 == 0 and offset + size <= len(raw),
                 "Unsupported or truncated PCAPNG block")
        _require(struct.unpack_from("<I", raw, offset + size - 4)[0] == size,
                 "Inconsistent PCAPNG block length")
        body = raw[offset + 8:offset + size - 4]
        if kind == 0x0A0D0D0A:
            section_count += 1
            _require(section_count == 1 and offset == 0 and len(body) >= 16,
                     "Only one PCAPNG section is supported")
            _require(body[:4] == b"\x4d\x3c\x2b\x1a",
                     "Only little-endian PCAPNG is supported")
            _require(struct.unpack_from("<HH", body, 4) == (1, 0),
                     "Unsupported PCAPNG version")
        elif kind == 1:
            _require(section_count == 1 and len(body) >= 8, "Invalid interface block")
            linktype, reserved, snaplen = struct.unpack_from("<HHI", body)
            _require(linktype == 1 and reserved == 0, "Only Ethernet is supported")
            resolution, time_offset = 6, 0
            for code, value in _options(body[8:]):
                if code == 9:
                    _require(len(value) == 1 and value[0] <= 12,
                             "Only decimal timestamp resolution <= 12 is supported")
                    resolution = value[0]
                elif code == 14:
                    _require(len(value) == 8, "Invalid timestamp offset")
                    time_offset = struct.unpack("<q", value)[0]
            interfaces.append((resolution, time_offset, snaplen))
        elif kind == 6:
            _require(len(body) >= 20, "Invalid enhanced packet block")
            interface, high, low, caplen, original_len = struct.unpack_from("<IIIII", body)
            _require(interface < len(interfaces), "Unknown capture interface")
            resolution, time_offset, snaplen = interfaces[interface]
            _require(caplen == original_len and 20 + ((caplen + 3) & ~3) <= len(body),
                     "Truncated captured packet is unsupported")
            _require(not snaplen or caplen <= snaplen, "Packet exceeds interface snaplen")
            frame += 1
            timestamp = Decimal((high << 32) | low).scaleb(-resolution) + time_offset
            yield frame, timestamp, original_len, body[20:20 + caplen]
        elif kind != 5:
            raise UnsupportedFixture(f"Unsupported PCAPNG block type {kind}")
        offset += size
    _require(section_count == 1 and interfaces, "Missing PCAPNG section/interface")


def _http_message(chunks, request):
    """Return headers/first-line and the frame completing one HTTP message."""
    payload = bytearray()
    ends = []
    next_seq = None
    for index, sequence, data in chunks:
        if next_seq is not None:
            _require(sequence == next_seq,
                     "HTTP fixture has TCP retransmission, overlap, gap or reordering")
        next_seq = sequence + len(data)
        _require(next_seq <= 2 ** 32, "TCP sequence wrap is unsupported")
        payload.extend(data)
        ends.append((len(payload), index))
    separator = payload.find(b"\r\n\r\n")
    _require(separator >= 0, "Incomplete HTTP headers")
    lines = bytes(payload[:separator]).decode("iso-8859-1").split("\r\n")
    first = lines[0].split(" ", 2)
    _require(len(first) == 3, "Unsupported HTTP first line")
    if request:
        _require(first[0] in {"GET", "POST"} and first[2] in {"HTTP/1.0", "HTTP/1.1"},
                 "Only complete HTTP/1 GET/POST requests are supported")
    else:
        _require(first[0] in {"HTTP/1.0", "HTTP/1.1"} and first[1].isdigit()
                 and 200 <= int(first[1]) <= 599,
                 "Only final HTTP/1 responses are supported")
    headers = {}
    for line in lines[1:]:
        _require(":" in line and not line.startswith((" ", "\t")), "Unsupported HTTP header")
        key, value = line.split(":", 1)
        key = key.lower()
        _require(key not in headers, "Duplicate HTTP header is unsupported")
        headers[key] = value.strip()
    _require("transfer-encoding" not in headers, "Transfer-Encoding is unsupported")
    if not request:
        _require("content-length" in headers, "Response without Content-Length is unsupported")
    length = headers.get("content-length", "0")
    _require(length.isascii() and length.isdigit(), "Invalid HTTP Content-Length")
    end = separator + 4 + int(length)
    _require(len(payload) == end,
             "Incomplete HTTP body or multiple HTTP messages in one direction")
    completion_index = next(index for chunk_end, index in ends if chunk_end >= end)
    return first, headers, completion_index


def _decode_http(packets, segments, http_port):
    for stream, directions in sorted(segments.items()):
        clients = [key for key in directions if key[3] == http_port]
        servers = [key for key in directions if key[1] == http_port]
        if not clients and not servers:
            continue
        _require(len(clients) <= 1 and len(servers) <= 1,
                 "Ambiguous HTTP service direction")
        # The supplied Nmap fixture includes a CRLF-only probe. It is not an
        # HTTP request and has no server payload; no HTTP fields are invented.
        if clients and not servers:
            probe = b"".join(chunk[2] for chunk in directions[clients[0]])
            if probe == b"\r\n\r\n":
                continue
        _require(clients and servers, "Incomplete HTTP exchange")
        client, server = clients[0], servers[0]
        _require(client == (server[2], server[3], server[0], server[1]),
                 "HTTP endpoints do not reverse")
        request_line, request_headers, request_index = _http_message(directions[client], True)
        response_line, _, response_index = _http_message(directions[server], False)
        request_packet, response_packet = packets[request_index], packets[response_index]
        _require(response_packet.timestamp >= request_packet.timestamp,
                 "HTTP response predates the complete request")
        packets[request_index] = replace(
            request_packet, http_method=request_line[0], http_uri=request_line[1],
            user_agent=request_headers.get("user-agent", ""),
            response_in=response_packet.frame,
        )
        packets[response_index] = replace(
            response_packet, http_status=int(response_line[1]), http_uri=request_line[1],
            request_in=request_packet.frame,
        )


def read_fixture_packets(path, *, decode_http=False, http_port=8000):
    """Read our original fixtures for independent tests, never production."""
    path = Path(path)
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    packets, streams, syn_sequences = [], {}, {}
    segments = defaultdict(lambda: defaultdict(list))
    for frame, timestamp, original_len, ethernet in _frames(raw):
        _require(len(ethernet) >= 14, "Truncated Ethernet frame")
        packet = Packet(capture=path.name, capture_sha256=digest, frame=frame,
                        timestamp=timestamp, frame_length=original_len)
        ethertype = int.from_bytes(ethernet[12:14], "big")
        if ethertype == 0x0806:
            packets.append(packet)
            continue
        _require(ethertype == 0x0800, f"Unsupported EtherType 0x{ethertype:04x}")
        ip = ethernet[14:]
        _require(len(ip) >= 20 and ip[0] >> 4 == 4, "Invalid IPv4 header")
        header_length = (ip[0] & 15) * 4
        total_length = int.from_bytes(ip[2:4], "big")
        _require(20 <= header_length <= total_length <= len(ip), "Truncated IPv4 packet")
        _require(int.from_bytes(ip[6:8], "big") & 0x3FFF == 0,
                 "Fragmented IPv4 packets are unsupported")
        source = str(ipaddress.IPv4Address(ip[12:16]))
        destination = str(ipaddress.IPv4Address(ip[16:20]))
        packet = replace(packet, src=source, dst=destination)
        transport = ip[header_length:total_length]
        if ip[9] == 1:
            _require(len(transport) >= 8, "Truncated ICMP packet")
            packet = replace(packet, icmp_type=transport[0], icmp_code=transport[1])
        elif ip[9] == 6:
            _require(len(transport) >= 20, "Truncated TCP header")
            source_port, destination_port, sequence = struct.unpack_from("!HHI", transport)
            tcp_header = (transport[12] >> 4) * 4
            _require(20 <= tcp_header <= len(transport), "Invalid TCP header length")
            direction = (source, source_port, destination, destination_port)
            flow = tuple(sorted(((source, source_port), (destination, destination_port))))
            if flow not in streams:
                streams[flow] = len(streams)
            syn, ack, rst = (bool(transport[13] & flag) for flag in (2, 16, 4))
            if syn and not ack:
                _require(direction not in syn_sequences or syn_sequences[direction] == sequence,
                         "Reused TCP four-tuple with a new sequence is unsupported")
                syn_sequences[direction] = sequence
            payload = transport[tcp_header:]
            packet = replace(packet, src_port=source_port, dst_port=destination_port,
                             tcp_stream=streams[flow], syn=syn, ack=ack, rst=rst,
                             tcp_length=len(payload))
            if decode_http and payload and http_port in (source_port, destination_port):
                _require(not syn, "TCP Fast Open is unsupported")
                segments[streams[flow]][direction].append((len(packets), sequence, payload))
        else:
            raise UnsupportedFixture(f"Unsupported IPv4 protocol {ip[9]}")
        packets.append(packet)
    if decode_http:
        _decode_http(packets, segments, http_port)
    return packets
