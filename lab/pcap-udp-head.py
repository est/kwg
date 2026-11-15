#!/usr/bin/env python3
"""Print the first bytes of every UDP payload in a classic pcap file.

Usage: pcap-udp-head.py FILE [port] [nbytes]

Handy for showing that the WireGuard header on the wire is (or is not) the
canonical 01/02/03/04 00 00 00 pattern.
"""
import struct
import sys

ETH = 14


def iter_udp_payloads(buf, endian):
    """Yield (l3, sport, dport, payload_len, payload_bytes) for each UDP packet."""
    magic = struct.unpack(endian + "I", buf[0:4])[0]
    if magic != 0xA1B2C3D4:
        raise SystemExit("not a classic pcap file")
    off = 24
    while off + 16 <= len(buf):
        _, _, incl, _ = struct.unpack(endian + "IIII", buf[off:off + 16])
        off += 16
        pkt = buf[off:off + incl]
        off += incl
        if len(pkt) < ETH + 20:
            continue
        ethertype = struct.unpack("!H", pkt[12:14])[0]
        l3 = ETH
        while ethertype in (0x8100, 0x88A8, 0x9100) and len(pkt) >= l3 + 4:
            ethertype = struct.unpack("!H", pkt[l3 + 2:l3 + 4])[0]
            l3 += 4
        if ethertype == 0x0800:
            ihl = (pkt[l3] & 0x0f) * 4
            if pkt[l3 + 9] != 17:
                continue
            uoff = l3 + ihl
        elif ethertype == 0x86DD:
            if pkt[l3 + 6] != 17:
                continue
            uoff = l3 + 40
        else:
            continue
        if len(pkt) < uoff + 8:
            continue
        sport, dport, _l, _c = struct.unpack("!HHHH", pkt[uoff:uoff + 8])
        payload = pkt[uoff + 8:]
        yield (ethertype, sport, dport, len(payload), payload)


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    path = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    n = int(sys.argv[3]) if len(sys.argv) > 3 else 8
    raw = open(path, "rb").read()
    endian = "<" if raw[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    seen = 0
    for ethertype, sport, dport, plen, payload in iter_udp_payloads(raw, endian):
        if port and sport != port and dport != port:
            continue
        head = " ".join("%02x" % b for b in payload[:n])
        kind = "IPv6" if ethertype == 0x86DD else "IPv4"
        print("%s %5d -> %-5d len=%-4d %s" % (kind, sport, dport, plen, head))
        seen += 1
    if not seen:
        print("(no matching UDP packets)")


if __name__ == "__main__":
    main()
