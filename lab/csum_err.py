#!/usr/bin/env python3
"""Report the egress checksum error: observed wire field vs the true checksum.

For each captured IPv6/UDP packet compute the correct checksum
    true = ~fold(pseudo + S)
where S is the one's-complement sum over the UDP datagram with the checksum
field zeroed, and compare it with the observed field W.  For our obfuscated
handshake inits the payload is 148+pad, so pad = payload_len - 148 and the
error should be a multiple of pad, which tells us the right adjustment.
"""
import struct
import sys


def fold(s):
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s & 0xFFFF


def sum16(b):
    if len(b) & 1:
        b = b + b"\x00"
    s = 0
    for i in range(0, len(b), 2):
        s += (b[i] << 8) | b[i + 1]
    return fold(s)


def packets(path):
    raw = open(path, "rb").read()
    endian = "<" if raw[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    off = 24
    while off + 16 <= len(raw):
        _, _, incl, _ = struct.unpack(endian + "IIII", raw[off:off + 16])
        off += 16
        pkt = raw[off:off + incl]
        off += incl
        if len(pkt) < 14 + 40 or struct.unpack("!H", pkt[12:14])[0] != 0x86DD:
            continue
        l3 = 14
        if pkt[l3 + 6] != 17:
            continue
        uoff = l3 + 40
        src, dst = pkt[l3 + 8:l3 + 24], pkt[l3 + 24:l3 + 40]
        sport, dport, ulen, W = struct.unpack("!HHHH", pkt[uoff:uoff + 8])
        payload = pkt[uoff + 8:uoff + ulen]
        if len(payload) != ulen - 8:
            continue
        pseudo = sum16(src + dst + struct.pack("!I", ulen) + b"\x00\x00\x00\x11")
        S = sum16(struct.pack("!HHH", sport, dport, ulen) + b"\x00\x00" + payload)
        true = (~fold((pseudo + S) & 0xFFFFFFFF)) & 0xFFFF
        err = (W - true) & 0xFFFF
        pad = ulen - 8 - 148
        yield ulen, W, true, err, pad, payload[:1]


def main():
    rows = list(packets(sys.argv[1]))
    print("packets:", len(rows))
    for ulen, W, true, err, pad, b0 in rows:
        ratio = ""
        if pad > 0 and pad <= 32 and (err % pad) == 0:
            ratio = "err=%d*pad" % (err // pad)
        elif err == 0:
            ratio = "OK"
        print("  ulen=%3d W=%04x true=%04x err=%04x pad=%s %s first=%s"
              % (ulen, W, true, err, pad if pad > 0 else "?", ratio, b0.hex()))


if __name__ == "__main__":
    main()
