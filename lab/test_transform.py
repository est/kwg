#!/usr/bin/env python3
"""Property test for the wg_obfs transform - a userspace mirror of
ebpf/wg_obfs.bpf.c.

Why: the real-world symptom was "obfuscated replies never arrive".  One way that
can happen without any network filtering is a *length-dependent* bug in the
incremental checksum math (the init is 148+pad, the reply is 92+pad - different
lengths go down different code paths).  So we check, for EVERY UDP payload
length, that the incremental updates reproduce a full checksum recomputation,
and that the transform round-trips.

Run: python3 lab/test_transform.py
"""
import random
import struct
import sys

KEY0 = 0x37
MARK = 0x5A
PADMAX = 32

MASK = 0xFFFFFFFF


# ---- mirrors of derive_ks() / csum16_add() / csum16_sub() ----------------
def derive_ks(payload4_11):
    """payload4_11 = the 8 bytes after the header (payload[4:12])."""
    n = 0x811C9DC5
    for x in payload4_11:
        n = ((n ^ x) * 0x01000193) & MASK
    n ^= n >> 13
    n = (n * 0x9E3779B1) & MASK
    n ^= n >> 16
    return n


def csum_add(c, w):
    s = (~c & 0xFFFF) + (w & 0xFFFF)
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def csum_sub(c, w):
    s = (~c & 0xFFFF) + (0xFFFF - (w & 0xFFFF))
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ones_complement(data, init=0):
    """Fold a byte string (zero-padded if odd) into a 16-bit sum."""
    if len(data) & 1:
        data = data + b"\x00"
    s = init
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def words(b):
    return [((b[i] << 8) | b[i + 1]) for i in range(0, len(b), 2)]


# ---- the wire transform (both directions), exactly as the C code ---------
def obfuscate(payload, pad):
    """payload = canonical WG message (bytes 0..3 = type,0,0,0). Returns
    (new_payload, updates) where updates is the ordered list of
    (kind, word) that the C code applies to the checksum."""
    hdr = payload[:4]
    assert hdr[1] == 0 and hdr[2] == 0 and hdr[3] == 0
    mtype = hdr[0]
    ks = derive_ks(payload[4:12])
    nh = bytes([
        ((mtype ^ KEY0) ^ (ks & 0xFF)) & 0xFF,
        (pad & 0xFF) ^ ((ks >> 8) & 0xFF),
        ((pad >> 8) & 0xFF) ^ ((ks >> 16) & 0xFF),
        MARK ^ ((ks >> 24) & 0xFF),
    ])
    # header swap: subtract old words, add new words (as the C helper does)
    upd = [("-", w) for w in words(hdr)] + [("+", w) for w in words(nh)]
    out = nh + payload[4:]
    if pad:
        junk = bytes(random.getrandbits(8) for _ in range(pad))
        out += junk
        upd += [("+", w) for w in words(junk)]
        # the UDP length participates TWICE in the checksum: once as the UDP
        # header "len" field and once in the pseudo-header.  Both change.
        old_len, new_len = 8 + len(payload), 8 + len(payload) + pad
        upd += [("-", old_len), ("+", new_len), ("-", old_len), ("+", new_len)]
    return out, upd


def deobfuscate(wire, pad_expected=None):
    ks = derive_ks(wire[4:12])
    h = wire[:4]
    mtype = ((h[0] ^ (ks & 0xFF)) ^ KEY0) & 0xFF
    marker = (h[3] ^ ((ks >> 24) & 0xFF)) & 0xFF
    pad = (h[1] ^ ((ks >> 8) & 0xFF)) | ((h[2] ^ ((ks >> 16) & 0xFF)) << 8)
    if marker != MARK or mtype < 1 or mtype > 4:
        raise ValueError("header check failed")
    if pad % 2 or pad > PADMAX:
        raise ValueError("bad pad")
    body = wire[4:len(wire) - pad] if pad else wire[4:]
    junk = wire[len(wire) - pad:] if pad else b""
    canonical = bytes([mtype, 0, 0, 0]) + body
    upd = ([("-", w) for w in words(junk)] if pad else []) \
        + [("-", w) for w in words(h)] + [("+", w) for w in words(canonical[:4])]
    if pad:
        new_len, old_len = 8 + len(wire), 8 + len(wire) - pad
        upd += [("-", new_len), ("+", old_len), ("-", new_len), ("+", old_len)]
    return canonical, upd


def apply_updates(csum, upd, order):
    """order: '-+' for egress (C order), '+-' for ingress."""
    for kind, w in upd:
        if kind == "-" and "-" in order:
            csum = csum_sub(csum, w)
        elif kind == "+" and "+" in order:
            csum = csum_add(csum, w)
    return csum


# ---- the test -----------------------------------------------------------
def full_udp_csum(pseudo, udp_dgram):
    """UDP checksum of pseudo-header + the full UDP datagram (8-byte UDP header
    with the checksum field zeroed, then the payload)."""
    b = bytearray(udp_dgram)
    b[6] = b[7] = 0
    return ones_complement(pseudo + bytes(b))


def udp_dgram(payload, ulen, sport=51820, dport=51820):
    return struct.pack("!HHHH", sport, dport, ulen, 0) + payload


def pseudo_hdr(src, dst, ulen):
    return src + dst + struct.pack("!I", ulen) + b"\x00\x00\x00\x11"


def main():
    random.seed(1234)
    lo, hi = 12, 1500
    if len(sys.argv) > 2:
        lo, hi = int(sys.argv[1]), int(sys.argv[2])
    bad = []
    edge_0xffff = 0

    for size in range(lo, hi + 1):
        for mtype in (1, 2, 3, 4):
            for pad in (0, 2, 16, 32):
                if pad and (size + pad) % 2:
                    continue
                # build a canonical WG-ish message
                payload = bytes([mtype, 0, 0, 0]) + bytes(
                    random.getrandbits(8) for _ in range(size - 4))
                udp_len = 8 + size                      # even iff size even
                if pad and udp_len % 2:                 # code only pads even
                    continue
                src = bytes(range(16))
                dst = bytes(range(16, 32))
                # original stored checksum
                c0 = full_udp_csum(pseudo_hdr(src, dst, udp_len),
                                   udp_dgram(payload, udp_len))
                if c0 == 0:
                    edge_0xffff += 1

                wire, upd = obfuscate(payload, pad)
                # incremental result (egress order: old- then new+)
                inc = apply_updates(c0, upd, "-+")
                # full recomputation over the obfuscated wire
                full = full_udp_csum(pseudo_hdr(src, dst, udp_len + pad),
                                     udp_dgram(wire, udp_len + pad))
                if inc != full:
                    bad.append(("egress", size, mtype, pad, hex(inc), hex(full)))

                # ingress: from the wire checksum back to the original
                back, upd2 = deobfuscate(wire)
                if back != payload:
                    bad.append(("roundtrip", size, mtype, pad, "", ""))
                inc2 = apply_updates(full, upd2, "+-")
                if inc2 != c0:
                    bad.append(("ingress", size, mtype, pad, hex(inc2), hex(c0)))

    print("sizes %d..%d, cases/type/pad: 4 types x 4 pads" % (lo, hi))
    print("checksum computed as 0x0000 (UDP needs 0xffff): %d" % edge_0xffff)
    if bad:
        print("FAIL: %d mismatches" % len(bad))
        for row in bad[:20]:
            print("  ", row)
        return 1
    print("PASS: incremental checksum == full recomputation, transform round-trips")
    return 0


if __name__ == "__main__":
    sys.exit(main())
