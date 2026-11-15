// SPDX-License-Identifier: GPL-2.0
/*
 * wg_obfs.bpf.c - transparent WireGuard message obfuscation with tc-bpf
 *
 * Goal: make WireGuard's fixed wire header (01/02/03/04 00 00 00) invisible to
 * naive DPI, without touching the WireGuard code at all.  We do it by rewriting
 * the first 4 bytes of the UDP payload as the packet traverses the NIC:
 *
 *   egress  (packet leaving the WG endpoint)  : canonical header -> obfuscated
 *   ingress (packet arriving at  the WG endpoint): obfuscated       -> canonical
 *
 * Because the peer restores the exact original bytes *before* the packet reaches
 * its UDP socket, WireGuard's MAC1/MAC2 (which cover the header) still validate
 * and the kernel module is 100% unmodified.
 *
 * Wire format of the obfuscated 4-byte header (occupies the same slot as the
 * original type field):
 *
 *   byte0 = type ^ OBF_KEY0          (type is 1=init 2=resp 3=cookie 4=data)
 *   byte1 = pad & 0xff               (handshake junk padding, even, in bytes)
 *   byte2 = (pad >> 8) & 0xff
 *   byte3 = OBF_MARK                 (marker so the receiver can recognise us)
 *
 * Optionally OBF_PAD junk bytes are appended to the *tail* of handshake
 * payloads and stripped by the peer, which breaks the fixed-length fingerprint
 * (148 / 92 / 64 bytes).  Trailing padding avoids any packet memmove, it is a
 * pure tail grow in egress and a tail shrink in ingress.
 *
 * Everything is compile-time configurable (see the Makefile) so the resulting
 * object file can be shipped to OpenWrt as-is, no userspace loader needed.
 *
 * Checksums are updated incrementally (RFC 1624) by hand - no bpf_l*_csum_*
 * helpers are used, which keeps the semantics unambiguous and portable.
 */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* ---- compile-time configuration ---------------------------------------- */
#ifndef WG_PORT
#define WG_PORT 51820           /* local WireGuard listening port */
#endif
#ifndef OBF_PORT_HI
#define OBF_PORT_HI WG_PORT     /* obfuscate UDP ports in [WG_PORT, OBF_PORT_HI] */
#endif
#ifndef OBF_KEY0
#define OBF_KEY0 0x37           /* 8-bit mask applied to the type byte */
#endif
#ifndef OBF_MARK
#define OBF_MARK 0x5A           /* marker byte written to header byte 3 */
#endif
#ifndef OBF_PAD
#define OBF_PAD 1               /* 0/1: pad handshake packets */
#endif
#ifndef OBF_PADMAX
#define OBF_PADMAX 32           /* must be a power of two, > 0 */
#endif
/*
 * How many times the pseudo-header length delta is folded into the egress
 * checksum field.  The egress skb is CHECKSUM_PARTIAL (the field is only a
 * partial sum that the kernel completes after our hook), so the right amount
 * is not obvious and is calibrated empirically; see docs/design.md.
 *   0 = leave the field untouched, 1 = +pad, -1 = -pad, 2 = +2*pad
 */
#ifndef OBF_CSUM_PAD_MUL
#define OBF_CSUM_PAD_MUL -1
#endif
/*
 * 1 = also obfuscate transport-data packets (type 4).  Setting 0 leaves data
 * untouched and only rewrites the handshake (init/response/cookie), which is
 * what "hide the WireGuard handshake from DPI" actually needs.  It also keeps
 * the per-packet cost off the hot path (measured: obfuscating every data packet
 * on a MIPS router caused ~44% TCP retransmits and an 8x throughput drop).
 */
#ifndef OBF_DATA
#define OBF_DATA 1
#endif

#define ETH_HLEN_  14
#define ETH_P_IP_  0x0800
#define ETH_P_IPV6_ 0x86DD
#define ETH_P_8021Q_ 0x8100
#define ETH_P_8021AD_ 0x88A8
#define IPPROTO_UDP_ 17

struct ethhdr_min {
	__u8  dst[6];
	__u8  src[6];
	__be16 proto;
} __attribute__((packed));

/* ---- RFC1624 incremental checksum helpers ------------------------------ */
/* csum is the stored 16-bit checksum, in **host** byte order. */
static __always_inline __u16 csum16_add(__u16 csum, __u16 w)
{
	__u32 s = (__u32)(~csum & 0xffff) + (__u32)w;
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return (__u16)~s;
}

static __always_inline __u16 csum16_sub(__u16 csum, __u16 w)
{
	__u32 s = (__u32)(~csum & 0xffff) + (__u32)(0xffff - w);
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return (__u16)~s;
}

/*
 * Derive a 4-byte keystream from the 8 bytes that follow the header
 * (payload bytes 4..11).  Those bytes are *already* random on a WireGuard
 * packet and the receiver can read them untouched, so both ends agree on the
 * keystream without exchanging anything:
 *   handshake : sender index + start of the ephemeral public key
 *   data      : receiver index + packet counter (changes every packet)
 * Result: all four wire header bytes look uniformly random, yet the transform
 * is a cheap bijection.
 */
static __always_inline int derive_ks(struct __sk_buff *skb, __u32 off, __u32 *ks)
{
	__u8 nz[8];
	__u32 nonce = 0x811c9dc5u;
	int i;

	if (bpf_skb_load_bytes(skb, off, nz, 8) < 0)
		return -1;
#pragma unroll
	for (i = 0; i < 8; i++)
		nonce = (nonce ^ nz[i]) * 0x01000193u;
	nonce ^= nonce >> 13;
	nonce *= 0x9E3779B1u;
	nonce ^= nonce >> 16;
	*ks = nonce;
	return 0;
}

/* ---- parsed packet layout ---------------------------------------------- */
struct pkt {
	__u32 udp_off;        /* offset of the UDP header */
	__u32 payload_off;    /* offset of the UDP payload */
	__u32 payload_len;    /* UDP payload length */
	__u32 ip_off;         /* offset of the IP header */
	__u8  is_ipv6;
	__u32 ip_len_off;     /* byte offset of the IP length field */
	__u16 ip_len;         /* host-order current IP length field value */
	__u16 sport;          /* UDP source port, host order */
	__u16 dport;          /* UDP destination port, host order */
	__u16 udp_len;        /* host-order current UDP length field value */
	__u16 udp_check;      /* host-order UDP checksum (0 == disabled) */
	__u8  no_csum;        /* 1 if UDP checksum must not be touched (IPv4 0) */
};

/*
 * Parse eth [+ one VLAN tag] + ip/ipv6 + udp.  Returns 0 on success.
 * 'buf' must be at least 40 bytes, it is used as scratch for header loads.
 */
static __always_inline int parse_pkt(struct __sk_buff *skb,
				     struct pkt *p,
				     __u8 *scratch)
{
	struct ethhdr_min *eth = (struct ethhdr_min *)scratch;
	__u32 l3 = ETH_HLEN_;
	__be16 proto;

	if (bpf_skb_load_bytes(skb, 0, scratch, 14) < 0)
		return -1;
	proto = eth->proto;

	if (proto == bpf_htons(ETH_P_8021Q_) || proto == bpf_htons(ETH_P_8021AD_)) {
		if (bpf_skb_load_bytes(skb, l3 + 2, &proto, 2) < 0)
			return -1;
		l3 += 4;
	}

	p->ip_off = l3;
	p->is_ipv6 = 0;
	p->no_csum = 0;

	if (proto == bpf_htons(ETH_P_IP_)) {
		__u8 ip[20];
		__u8 ihl;

		if (bpf_skb_load_bytes(skb, l3, ip, 20) < 0)
			return -1;
		if ((ip[0] & 0xf0) != 0x40)
			return -1;
		ihl = (ip[0] & 0x0f) * 4;
		if (ihl < 20)
			return -1;
		if (ip[9] != IPPROTO_UDP_)
			return -1;
		p->ip_len_off = l3 + 2;
		p->ip_len = ((__u16)ip[2] << 8) | ip[3];
		p->udp_off = l3 + ihl;
	} else if (proto == bpf_htons(ETH_P_IPV6_)) {
		__u8 ip6[40];

		if (bpf_skb_load_bytes(skb, l3, ip6, 40) < 0)
			return -1;
		if ((ip6[0] >> 4) != 6)
			return -1;
		if (ip6[6] != IPPROTO_UDP_)   /* no extension-header chasing */
			return -1;
		p->is_ipv6 = 1;
		p->ip_len_off = l3 + 4;
		p->ip_len = ((__u16)ip6[4] << 8) | ip6[5];
		p->udp_off = l3 + 40;
	} else {
		return -1;
	}

	{
		__u8 udp[8];

		if (bpf_skb_load_bytes(skb, p->udp_off, udp, 8) < 0)
			return -1;
		p->sport     = ((__u16)udp[0] << 8) | udp[1];
		p->dport     = ((__u16)udp[2] << 8) | udp[3];
		p->udp_len   = ((__u16)udp[4] << 8) | udp[5];
		p->udp_check = ((__u16)udp[6] << 8) | udp[7];
	}

	if (p->udp_len < 8)
		return -1;
	p->payload_off = p->udp_off + 8;
	p->payload_len = p->udp_len - 8;
	if (!p->is_ipv6 && p->udp_check == 0)
		p->no_csum = 1;

	return 0;
}

/* Only touch UDP whose source or destination port is in the WireGuard range. */
static __always_inline int port_match(const struct pkt *p)
{
	return (p->sport >= WG_PORT && p->sport <= OBF_PORT_HI) ||
	       (p->dport >= WG_PORT && p->dport <= OBF_PORT_HI);
}

/* Write a host-order 16-bit value back into the packet (network order). */
static __always_inline void store_be16(struct __sk_buff *skb, __u32 off, __u16 val)
{
	__be16 v = bpf_htons(val);

	bpf_skb_store_bytes(skb, off, &v, 2, 0);
}

/* Add/sub the checksum contribution of a 4-byte region change, in place. */
static __always_inline int udp_csum_swap4(struct __sk_buff *skb, struct pkt *p,
					  const __u8 *oldm, const __u8 *newm)
{
	__u16 c;

	if (p->no_csum)
		return 0;

	c = p->udp_check;
	c = csum16_sub(c, ((__u16)oldm[0] << 8) | oldm[1]);
	c = csum16_sub(c, ((__u16)oldm[2] << 8) | oldm[3]);
	c = csum16_add(c, ((__u16)newm[0] << 8) | newm[1]);
	c = csum16_add(c, ((__u16)newm[2] << 8) | newm[3]);
	p->udp_check = c;
	store_be16(skb, p->udp_off + 6, c);
	return 0;
}

/* ---- egress: canonical -> obfuscated ----------------------------------- */
static __always_inline int obfuscate(struct __sk_buff *skb)
{
	__u8 scratch[40];
	struct pkt p;
	__u8 oldhdr[4];
	__u8 newhdr[4];
	__u16 pad = 0;
	__u8 type;
	__u32 ks;

	if (parse_pkt(skb, &p, scratch) < 0)
		return TC_ACT_OK;
	if (!port_match(&p))
		return TC_ACT_OK;
	if (p.payload_len < 12)
		return TC_ACT_OK;

	/* only touch packets whose header is the canonical 01..04 00 00 00 */
	if (bpf_skb_load_bytes(skb, p.payload_off, oldhdr, 4) < 0)
		return TC_ACT_OK;
	if (oldhdr[1] || oldhdr[2] || oldhdr[3])
		return TC_ACT_OK;
	type = oldhdr[0];
	if (type < 1 || type > 4)
		return TC_ACT_OK;
	if (!OBF_DATA && type == 4)
		return TC_ACT_OK;
	if (derive_ks(skb, p.payload_off + 4, &ks) < 0)
		return TC_ACT_OK;

	/*
	 * Handshake padding (init/resp/cookie only): 2..OBF_PADMAX bytes, even.
	 * Derived arithmetically from the random value so the *verifier* can
	 * prove the length is non-zero - a bare "if (pad)" is not enough on 6.6
	 * ("R4 invalid zero-sized read" from bpf_skb_store_bytes).
	 */
	if (OBF_PAD && type != 4 && !(p.udp_len & 1))
		pad = (__u16)(((bpf_get_prandom_u32() & (OBF_PADMAX / 2 - 1)) * 2) + 2);

	newhdr[0] = (__u8)((type ^ (OBF_KEY0 & 0xff)) ^ (ks & 0xff));
	newhdr[1] = (__u8)((pad & 0xff) ^ ((ks >> 8) & 0xff));
	newhdr[2] = (__u8)(((pad >> 8) & 0xff) ^ ((ks >> 16) & 0xff));
	newhdr[3] = (__u8)((OBF_MARK & 0xff) ^ ((ks >> 24) & 0xff));

	/* grow the tail first so the payload is final before checksums are fixed */
	if (pad) {
		__u8 junk[OBF_PADMAX];
		__u32 plen = pad, i;

		/* clamps pin the verifier's length range to [2, OBF_PADMAX] */
		if (plen < 2)
			plen = 2;
		if (plen > OBF_PADMAX)
			plen = OBF_PADMAX;
		barrier_var(plen);

		/* fill junk with random bytes */
		for (i = 0; i < OBF_PADMAX / 4; i++) {
			__u32 r = bpf_get_prandom_u32();

			__builtin_memcpy(&junk[i * 4], &r, 4);
		}
		if (bpf_skb_change_tail(skb, skb->len + plen, 0) < 0)
			return TC_ACT_OK;
		if (bpf_skb_store_bytes(skb, p.payload_off + p.payload_len,
					junk, plen, 0) < 0)
			return TC_ACT_OK;

		/*
		 * EGRESS IS CHECKSUM_PARTIAL: WireGuard sends via udp_set_csum(),
		 * which leaves the field holding only the complemented *pseudo
		 * header* sum and has the kernel/NIC complete it (validate_xmit_skb)
		 * AFTER this hook, by summing the datagram from the UDP header
		 * onwards.  Therefore the swapped header bytes and the appended junk
		 * must NOT be folded into the field - the completer sums them - and
		 * the only thing that is ours to fix is the UDP length, which lives
		 * in the pseudo header.  (Folding everything in, as a finished
		 * checksum would need, is wrong by 2*pad and is silently tolerated
		 * by veth/virtio but dropped by anything that validates.)
		 */
		if (!p.no_csum) {
			__u16 c = p.udp_check;

#if OBF_CSUM_PAD_MUL == 1
			c = csum16_add(c, plen);
#elif OBF_CSUM_PAD_MUL == -1
			c = csum16_sub(c, plen);
#elif OBF_CSUM_PAD_MUL == 2
			c = csum16_add(c, plen);
			c = csum16_add(c, plen);
#elif OBF_CSUM_PAD_MUL == -2
			c = csum16_sub(c, plen);
			c = csum16_sub(c, plen);
#else
			(void)plen;      /* 0: do not touch the field */
#endif
			p.udp_check = c;
			store_be16(skb, p.udp_off + 6, c);
		}

		/* fix up lengths */
		p.udp_len += plen;
		store_be16(skb, p.udp_off + 4, p.udp_len);
		p.ip_len += plen;
		store_be16(skb, p.ip_len_off, p.ip_len);
		if (!p.is_ipv6) {
			/* incremental IPv4 header checksum for the tot_len change */
			__u8 ipck[2];
			__u16 ipc;

			if (bpf_skb_load_bytes(skb, p.ip_off + 10, ipck, 2) < 0)
				return TC_ACT_OK;
			ipc = ((__u16)ipck[0] << 8) | ipck[1];
			ipc = csum16_sub(ipc, p.ip_len - plen);
			ipc = csum16_add(ipc, p.ip_len);
			store_be16(skb, p.ip_off + 10, ipc);
		}
	}

	/*
	 * Do NOT fold the header swap into the checksum field: see the
	 * CHECKSUM_PARTIAL note above.  On ingress the field is a finished
	 * checksum, so deobfuscate() does apply the full swap algebra.
	 */
	if (bpf_skb_store_bytes(skb, p.payload_off, newhdr, 4, 0) < 0)
		return TC_ACT_OK;

	return TC_ACT_OK;
}

/* ---- ingress: obfuscated -> canonical --------------------------------- */
static __always_inline int deobfuscate(struct __sk_buff *skb)
{
	__u8 scratch[40];
	struct pkt p;
	__u8 hdr[4];
	__u8 newhdr[4];
	__u16 pad;
	__u8 type;
	__u32 ks;

	if (parse_pkt(skb, &p, scratch) < 0)
		return TC_ACT_OK;
	if (!port_match(&p))
		return TC_ACT_OK;
	if (p.payload_len < 12)
		return TC_ACT_OK;

	if (bpf_skb_load_bytes(skb, p.payload_off, hdr, 4) < 0)
		return TC_ACT_OK;
	/* never touch an already-canonical packet (e.g. data when OBF_DATA=0) */
	if (!hdr[1] && !hdr[2] && !hdr[3])
		return TC_ACT_OK;
	if (derive_ks(skb, p.payload_off + 4, &ks) < 0)
		return TC_ACT_OK;

	type = (__u8)((hdr[0] ^ (ks & 0xff)) ^ (OBF_KEY0 & 0xff));
	if (type < 1 || type > 4)
		return TC_ACT_OK;
	if ((__u8)(hdr[3] ^ ((ks >> 24) & 0xff)) != (OBF_MARK & 0xff))
		return TC_ACT_OK;

	pad = (__u16)(hdr[1] ^ ((ks >> 8) & 0xff));
	pad |= (__u16)(hdr[2] ^ ((ks >> 16) & 0xff)) << 8;
	if (pad & 1 || pad > OBF_PADMAX)
		return TC_ACT_OK;
	if (p.payload_len < 4 + pad)
		return TC_ACT_OK;

	if (pad) {
		__u8 junk[OBF_PADMAX];
		__u32 plen = pad, n, k;
		__u16 c;

		/* plen is provably in [2, OBF_PADMAX] (pad != 0, even, <= max) */
		if (plen < 2)
			plen = 2;
		barrier_var(plen);
		n = plen / 2;

		k = p.payload_off + p.payload_len - plen;
		if (bpf_skb_load_bytes(skb, k, junk, plen) < 0)
			return TC_ACT_OK;

		/* remove the junk words + the two UDP-length fields from the checksum */
		if (!p.no_csum) {
			__u16 nlen = p.udp_len, olen = (__u16)(p.udp_len - plen);

			c = p.udp_check;
			for (k = 0; k < n; k++)
				c = csum16_sub(c, ((__u16)junk[k * 2] << 8) |
						  junk[k * 2 + 1]);
			/* the UDP length appears twice (UDP header + pseudo header) */
			c = csum16_sub(c, nlen);
			c = csum16_add(c, olen);
			c = csum16_sub(c, nlen);
			c = csum16_add(c, olen);
			p.udp_check = c;
		}

		/* shrink the tail */
		if (bpf_skb_change_tail(skb, skb->len - plen, 0) < 0)
			return TC_ACT_OK;

		if (!p.no_csum)
			store_be16(skb, p.udp_off + 6, p.udp_check);

		p.udp_len -= plen;
		store_be16(skb, p.udp_off + 4, p.udp_len);
		p.ip_len -= plen;
		store_be16(skb, p.ip_len_off, p.ip_len);
		if (!p.is_ipv6) {
			__u8 ipck[2];
			__u16 ipc;

			if (bpf_skb_load_bytes(skb, p.ip_off + 10, ipck, 2) < 0)
				return TC_ACT_OK;
			ipc = ((__u16)ipck[0] << 8) | ipck[1];
			ipc = csum16_sub(ipc, p.ip_len + plen);
			ipc = csum16_add(ipc, p.ip_len);
			store_be16(skb, p.ip_off + 10, ipc);
		}
	}

	newhdr[0] = type;
	newhdr[1] = 0;
	newhdr[2] = 0;
	newhdr[3] = 0;
	udp_csum_swap4(skb, &p, hdr, newhdr);
	if (bpf_skb_store_bytes(skb, p.payload_off, newhdr, 4, 0) < 0)
		return TC_ACT_OK;

	return TC_ACT_OK;
}

SEC("tc/egress")
int wg_obfs_egress(struct __sk_buff *skb)
{
	return obfuscate(skb);
}

SEC("tc/ingress")
int wg_obfs_ingress(struct __sk_buff *skb)
{
	return deobfuscate(skb);
}

char _license[] SEC("license") = "GPL";
