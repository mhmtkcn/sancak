package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"
)

// ---------------------------------------------------------------- TCP-AO

// TCP-AO (RFC 5925) authenticates every TCP segment like TCP-MD5 does, but
// with modern algorithms and keys that can change without a reset. Linux
// has it from 6.7 (CONFIG_TCP_AO).

const tcpAOAddKey = 38 // TCP_AO_ADD_KEY

type aoAlgorithm struct {
	kernel string // name for the kernel crypto API
	maclen byte
}

// RFC 5926 algorithms, plus HMAC-SHA-256 which most vendors also offer.
var aoAlgorithms = map[string]aoAlgorithm{
	"hmac-sha1":    {"hmac(sha1)", 12},
	"aes-128-cmac": {"cmac(aes128)", 12},
	"hmac-sha256":  {"hmac(sha256)", 16},
}

// tcpAOAdd builds struct tcp_ao_add from <linux/tcp.h>:
//
//	struct __kernel_sockaddr_storage addr;  //   0, 128 bytes
//	char   alg_name[64];                    // 128
//	__s32  ifindex;                         // 192
//	__u32  set_current:1, set_rnext:1, ...  // 196
//	__u16  reserved2;                       // 200
//	__u8   prefix, sndid, rcvid, maclen,    // 202..205
//	       keyflags, keylen;                // 206, 207
//	__u8   key[80];                         // 208
//
// 288 bytes, 8-byte aligned.
func tcpAOAdd(peer netip.Addr, alg string, sndid, rcvid uint8, key string) ([288]byte, error) {
	var b [288]byte
	a, ok := aoAlgorithms[alg]
	if !ok {
		return b, fmt.Errorf("unknown TCP-AO algorithm %q", alg)
	}
	if len(key) == 0 || len(key) > 80 {
		return b, errors.New("TCP-AO key must be 1 to 80 bytes")
	}
	if peer.Is4() {
		binary.NativeEndian.PutUint16(b[0:], syscall.AF_INET)
		ip := peer.As4()
		copy(b[4:], ip[:]) // sockaddr_in.sin_addr
		b[202] = 32
	} else {
		binary.NativeEndian.PutUint16(b[0:], syscall.AF_INET6)
		ip := peer.As16()
		copy(b[8:], ip[:]) // sockaddr_in6.sin6_addr
		b[202] = 128
	}
	copy(b[128:192], a.kernel)
	// set_current and set_rnext are the two lowest bits of the bitfield on
	// little-endian machines and the two highest on big-endian ones.
	var bits uint32 = 0b11
	if binary.NativeEndian.Uint16([]byte{0, 1}) == 1 { // big-endian
		bits = 0b11 << 30
	}
	binary.NativeEndian.PutUint32(b[196:], bits)
	b[203] = sndid
	b[204] = rcvid
	b[205] = a.maclen
	b[207] = byte(len(key))
	copy(b[208:], key)
	return b, nil
}

// setAO installs the neighbor's TCP-AO key on a socket before it connects.
func setAO(fd int, n *neighbor) error {
	b, err := tcpAOAdd(n.addr, n.aoAlg, n.aoSendID, n.aoRecvID, n.aoKey)
	if err != nil {
		return err
	}
	_, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.IPPROTO_TCP, tcpAOAddKey,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0)
	switch e {
	case 0:
		return nil
	case syscall.ENOPROTOOPT:
		return errors.New("this kernel has no TCP-AO (it needs Linux 6.7 or later built with CONFIG_TCP_AO)")
	case syscall.ENOENT:
		return fmt.Errorf("the kernel has no %s for TCP-AO; try another tcp-ao-algorithm", aoAlgorithms[n.aoAlg].kernel)
	}
	return e
}
