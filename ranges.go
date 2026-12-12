package main

import "net/netip"

func cidr(s string, k kind, label string) special {
	p := netip.MustParsePrefix(s)
	var a [16]byte
	if p.Addr().Is4() {
		b := p.Addr().As4()
		copy(a[:], b[:])
	} else {
		a = p.Addr().As16()
	}
	return special{prefix: a, bits: p.Bits(), kind: k, label: label}
}

// Ranges are pinned only where the distinction matters when reading a log
// (internal or not, loopback, multicast) and kept only where the address
// says nothing about anyone. Small ranges such as the /24 documentation
// blocks are deliberately absent: pinning a /24 in public space leaves its
// public neighbours with only 8 scrambled bits. See the README.
var v4Ranges = []special{
	cidr("0.0.0.0/8", kindKeep, "this network"),
	cidr("10.0.0.0/8", kindPin, "private"),
	cidr("100.64.0.0/10", kindPin, "shared address space"),
	cidr("127.0.0.0/8", kindKeep, "loopback"),
	cidr("169.254.0.0/16", kindPin, "link-local"),
	cidr("172.16.0.0/12", kindPin, "private"),
	cidr("192.168.0.0/16", kindPin, "private"),
	cidr("224.0.0.0/4", kindKeep, "multicast"),
	cidr("240.0.0.0/4", kindKeep, "reserved"), // also holds netmasks and 255.255.255.255
}

var v6Ranges = []special{
	cidr("::/128", kindKeep, "unspecified"),
	cidr("::1/128", kindKeep, "loopback"),
	cidr("::ffff:0.0.0.0/96", kindGraft, "IPv4-mapped"),
	cidr("64:ff9b::/96", kindGraft, "NAT64"),
	cidr("fc00::/8", kindPin, "unique local"),
	cidr("fd00::/8", kindPin, "unique local"),
	cidr("fe80::/64", kindPin, "link-local"),
	cidr("ff00::/8", kindKeep, "multicast"),
	// Solicited-node groups carry the low 24 bits of a unicast address.
	cidr("ff02::1:ff00:0/104", kindPin, "solicited-node multicast"),
}

// MAC ranges are written in transmission bit order, where the first bit is
// I/G (group) and the second is U/L (locally administered).
var macRanges = []special{
	{prefix: [16]byte{0x80}, bits: 1, kind: kindKeep, label: "multicast"},
	{prefix: [16]byte{0x00}, bits: 2, kind: kindPin, label: "unicast"},
	{prefix: [16]byte{0x40}, bits: 2, kind: kindPin, label: "unicast, locally administered"},
	// 33:33:ff:xx:xx:xx, the Ethernet side of solicited-node multicast.
	{prefix: [16]byte{0xcc, 0xcc, 0xff}, bits: 24, kind: kindPin, label: "solicited-node multicast"},
}
