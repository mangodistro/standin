package main

import (
	"math/rand"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestFormat6(t *testing.T) {
	cases := []struct {
		in   string
		st   style6
		want string
	}{
		{"2001:db8:0:0:1:0:0:1", style6{}, "2001:db8::1:0:0:1"},    // first of two equal runs
		{"2001:0:0:1:0:0:0:1", style6{}, "2001:0:0:1::1"},          // the longer run wins
		{"2001:db8:0:1:1:1:1:1", style6{}, "2001:db8:0:1:1:1:1:1"}, // one zero group stays
		{"::", style6{}, "::"},
		{"::1", style6{}, "::1"},
		{"1::", style6{}, "1::"},
		{"2001:db8::1", style6{form: expanded}, "2001:0db8:0000:0000:0000:0000:0000:0001"},
		{"2001:db8::1", style6{form: uncompressed}, "2001:db8:0:0:0:0:0:1"},
		{"2001:db8::ab", style6{upper: true}, "2001:DB8::AB"},
		{"::ffff:1.2.3.4", style6{dotted: true}, "::ffff:1.2.3.4"},
		{"::1.2.3.4", style6{dotted: true}, "::1.2.3.4"},
		{"64:ff9b::1.2.3.4", style6{dotted: true}, "64:ff9b::1.2.3.4"},
		{"1:2:3:4:5:6:1.2.3.4", style6{dotted: true}, "1:2:3:4:5:6:1.2.3.4"},
		{"1:0:0:0:0:0:1.2.3.4", style6{dotted: true}, "1::1.2.3.4"},
	}
	for _, c := range cases {
		if got := format6(netip.MustParseAddr(c.in).As16(), c.st); got != c.want {
			t.Errorf("format6(%s, %+v) = %s, want %s", c.in, c.st, got, c.want)
		}
	}
	// The canonical form must agree with the standard library, which
	// implements RFC 5952. Zero groups are made common on purpose.
	r := rand.New(rand.NewSource(4))
	for i := 0; i < 50000; i++ {
		var a [16]byte
		for g := 0; g < 8; g++ {
			if r.Intn(2) == 0 {
				a[2*g], a[2*g+1] = byte(r.Intn(256)), byte(r.Intn(256))
			}
		}
		addr := netip.AddrFrom16(a)
		if addr.Is4In6() {
			continue // the library prints these dotted
		}
		if got, want := format6(a, style6{}), addr.String(); got != want {
			t.Fatalf("format6 = %s, netip = %s", got, want)
		}
	}
}

func TestStyleOf6(t *testing.T) {
	cases := map[string]style6{
		"2001:db8::1":                             {},
		"3e06:fe3f:843e:3ff:82c7:843d:5f0e:2cf1":  {}, // no zero groups: nothing to go on
		"3e06:fe3f:843e:13ff:82c7:843d:5f0e:2cf1": {}, // four digits each, but no padding seen
		"2001:0db8:0000:0000:0000:0000:0000:0001": {form: expanded},
		"2001:db8:0:0:0:0:0:1":                    {form: uncompressed},
		"2001:db8:0:1:1:1:1:1":                    {}, // one zero group is canonical
		"FE80::1":                                 {upper: true},
		"fe80::1":                                 {},
		"::ffff:10.0.0.1":                         {dotted: true},
		"0000:0000:0000:0000:0000:ffff:10.0.0.1":  {form: expanded, dotted: true},
	}
	for in, want := range cases {
		if got := styleOf6(in); got != want {
			t.Errorf("styleOf6(%s) = %+v, want %+v", in, got, want)
		}
	}
}

func rewriteString(m *mapper, s string) string {
	return string(m.rewrite(nil, []byte(s)))
}

func TestRewriteKeepsSpelling(t *testing.T) {
	m := newMapper(refKey, false, false)
	cases := []struct {
		in      string
		pattern string
	}{
		{"192.168.001.010", `^192\.168\.\d{3}\.\d{3}$`},
		{"010.1.2.3", `^010\.\d{1,3}\.\d{1,3}\.\d{1,3}$`},
		{"2001:DB8::AB", `^[0-9A-F:]+$`},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", `^([0-9a-f]{4}:){7}[0-9a-f]{4}$`},
		{"00-00-5E-00-53-02", `^([0-9A-F]{2}-){5}[0-9A-F]{2}$`},
		{"00:00:5e:00:53:02", `^([0-9a-f]{2}:){5}[0-9a-f]{2}$`},
		{"0000.5e00.5303", `^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$`},
		{"fe80::1%eth0", `^fe80::[0-9a-f:]+%eth0$`},
		{"::ffff:198.51.100.7", `^::ffff:\d+\.\d+\.\d+\.\d+$`},
		{"[2001:db8::1]:8080", `^\[[0-9a-f:]+\]:8080$`},
	}
	for _, c := range cases {
		got := rewriteString(m, c.in)
		if !regexp.MustCompile(c.pattern).MatchString(got) {
			t.Errorf("%s -> %s, does not match %s", c.in, got, c.pattern)
		}
		if got == c.in {
			t.Errorf("%s was not replaced", c.in)
		}
	}
}

func TestLinesWithoutAddressesPassThrough(t *testing.T) {
	m := newMapper(refKey, false, false)
	for _, s := range []string{
		"", "\n", "plain text\n", "v1.2.3.4 and 1.2.3.4.5\r\n",
		"std::move(x); // 12:30:01\n", "\xff\xfe binary \x00 bytes\n",
		"loopback 127.0.0.1 ::1 any 0.0.0.0 :: mask 255.255.255.0 mcast 239.1.2.3 ff02::fb\n",
		"broadcast ff:ff:ff:ff:ff:ff, multicast 01:00:5e:00:00:fb\n",
	} {
		if got := rewriteString(m, s); got != s {
			t.Errorf("%q changed to %q", s, got)
		}
	}
}

func TestNetworksStayNetworks(t *testing.T) {
	m := newMapper(refKey, false, false)
	got := strings.Fields(rewriteString(m, "10.20.30.0/24 10.20.30.77/24 10.20.30.77 2001:db8:abcd::/48 2001:db8:abcd:1::5"))
	net4 := netip.MustParsePrefix(got[0])
	if net4.Masked() != net4 || net4.Bits() != 24 {
		t.Fatalf("network became %s", got[0])
	}
	iface := netip.MustParsePrefix(got[1])
	if iface.Masked() == iface || !net4.Contains(iface.Addr()) || got[1] != got[2]+"/24" {
		t.Fatalf("interface address %s is not in %s, or differs from %s", got[1], got[0], got[2])
	}
	net6 := netip.MustParsePrefix(got[3])
	if net6.Masked() != net6 || !net6.Contains(netip.MustParseAddr(got[4])) {
		t.Fatalf("%s does not contain %s", got[3], got[4])
	}
}

func TestSameAddressEveryWhereItAppears(t *testing.T) {
	m := newMapper(refKey, false, false)
	got := strings.Fields(rewriteString(m, "198.51.100.7 7.100.51.198.in-addr.arpa ::ffff:198.51.100.7 64:ff9b::198.51.100.7 198.051.100.007"))
	want := got[0]
	parts := strings.Split(want, ".")
	rev := parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0] + ".in-addr.arpa"
	if got[1] != rev || got[2] != "::ffff:"+want || got[3] != "64:ff9b::"+want {
		t.Fatalf("inconsistent stand-ins: %q", got)
	}
	if a, b := netip.MustParseAddr(want), parse4Plain(got[4]); a != b {
		t.Fatalf("padded form maps to %s, plain to %s", got[4], want)
	}
}

func parse4Plain(s string) netip.Addr {
	a, _ := parse4(s)
	return netip.AddrFrom4([4]byte(a[:4]))
}

func TestReverseRoundTrip(t *testing.T) {
	fwd := newMapper(refKey, false, false)
	rev := newMapper(refKey, false, true)
	sample, err := os.ReadFile("testdata/sample.log")
	if err != nil {
		t.Fatal(err)
	}
	// Spelled canonically, text comes back byte for byte.
	for _, line := range strings.SplitAfter(string(sample), "\n") {
		if back := rewriteString(rev, rewriteString(fwd, line)); back != line {
			t.Errorf("round trip changed\n%q\nto\n%q", line, back)
		}
	}
	// Other spellings come back as the same addresses. The stand-in for an
	// uncompressed address may have no zero groups left to show the style.
	for _, s := range []string{"2001:db8:0:0:1:0:0:1", "0:0:5e:0:53:4", "192.168.001.010", "FE80::A"} {
		out := rewriteString(fwd, s)
		back := rewriteString(rev, out)
		if !sameAddress(s, back) {
			t.Errorf("%s -> %s -> %s", s, out, back)
		}
	}
}

func sameAddress(a, b string) bool {
	if pa, err := netip.ParseAddr(a); err == nil {
		pb, err := netip.ParseAddr(b)
		return err == nil && pa == pb
	}
	if strings.Count(a, ".") == 3 {
		return parse4Plain(a) == parse4Plain(b)
	}
	x, _ := parseMAC(a)
	y, _ := parseMAC(b)
	return x == y
}

func TestCryptoPAnModeChangesEverything(t *testing.T) {
	m := newMapper(refKey, true, false)
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "224.0.0.251"} {
		if got := rewriteString(m, s); got == s {
			t.Errorf("--cryptopan left %s alone", s)
		}
	}
	if label, kept := m.classify("127.0.0.1", aIPv4); label != "loopback" || kept {
		t.Errorf("classify under --cryptopan: %s %v", label, kept)
	}
	// MACs do not have a Crypto-PAn form; their rules do not change.
	if got := rewriteString(m, "ff:ff:ff:ff:ff:ff"); got != "ff:ff:ff:ff:ff:ff" {
		t.Errorf("broadcast MAC changed to %s", got)
	}
}
