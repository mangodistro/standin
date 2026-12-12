package main

import (
	"math/rand"
	"net/netip"
	"testing"
)

// The key from the Crypto-PAn reference code (sample.cpp).
var refKey = [32]byte{21, 34, 23, 141, 51, 164, 207, 128, 19, 10, 91, 22, 73, 144, 125, 16,
	216, 152, 143, 131, 121, 121, 101, 39, 98, 87, 76, 45, 42, 132, 34, 2}

// The sample trace that ships with the Crypto-PAn reference code, as
// reproduced in the test suites of independent implementations.
var refVectors4 = [][2]string{
	{"128.11.68.132", "135.242.180.132"}, {"129.118.74.4", "134.136.186.123"},
	{"130.132.252.244", "133.68.164.234"}, {"141.223.7.43", "141.167.8.160"},
	{"141.233.145.108", "141.129.237.235"}, {"152.163.225.39", "151.140.114.167"},
	{"156.29.3.236", "147.225.12.42"}, {"165.247.96.84", "162.9.99.234"},
	{"166.107.77.190", "160.132.178.185"}, {"192.102.249.13", "252.138.62.131"},
	{"192.215.32.125", "252.43.47.189"}, {"192.233.80.103", "252.25.108.8"},
	{"192.41.57.43", "252.222.221.184"}, {"193.150.244.223", "253.169.52.216"},
	{"195.205.63.100", "255.186.223.5"}, {"198.200.171.101", "249.199.68.213"},
	{"198.26.132.101", "249.36.123.202"}, {"198.36.213.5", "249.7.21.132"},
	{"198.51.77.238", "249.18.186.254"}, {"199.217.79.101", "248.38.184.213"},
	{"202.49.198.20", "245.206.7.234"}, {"203.12.160.252", "244.248.163.4"},
	{"204.184.162.189", "243.192.77.90"}, {"204.202.136.230", "243.178.4.198"},
	{"204.29.20.4", "243.33.20.123"}, {"205.178.38.67", "242.108.198.51"},
	{"205.188.147.153", "242.96.16.101"}, {"205.188.248.25", "242.96.88.27"},
	{"205.245.121.43", "242.21.121.163"}, {"207.105.49.5", "241.118.205.138"},
	{"207.135.65.238", "241.202.129.222"}, {"207.155.9.214", "241.220.250.22"},
	{"207.188.7.45", "241.255.249.220"}, {"207.25.71.27", "241.33.119.156"},
	{"207.33.151.131", "241.1.233.131"}, {"208.147.89.59", "227.237.98.191"},
	{"208.234.120.210", "227.154.67.17"}, {"208.28.185.184", "227.39.94.90"},
	{"208.52.56.122", "227.8.63.165"}, {"209.12.231.7", "226.243.167.8"},
	{"209.238.72.3", "226.6.119.243"}, {"209.246.74.109", "226.22.124.76"},
	{"209.68.60.238", "226.184.220.233"}, {"209.85.249.6", "226.170.70.6"},
	{"212.120.124.31", "228.135.163.231"}, {"212.146.8.236", "228.19.4.234"},
	{"212.186.227.154", "228.59.98.98"}, {"212.204.172.118", "228.71.195.169"},
	{"212.206.130.201", "228.69.242.193"}, {"216.148.237.145", "235.84.194.111"},
	{"216.157.30.252", "235.89.31.26"}, {"216.184.159.48", "235.96.225.78"},
	{"216.227.10.221", "235.28.253.36"}, {"216.254.18.172", "235.7.16.162"},
	{"216.32.132.250", "235.192.139.38"}, {"216.35.217.178", "235.195.157.81"},
	{"24.0.250.221", "100.15.198.226"}, {"24.13.62.231", "100.2.192.247"},
	{"24.14.213.138", "100.1.42.141"}, {"24.5.0.80", "100.9.15.210"},
	{"24.7.198.88", "100.10.6.25"}, {"24.94.26.44", "100.88.228.35"},
	{"38.15.67.68", "64.3.66.187"}, {"4.3.88.225", "124.60.155.63"},
	{"63.14.55.111", "95.9.215.7"}, {"63.195.241.44", "95.179.238.44"},
	{"63.97.7.140", "95.97.9.123"}, {"64.14.118.196", "0.255.183.58"},
	{"64.34.154.117", "0.221.154.117"}, {"64.39.15.238", "0.219.7.41"},
}

// IPv6 vectors from github.com/Yawning/cryptopan, which extends the same
// construction to 128 bits.
var refVectors6 = [][2]string{
	{"::1", "78ff:f001:9fc0:20df:8380:b1f1:704:ed"},
	{"::2", "78ff:f001:9fc0:20df:8380:b1f1:704:ef"},
	{"::ffff", "78ff:f001:9fc0:20df:8380:b1f1:704:f838"},
	{"2001:db8::1", "4401:2bc:603f:d91d:27f:ff8e:e6f1:dc1e"},
	{"2001:db8::2", "4401:2bc:603f:d91d:27f:ff8e:e6f1:dc1c"},
}

func addr16(t *testing.T, s string) [16]byte {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	if a.Is4() {
		var b [16]byte
		v := a.As4()
		copy(b[:], v[:])
		return b
	}
	return a.As16()
}

func str16(a [16]byte, width int) string {
	if width == 32 {
		return netip.AddrFrom4([4]byte(a[:4])).String()
	}
	return netip.AddrFrom16(a).String()
}

func TestCryptoPAnReferenceVectors(t *testing.T) {
	v4, v6, _ := keyedSpaces(refKey, true)
	for _, c := range []struct {
		s       *space
		vectors [][2]string
	}{{v4, refVectors4}, {v6, refVectors6}} {
		for _, v := range c.vectors {
			in, want := addr16(t, v[0]), addr16(t, v[1])
			if got := c.s.walk(in, false, nil); got != want {
				t.Errorf("%s -> %s, want %s", v[0], str16(got, c.s.width), v[1])
			}
			if back := c.s.walk(want, true, nil); back != in {
				t.Errorf("reverse %s -> %s, want %s", v[1], str16(back, c.s.width), v[0])
			}
		}
	}
}

func commonPrefix(a, b *[16]byte, width int) int {
	for i := 0; i < width; i++ {
		if bitAt(a, i) != bitAt(b, i) {
			return i
		}
	}
	return width
}

// randomPair returns two addresses that share a prefix of random length,
// since uniformly random pairs almost never share more than a few bits.
func randomPair(r *rand.Rand, width int) (a, b [16]byte) {
	r.Read(a[:width/8])
	b = a
	share := r.Intn(width + 1)
	for i := share; i < width; i++ {
		setBit(&b, i, byte(r.Intn(2)))
	}
	return a, b
}

func allSpaces(key [32]byte) map[string]*space {
	v4, v6, mac := keyedSpaces(key, false)
	p4, p6, _ := keyedSpaces(key, true)
	return map[string]*space{"v4": v4, "v6": v6, "mac": mac, "plain v4": p4, "plain v6": p6}
}

func TestPrefixPreservedAndInvertible(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	var key [32]byte
	r.Read(key[:])
	for name, s := range allSpaces(key) {
		for i := 0; i < 20000; i++ {
			a, b := randomPair(r, s.width)
			fa, fb := s.walk(a, false, nil), s.walk(b, false, nil)
			// MACs are walked in transmission order, so compare in that order.
			ca, cb, ga, gb := a, b, fa, fb
			if s.wire {
				ca, cb, ga, gb = reverseEachByte(a), reverseEachByte(b), reverseEachByte(fa), reverseEachByte(fb)
			}
			if in, out := commonPrefix(&ca, &cb, s.width), commonPrefix(&ga, &gb, s.width); in != out {
				t.Fatalf("%s: %x and %x share %d bits, stand-ins %x and %x share %d", name, a, b, in, fa, fb, out)
			}
			if back := s.walk(fa, true, nil); back != a {
				t.Fatalf("%s: %x -> %x -> %x", name, a, fa, back)
			}
		}
	}
}

// Every address of a /16 maps to a distinct address. Done for a pinned
// /16, where all stand-ins must stay inside it, and a public one.
func TestSixteenIsPermuted(t *testing.T) {
	v4, _, _ := keyedSpaces(refKey, false)
	for _, base := range []string{"192.168.0.0", "198.51.0.0"} {
		start := addr16(t, base)
		seen := make(map[[16]byte]bool, 1<<16)
		for i := 0; i < 1<<16; i++ {
			a := start
			a[2], a[3] = byte(i>>8), byte(i)
			out := v4.walk(a, false, nil)
			if seen[out] {
				t.Fatalf("%s: two addresses map to %s", base, str16(out, 32))
			}
			seen[out] = true
			if base == "192.168.0.0" && (out[0] != 192 || out[1] != 168) {
				t.Fatalf("%s left 192.168.0.0/16: %s", str16(a, 32), str16(out, 32))
			}
		}
	}
}

func inRanges(ranges []special, a *[16]byte) bool {
	for i := range ranges {
		if hasPrefix(a, &ranges[i].prefix, ranges[i].bits) {
			return true
		}
	}
	return false
}

func TestRangesStayPut(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	var key [32]byte
	r.Read(key[:])
	v4, v6, mac := keyedSpaces(key, false)
	for _, c := range []struct {
		s      *space
		ranges []special
	}{{v4, v4Ranges}, {v6, v6Ranges}, {mac, macRanges}} {
		for ri := range c.ranges {
			rg := &c.ranges[ri]
			for i := 0; i < 2000; i++ {
				a := rg.prefix
				for b := rg.bits; b < c.s.width; b++ {
					setBit(&a, b, byte(r.Intn(2)))
				}
				in := a
				if c.s.wire {
					in = reverseEachByte(a) // build in transmission order, map in written order
				}
				out := c.s.walk(in, false, nil)
				if c.s.wire {
					out = reverseEachByte(out)
				}
				if rg.kind == kindKeep && innermostIn(c.ranges, &a) == rg {
					if out != a {
						t.Fatalf("kept %s range: %x changed to %x", rg.label, a, out)
					}
				}
				if !hasPrefix(&out, &rg.prefix, rg.bits) {
					t.Fatalf("%s range: %x left it as %x", rg.label, a, out)
				}
			}
		}
	}
	// Nothing outside the ranges may land in one.
	for _, c := range []struct {
		s      *space
		ranges []special
	}{{v4, v4Ranges}, {v6, v6Ranges}} {
		for i := 0; i < 100000; i++ {
			var a [16]byte
			r.Read(a[:c.s.width/8])
			if inRanges(c.ranges, &a) {
				continue
			}
			if out := c.s.walk(a, false, nil); inRanges(c.ranges, &out) {
				t.Fatalf("public %s became %s", str16(a, c.s.width), str16(out, c.s.width))
			}
		}
	}
}

// Pinning costs public addresses their leading bits up to where their path
// leaves the path to a pinned range. The README quotes these numbers.
func TestFixedBitsOfPublicAddresses(t *testing.T) {
	v4, v6, _ := keyedSpaces(refKey, false)
	worst, at := 0, []string{}
	hist := map[int]int{}
	for hi := 0; hi < 1<<16; hi++ {
		a := [16]byte{byte(hi >> 8), byte(hi)}
		if inRanges(v4Ranges, &a) {
			continue
		}
		marks := make([]byte, 32)
		v4.walk(a, false, marks)
		n := 0
		for n < 32 && marks[n] == markFixed {
			n++
		}
		hist[n]++
		if n > worst {
			worst, at = n, nil
		}
		if n == worst {
			at = append(at, str16(a, 32)+"/16")
		}
	}
	if worst != 16 || len(at) != 2 || at[0] != "169.255.0.0/16" || at[1] != "192.169.0.0/16" {
		t.Fatalf("worst case %d fixed bits at %v", worst, at)
	}
	t.Logf("public /16s by leading fixed bits: %v", hist)

	// Every global unicast IPv6 address keeps exactly 3 bits: 2000::/3.
	r := rand.New(rand.NewSource(5))
	for i := 0; i < 2000; i++ {
		var a [16]byte
		r.Read(a[:])
		a[0] = 0x20 | a[0]&0x1f
		marks := make([]byte, 128)
		v6.walk(a, false, marks)
		fixed := 0
		for _, m := range marks {
			if m == markFixed {
				fixed++
			}
		}
		if string(marks[:3]) != "===" || fixed != 3 {
			t.Fatalf("%s: %d fixed bits, marks %q", str16(a, 128), fixed, marks[:8])
		}
	}
}

func TestGraftedIPv4(t *testing.T) {
	v4, v6, _ := keyedSpaces(refKey, false)
	for _, s := range []string{"10.20.30.40", "198.51.100.7", "127.0.0.1", "203.0.113.9"} {
		plain := v4.walk(addr16(t, s), false, nil)
		for _, prefix := range []string{"::ffff:", "64:ff9b::"} {
			got := v6.walk(addr16(t, prefix+s), false, nil)
			want := addr16(t, prefix+str16(plain, 32))
			if got != want {
				t.Errorf("%s%s -> %s, want %s", prefix, s, str16(got, 128), str16(want, 128))
			}
			if back := v6.walk(got, true, nil); back != addr16(t, prefix+s) {
				t.Errorf("reverse of %s%s failed", prefix, s)
			}
		}
	}
}

func TestMACs(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	_, _, mac := keyedSpaces(refKey, false)
	oui := [16]byte{0x00, 0x00, 0x5e}
	var pseudoOUI [3]byte
	haveOUI := false
	for i := 0; i < 5000; i++ {
		var a [16]byte
		r.Read(a[:6])
		out := mac.walk(a, false, nil)
		solicited := a[0] == 0x33 && a[1] == 0x33 && a[2] == 0xff
		if a[0]&1 == 1 && !solicited { // multicast, including broadcast
			if out != a {
				t.Fatalf("multicast %x changed to %x", a[:6], out[:6])
			}
			continue
		}
		if out[0]&3 != a[0]&3 {
			t.Fatalf("flag bits of %x not kept: %x", a[:6], out[:6])
		}
		// Same vendor prefix, same stand-in prefix.
		b := oui
		r.Read(b[3:6])
		ob := mac.walk(b, false, nil)
		if !haveOUI {
			copy(pseudoOUI[:], ob[:3])
			haveOUI = true
		} else if [3]byte(ob[:3]) != pseudoOUI {
			t.Fatalf("OUI 00:00:5e mapped to both %x and %x", pseudoOUI, ob[:3])
		}
	}
	bcast := [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if mac.walk(bcast, false, nil) != bcast {
		t.Fatal("broadcast MAC changed")
	}
	// Solicited-node multicast MACs keep 33:33:ff and lose the rest.
	sn := [16]byte{0x33, 0x33, 0xff, 0x12, 0x34, 0x56}
	out := mac.walk(sn, false, nil)
	if out[0] != 0x33 || out[1] != 0x33 || out[2] != 0xff || out == sn {
		t.Fatalf("solicited-node MAC %x -> %x", sn[:6], out[:6])
	}
}

func TestKeysDiffer(t *testing.T) {
	var k2 [32]byte
	copy(k2[:], refKey[:])
	k2[31] ^= 1 // touches only the pad
	a, _, _ := keyedSpaces(refKey, false)
	b, _, _ := keyedSpaces(k2, false)
	x := [16]byte{198, 51, 100, 7}
	if a.walk(x, false, nil) == b.walk(x, false, nil) {
		t.Fatal("changing the key did not change the stand-in")
	}
}
