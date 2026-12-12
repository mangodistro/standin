package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// cacheMax bounds each per-kind cache. Logs repeat the same few addresses
// endlessly; a scan of millions of distinct ones should not hold them all.
const cacheMax = 1 << 16

type mapper struct {
	v4, v6, mac *space
	inv         bool
	plain       bool
	cache       [nKinds]map[string]string
}

func newMapper(key [32]byte, plain, inv bool) *mapper {
	m := &mapper{inv: inv, plain: plain}
	m.v4, m.v6, m.mac = keyedSpaces(key, plain)
	for i := range m.cache {
		m.cache[i] = make(map[string]string)
	}
	return m
}

// rewrite appends line to dst with every address replaced.
func (m *mapper) rewrite(dst, line []byte) []byte {
	last := 0
	for {
		t, ok := nextToken(line, last)
		if !ok {
			break
		}
		dst = append(dst, line[last:t.start]...)
		dst = append(dst, m.replace(line[t.start:t.end], t.kind)...)
		last = t.end
	}
	return append(dst, line[last:]...)
}

func (m *mapper) replace(tok []byte, k akind) string {
	c := m.cache[k]
	if r, ok := c[string(tok)]; ok {
		return r
	}
	r := m.compute(string(tok), k)
	if len(c) >= cacheMax {
		clear(c)
	}
	c[string(tok)] = r
	return r
}

func (m *mapper) compute(tok string, k akind) string {
	switch k {
	case aIPv4, aIPv4Rev:
		addr, plen := cutPrefixLen(tok)
		return m.map4(addr, k == aIPv4Rev, plen)
	case aIPv6:
		addr, plen := cutPrefixLen(tok)
		return m.map6(addr, plen)
	case aMAC:
		return m.mapMAC(tok)
	case aMACPair:
		// dd:dd:dd:dd:dd:dd:ss:ss:ss:ss:ss:ss:tt:tt; the EtherType stays.
		return m.mapMAC(tok[:17]) + ":" + m.mapMAC(tok[18:35]) + tok[35:]
	}
	return tok
}

func cutPrefixLen(tok string) (string, int) {
	i := strings.IndexByte(tok, '/')
	if i < 0 {
		return tok, -1
	}
	n, _ := strconv.Atoi(tok[i+1:])
	return tok[:i], n
}

func hostIsZero(a *[16]byte, plen, width int) bool {
	for i := plen; i < width; i++ {
		if bitAt(a, i) != 0 {
			return false
		}
	}
	return true
}

func zeroHost(a *[16]byte, plen, width int) {
	for i := plen; i < width; i++ {
		setBit(a, i, 0)
	}
}

// parse4 reads a dotted quad the scanner has already validated. widths
// records the octets written with leading zeros, so the output can be
// padded the same way.
func parse4(s string) (a [16]byte, widths [4]int) {
	for i, p := range strings.Split(s, ".") {
		v, _ := strconv.Atoi(p)
		a[i] = byte(v)
		if len(p) > 1 && p[0] == '0' {
			widths[i] = len(p)
		}
	}
	return a, widths
}

func reverse4(a [16]byte) [16]byte {
	a[0], a[1], a[2], a[3] = a[3], a[2], a[1], a[0]
	return a
}

func (m *mapper) map4(s string, reversed bool, plen int) string {
	a, widths := parse4(s)
	if reversed {
		a = reverse4(a)
	}
	out := m.v4.walk(a, m.inv, nil)
	// A network written with its host bits clear (10.1.2.0/24) stays a
	// network. An interface address (10.1.2.7/24) is mapped like any other.
	if plen >= 0 && hostIsZero(&a, plen, 32) {
		zeroHost(&out, plen, 32)
	}
	if reversed {
		out = reverse4(out)
	}
	var sb strings.Builder
	for i := 0; i < 4; i++ {
		if i > 0 {
			sb.WriteByte('.')
		}
		if widths[i] > 0 {
			fmt.Fprintf(&sb, "%0*d", widths[i], out[i])
		} else {
			sb.WriteString(strconv.Itoa(int(out[i])))
		}
	}
	if plen >= 0 {
		sb.WriteString("/" + strconv.Itoa(plen))
	}
	return sb.String()
}

func (m *mapper) map6(s string, plen int) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s // unreachable: the scanner only returns addresses that parse
	}
	a := addr.As16()
	out := m.v6.walk(a, m.inv, nil)
	if plen >= 0 && hostIsZero(&a, plen, 128) {
		zeroHost(&out, plen, 128)
	}
	r := format6(out, styleOf6(s))
	if plen >= 0 {
		r += "/" + strconv.Itoa(plen)
	}
	return r
}

type form6 uint8

const (
	compressed   form6 = iota // "::" replaces the longest run of zero groups (RFC 5952)
	uncompressed              // all eight groups, no padding
	expanded                  // all eight groups, four digits each
)

type style6 struct {
	form   form6
	upper  bool
	dotted bool // the last 32 bits written as a dotted quad
}

// styleOf6 reads how an address was written. A form other than canonical
// is chosen only on evidence: a zero-padded group for expanded, a run of
// zero groups left uncompressed for uncompressed. Without evidence the
// address is canonical, because a canonical address with no zero groups
// looks the same in every form.
func styleOf6(s string) style6 {
	st := style6{dotted: strings.Contains(s, ".")}
	st.upper = strings.ContainsAny(s, "ABCDEF") && !strings.ContainsAny(s, "abcdef")
	if strings.Contains(s, "::") {
		return st
	}
	groups := strings.Split(s, ":")
	if st.dotted {
		groups = groups[:len(groups)-1]
	}
	all4, padded, zeroRun, run := true, false, false, 0
	for _, g := range groups {
		all4 = all4 && len(g) == 4
		padded = padded || (len(g) > 1 && g[0] == '0')
		if strings.Trim(g, "0") == "" {
			run++
			zeroRun = zeroRun || run >= 2
		} else {
			run = 0
		}
	}
	switch {
	case all4 && padded:
		st.form = expanded
	case zeroRun:
		st.form = uncompressed
	}
	return st
}

func format6(a [16]byte, st style6) string {
	n := 8
	if st.dotted {
		n = 6
	}
	var g [8]uint16
	for i := range g {
		g[i] = uint16(a[2*i])<<8 | uint16(a[2*i+1])
	}
	best, bestLen := -1, 1
	if st.form == compressed {
		for i := 0; i < n; {
			if g[i] != 0 {
				i++
				continue
			}
			j := i
			for j < n && g[j] == 0 {
				j++
			}
			if j-i > bestLen {
				best, bestLen = i, j-i
			}
			i = j
		}
	}
	var sb strings.Builder
	for i := 0; i < n; i++ {
		if i == best {
			sb.WriteString("::")
			i += bestLen - 1
			continue
		}
		if i > 0 && i != best+bestLen {
			sb.WriteByte(':')
		}
		if st.form == expanded {
			fmt.Fprintf(&sb, "%04x", g[i])
		} else {
			sb.WriteString(strconv.FormatUint(uint64(g[i]), 16))
		}
	}
	if st.dotted {
		if best < 0 || best+bestLen != n {
			sb.WriteByte(':')
		}
		fmt.Fprintf(&sb, "%d.%d.%d.%d", a[12], a[13], a[14], a[15])
	}
	if st.upper {
		return strings.ToUpper(sb.String())
	}
	return sb.String()
}

type macStyle struct {
	sep    byte // ':' or '-', or '.' for groups of four
	upper  bool
	padded bool
}

func parseMAC(s string) ([16]byte, macStyle) {
	var a [16]byte
	st := macStyle{padded: true}
	st.upper = strings.ContainsAny(s, "ABCDEF") && !strings.ContainsAny(s, "abcdef")
	if len(s) == 14 && s[4] == '.' {
		st.sep = '.'
		h := s[0:4] + s[5:9] + s[10:14]
		for i := 0; i < 6; i++ {
			v, _ := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
			a[i] = byte(v)
		}
		return a, st
	}
	st.sep = s[strings.IndexAny(s, ":-")]
	for i, g := range strings.Split(s, string(st.sep)) {
		v, _ := strconv.ParseUint(g, 16, 8)
		a[i] = byte(v)
		if len(g) == 1 {
			st.padded = false
		}
	}
	return a, st
}

func formatMAC(a [16]byte, st macStyle) string {
	var s string
	if st.sep == '.' {
		s = fmt.Sprintf("%02x%02x.%02x%02x.%02x%02x", a[0], a[1], a[2], a[3], a[4], a[5])
	} else {
		parts := make([]string, 6)
		for i := range parts {
			if st.padded {
				parts[i] = fmt.Sprintf("%02x", a[i])
			} else {
				parts[i] = strconv.FormatUint(uint64(a[i]), 16)
			}
		}
		s = strings.Join(parts, string(st.sep))
	}
	if st.upper {
		return strings.ToUpper(s)
	}
	return s
}

func (m *mapper) mapMAC(s string) string {
	a, st := parseMAC(s)
	return formatMAC(m.mac.walk(a, m.inv, nil), st)
}

// classify names the range an address falls in and says whether standin
// leaves it unchanged. Labels come from the default tables even under
// --cryptopan, where nothing is kept.
func (m *mapper) classify(tok string, k akind) (string, bool) {
	switch k {
	case aIPv4, aIPv4Rev:
		s, _ := cutPrefixLen(tok)
		a, _ := parse4(s)
		if k == aIPv4Rev {
			a = reverse4(a)
		}
		return m.classify4(a)
	case aIPv6:
		s, _ := cutPrefixLen(tok)
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return "not an address", true
		}
		a := addr.As16()
		r := innermostIn(v6Ranges, &a)
		if r == nil {
			return "public", false
		}
		if r.kind == kindGraft {
			var t [16]byte
			copy(t[:4], a[12:16])
			l, kept := m.classify4(t)
			return r.label + ", " + l, kept
		}
		return r.label, !m.plain && r.kind == kindKeep
	case aMAC:
		a, _ := parseMAC(tok)
		return classifyMAC(a)
	case aMACPair:
		a, _ := parseMAC(tok[:17])
		b, _ := parseMAC(tok[18:35])
		_, keptA := classifyMAC(a)
		_, keptB := classifyMAC(b)
		return "MAC pair", keptA && keptB
	}
	return "unknown", false
}

func (m *mapper) classify4(a [16]byte) (string, bool) {
	r := innermostIn(v4Ranges, &a)
	if r == nil {
		return "public", false
	}
	return r.label, !m.plain && r.kind == kindKeep
}

func classifyMAC(a [16]byte) (string, bool) {
	w := reverseEachByte(a)
	r := innermostIn(macRanges, &w)
	return r.label, r.kind == kindKeep // the MAC ranges cover every address
}

func innermostIn(ranges []special, a *[16]byte) *special {
	s := space{ranges: ranges}
	return s.innermost(a)
}
