package main

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
)

const legend = `= fixed: on the path to a pinned range, or inside a kept one
^ flipped by the key
. left alone by the key
`

// explain prints how one address maps, bit by bit.
func (m *mapper) explain(w io.Writer, arg string) error {
	b := []byte(arg)
	var (
		a      [16]byte
		sp     *space
		width  int
		group  int // bits per printed group
		perRow int // groups per printed row
		k      akind
	)
	if end, ok := scan6(b, 0); ok && end == len(b) && !strings.Contains(arg, "/") {
		addr, _ := netip.ParseAddr(arg)
		a, sp, width, group, perRow, k = addr.As16(), m.v6, 128, 16, 4, aIPv6
	} else if end, kk, ok := scanMAC(b, 0); ok && end == len(b) && kk == aMAC {
		a, _ = parseMAC(arg)
		sp, width, group, perRow, k = m.mac, 48, 8, 6, aMAC
	} else if end, kk, ok := scan4(b, 0); ok && end == len(b) && kk == aIPv4 && !strings.Contains(arg, "/") {
		a, _ = parse4(arg)
		sp, width, group, perRow, k = m.v4, 32, 8, 4, aIPv4
	} else {
		return fmt.Errorf("%q is not an IPv4, IPv6 or MAC address", arg)
	}

	marks := make([]byte, width)
	out := sp.walk(a, m.inv, marks)
	label, kept := m.classify(arg, k)
	fixed := 0
	for _, c := range marks {
		if c == markFixed {
			fixed++
		}
	}
	note := fmt.Sprintf("%s, %d of %d bits fixed", label, fixed, width)
	if kept {
		note = label + ", kept"
	}
	var result string
	switch k {
	case aIPv6:
		result = format6(out, styleOf6(arg))
	case aMAC:
		_, st := parseMAC(arg)
		result = formatMAC(out, st)
	default:
		result = m.map4(arg, false, -1)
	}
	from, to := "in ", "out"
	if m.inv {
		from, to = "out", "in "
	}
	fmt.Fprintf(w, "%s -> %s  (%s)\n", arg, result, note)
	rowBits := group * perRow
	for row := 0; row < width; row += rowBits {
		fmt.Fprintf(w, "  %s  %s\n", from, bitRow(func(i int) byte { return '0' + bitAt(&a, i) }, row, group, perRow))
		fmt.Fprintf(w, "  %s  %s\n", to, bitRow(func(i int) byte { return '0' + bitAt(&out, i) }, row, group, perRow))
		fmt.Fprintf(w, "       %s\n", bitRow(func(i int) byte { return marks[i] }, row, group, perRow))
	}
	return nil
}

func bitRow(at func(int) byte, start, group, perRow int) string {
	var sb strings.Builder
	for g := 0; g < perRow; g++ {
		if g > 0 {
			sb.WriteByte(' ')
		}
		for i := 0; i < group; i++ {
			sb.WriteByte(at(start + g*group + i))
		}
	}
	return sb.String()
}
