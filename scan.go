package main

// Finding addresses in free text. Everything works on bytes, so input does
// not have to be valid UTF-8, and lines are never joined.

import (
	"net/netip"
)

type akind uint8

const (
	aIPv4    akind = iota
	aIPv4Rev       // the dotted quad of an in-addr.arpa name, octets reversed
	aIPv6
	aMAC
	aMACPair // iptables MAC= field: destination MAC, source MAC, EtherType
	nKinds
)

// token is one address found in a line. The slice line[start:end] includes
// any /prefix-length suffix.
type token struct {
	start, end int
	kind       akind
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isHex(c byte) bool   { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
func isWord(c byte) bool {
	return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// nextToken returns the first address in line at or after from.
func nextToken(line []byte, from int) (token, bool) {
	for i := from; i < len(line); i++ {
		c := line[i]
		if !isHex(c) && c != ':' {
			continue
		}
		if i > 0 && isWord(line[i-1]) {
			continue // inside a word: "v1.2.3.4", "std::"
		}
		if !joinedLeft(line, i) {
			if end, ok := scan6(line, i); ok {
				return token{i, end, aIPv6}, true
			}
			if end, k, ok := scanMAC(line, i); ok {
				return token{i, end, k}, true
			}
		}
		if !joinedLeft4(line, i) {
			if end, k, ok := scan4(line, i); ok {
				return token{i, end, k}, true
			}
		}
	}
	return token{}, false
}

// joinedLeft reports whether an IPv6 or MAC token starting at i would really
// be the tail of something on its left: another group of the same hex run
// ("aa:bb:cc"), a dotted name, or a doubled separator. A separator after an
// ordinary word ("src:", "hwaddr:") does not join.
func joinedLeft(line []byte, i int) bool {
	if i == 0 {
		return false
	}
	p := line[i-1]
	if isWord(p) || p == '.' {
		return true
	}
	if p != ':' && p != '-' {
		return false
	}
	j := i - 1
	for j > 0 && isWord(line[j-1]) {
		j--
	}
	word := line[j : i-1]
	var before byte
	if j > 0 {
		before = line[j-1]
	}
	if len(word) == 0 {
		return before == ':' || before == '-' || before == '.'
	}
	for _, c := range word {
		if !isHex(c) {
			return false
		}
	}
	// The word is a hex group. After ':' it belongs to this run. After '-'
	// it does too ("00-1a-2b"), unless it closed a colon or dotted address
	// and the dash separates two addresses in a range.
	return p == ':' || (before != ':' && before != '.')
}

// joinedLeft4 is the IPv4 version. A dash or colon before a dotted quad is
// a separator ("10.0.0.1-10.0.0.9", "ip:10.0.0.1"); a dot after a word or a
// number means the quad is the tail of a longer dotted name or version.
func joinedLeft4(line []byte, i int) bool {
	if i == 0 {
		return false
	}
	p := line[i-1]
	if isWord(p) {
		return true
	}
	return p == '.' && i >= 2 && isWord(line[i-2])
}

const maxRun6 = 64

// scan6 matches an IPv6 address at i, with an optional /prefix-length.
func scan6(line []byte, i int) (int, bool) {
	if line[i] == ':' && (i+1 >= len(line) || line[i+1] != ':') {
		return 0, false
	}
	j, colons := i, 0
	for j < len(line) && (isHex(line[j]) || line[j] == ':' || line[j] == '.') {
		if line[j] == ':' {
			colons++
		}
		j++
		if j-i > maxRun6 {
			return 0, false
		}
	}
	if colons < 2 || (j < len(line) && isWord(line[j])) {
		return 0, false
	}
	end := j
	for {
		if end-i < 2 {
			return 0, false
		}
		if _, err := netip.ParseAddr(string(line[i:end])); err == nil {
			break
		}
		// Sentence punctuation: "fe80::1." or "2001:db8::1: refused".
		switch {
		case line[end-1] == '.':
			end--
		case line[end-1] == ':' && line[end-2] != ':':
			end--
		default:
			return 0, false
		}
	}
	return withPrefixLen(line, end, 128), true
}

// withPrefixLen extends end over a "/n" suffix when n is a plausible prefix
// length for the family.
func withPrefixLen(line []byte, end, max int) int {
	if end+1 >= len(line) || line[end] != '/' || !isDigit(line[end+1]) {
		return end
	}
	j, n := end+1, 0
	for j < len(line) && isDigit(line[j]) {
		n = n*10 + int(line[j]-'0')
		j++
		if j-end > 4 {
			return end
		}
	}
	if n > max || (line[end+1] == '0' && j-end > 2) {
		return end
	}
	if j < len(line) && (isWord(line[j]) || (line[j] == '.' && j+1 < len(line) && isDigit(line[j+1]))) {
		return end // "/24hours", "/1.5": a path or a number, not a prefix length
	}
	return j
}

// scanMAC matches 00:1a:2b:3c:4d:5e, 00-1A-2B-3C-4D-5E, 0:1a:2b:3c:4d:5e
// (zeros dropped) and 001a.2b3c.4d5e. Fourteen colon-separated pairs are
// the MAC= field of an iptables log line.
func scanMAC(line []byte, i int) (int, akind, bool) {
	if end, ok := scanCisco(line, i); ok {
		return end, aMAC, true
	}
	j, groups, allTwo := i, 0, true
	var sep byte
	for {
		n := 0
		for j < len(line) && isHex(line[j]) && n < 2 {
			j++
			n++
		}
		if n == 0 || (j < len(line) && isHex(line[j])) {
			return 0, 0, false
		}
		if n == 1 {
			allTwo = false
		}
		groups++
		if j+1 < len(line) && (line[j] == ':' || line[j] == '-') && (sep == 0 || line[j] == sep) && isHex(line[j+1]) {
			sep = line[j]
			j++
			continue
		}
		break
	}
	if sep == 0 || (j < len(line) && isWord(line[j])) {
		return 0, 0, false
	}
	switch {
	case groups == 6:
		return j, aMAC, true
	case groups == 14 && sep == ':' && allTwo:
		return j, aMACPair, true
	}
	return 0, 0, false
}

func scanCisco(line []byte, i int) (int, bool) {
	j := i
	for g := 0; g < 3; g++ {
		if g > 0 {
			if j >= len(line) || line[j] != '.' {
				return 0, false
			}
			j++
		}
		for n := 0; n < 4; n++ {
			if j >= len(line) || !isHex(line[j]) {
				return 0, false
			}
			j++
		}
	}
	if j < len(line) && isWord(line[j]) {
		return 0, false
	}
	if j+1 < len(line) && line[j] == '.' && isHex(line[j+1]) {
		return 0, false
	}
	return j, true
}

// scan4 matches a dotted quad at i. Octets may carry leading zeros
// (192.168.001.010), which some fixed-width logs use; they are read as
// decimal, never octal.
func scan4(line []byte, i int) (int, akind, bool) {
	j := i
	for o := 0; o < 4; o++ {
		if o > 0 {
			if j >= len(line) || line[j] != '.' {
				return 0, 0, false
			}
			j++
		}
		n, v := 0, 0
		for j < len(line) && isDigit(line[j]) && n < 3 {
			v = v*10 + int(line[j]-'0')
			j++
			n++
		}
		if n == 0 || v > 255 {
			return 0, 0, false
		}
	}
	if j < len(line) && isWord(line[j]) {
		return 0, 0, false // a fourth digit, or letters: "1.2.3.4a"
	}
	if j+1 < len(line) && line[j] == '.' && isDigit(line[j+1]) {
		return 0, 0, false // 1.2.3.4.5 is a version or an OID
	}
	if hasPrefixFold(line[j:], ".in-addr.arpa") {
		return j, aIPv4Rev, true
	}
	return withPrefixLen(line, j, 32), aIPv4, true
}

func hasPrefixFold(b []byte, s string) bool {
	if len(b) < len(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != s[i] {
			return false
		}
	}
	return true
}
