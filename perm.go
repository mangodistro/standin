package main

// The mapping is Crypto-PAn (Xu, Fan, Ammar and Moon, 2002). Picture every
// address of one family as a leaf of a binary tree of depth `width`. At each
// internal node the key decides whether that node's two subtrees swap
// places. Any such choice of swaps sends leaves to leaves one-to-one and
// keeps the length of the prefix any two addresses share, so a /24 in the
// input becomes a /24 in the output.
//
// standin adds one rule. Some ranges are pinned: every node on the path from
// the root down to a pinned range is forced not to swap, so the range stays
// where it is. Inside a pinned range the key decides again (kindPin), or
// nothing moves at all (kindKeep).

import (
	"crypto/aes"
	"crypto/cipher"
	"math/bits"
)

type kind uint8

const (
	kindKeep  kind = iota // every bit of the address survives
	kindPin               // the range survives, the rest is scrambled
	kindGraft             // the range survives, the low 32 bits are mapped as IPv4
)

type special struct {
	prefix [16]byte
	bits   int
	kind   kind
	label  string
}

// space is one address family.
type space struct {
	width  int
	block  cipher.Block
	pad    [16]byte
	ranges []special
	v4     *space // the IPv4 space that kindGraft ranges hand their low 32 bits to
	wire   bool   // MAC: walk bits in transmission order, least significant bit of each byte first
}

func bitAt(a *[16]byte, i int) byte {
	return a[i>>3] >> (7 - uint(i&7)) & 1
}

func setBit(a *[16]byte, i int, b byte) {
	m := byte(0x80) >> uint(i&7)
	if b != 0 {
		a[i>>3] |= m
	} else {
		a[i>>3] &^= m
	}
}

func hasPrefix(a, p *[16]byte, n int) bool {
	for i := 0; i < n/8; i++ {
		if a[i] != p[i] {
			return false
		}
	}
	if r := n % 8; r != 0 {
		m := byte(0xff) << uint(8-r)
		return a[n/8]&m == p[n/8]&m
	}
	return true
}

// prf is the Crypto-PAn pseudorandom bit for the node reached by the first
// pos bits of x: encrypt those bits followed by the remaining bits of the pad
// and keep the top bit of the result.
func (s *space) prf(x *[16]byte, pos int) byte {
	var in, out [16]byte
	n := pos >> 3
	copy(in[:n], x[:n])
	copy(in[n:], s.pad[n:])
	if r := pos & 7; r != 0 {
		m := byte(0xff) << uint(8-r)
		in[n] = x[n]&m | s.pad[n]&^m
	}
	s.block.Encrypt(out[:], in[:])
	return out[0] >> 7
}

// innermost returns the most specific range containing a, or nil.
func (s *space) innermost(a *[16]byte) *special {
	var best *special
	for i := range s.ranges {
		r := &s.ranges[i]
		if hasPrefix(a, &r.prefix, r.bits) && (best == nil || r.bits > best.bits) {
			best = r
		}
	}
	return best
}

// Mark bytes recorded by walk, one per bit, for --explain.
const (
	markFixed   = '='
	markFlipped = '^'
	markLeft    = '.'
)

// walk maps an address to its stand-in, or with inv set, a stand-in back to
// its address. If marks is non-nil it receives one mark per bit.
func (s *space) walk(in [16]byte, inv bool, marks []byte) [16]byte {
	if !s.wire {
		return s.walkTree(in, inv, marks)
	}
	var wm []byte
	if marks != nil {
		wm = make([]byte, s.width)
	}
	out := s.walkTree(reverseEachByte(in), inv, wm)
	for p := range wm {
		marks[(p&^7)|(7-(p&7))] = wm[p]
	}
	return reverseEachByte(out)
}

func reverseEachByte(a [16]byte) [16]byte {
	for i := range a {
		a[i] = bits.Reverse8(a[i])
	}
	return a
}

func (s *space) walkTree(in [16]byte, inv bool, marks []byte) [16]byte {
	// A graft range is pinned, so an address is inside it exactly when its
	// stand-in is, and the check below works in both directions.
	if r := s.innermost(&in); r != nil && r.kind == kindGraft && s.v4 != nil {
		var tail [16]byte
		copy(tail[:4], in[12:16])
		var tm []byte
		if marks != nil {
			for i := 0; i < 96; i++ {
				marks[i] = markFixed
			}
			tm = marks[96:]
		}
		t := s.v4.walkTree(tail, inv, tm)
		out := in
		copy(out[12:16], t[:4])
		return out
	}

	var x, out [16]byte // x is the original address; when inverting it is rebuilt bit by bit
	if !inv {
		x = in
	}
	var live [32]bool // live[i]: the bits of x so far agree with ranges[i] (tables hold a dozen at most)
	for i := range s.ranges {
		live[i] = true
	}
	var inside *special
	for pos := 0; pos < s.width; pos++ {
		// The node at depth pos is the first pos bits of x. If it lies on
		// the path to a pinned range, it must not swap.
		forced := false
		for i := range s.ranges {
			if live[i] && pos < s.ranges[i].bits {
				forced = true
				break
			}
		}
		var flip byte
		mark := byte(markFixed)
		if !forced && (inside == nil || inside.kind != kindKeep) {
			flip = s.prf(&x, pos)
			mark = markLeft
			if flip == 1 {
				mark = markFlipped
			}
		}
		b := bitAt(&in, pos) ^ flip
		setBit(&out, pos, b)
		if inv {
			setBit(&x, pos, b)
		}
		xb := bitAt(&x, pos)
		for i := range s.ranges {
			r := &s.ranges[i]
			if !live[i] || pos >= r.bits {
				continue
			}
			if bitAt(&r.prefix, pos) != xb {
				live[i] = false
			} else if pos+1 == r.bits && (inside == nil || r.bits > inside.bits) {
				inside = r
			}
		}
		if marks != nil {
			marks[pos] = mark
		}
	}
	return out
}

// keyedSpaces builds the three address families from a 32-byte key. The
// first 16 bytes are the AES-128 key and the last 16, encrypted, become the
// pad, exactly as in the Crypto-PAn reference code. With plain set, no IP
// range is pinned and the IP mapping is Crypto-PAn itself.
func keyedSpaces(key [32]byte, plain bool) (v4, v6, mac *space) {
	block, err := aes.NewCipher(key[:16])
	if err != nil {
		panic(err) // a 16-byte key cannot be rejected
	}
	var pad, macPad [16]byte
	block.Encrypt(pad[:], key[16:])
	block.Encrypt(macPad[:], pad[:]) // MACs get a pad of their own
	v4 = &space{width: 32, block: block, pad: pad}
	v6 = &space{width: 128, block: block, pad: pad}
	mac = &space{width: 48, block: block, pad: macPad, wire: true, ranges: macRanges}
	if !plain {
		v4.ranges = v4Ranges
		v6.ranges = v6Ranges
		v6.v4 = v4
	}
	return v4, v6, mac
}
