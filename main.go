// Command standin replaces IP and MAC addresses in text with consistent,
// prefix-preserving stand-ins. See README.md.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

const version = "1.0.0"

const usage = `usage: standin [options] [file ...]

Replace IPv4, IPv6 and MAC addresses in text with consistent stand-ins.
Addresses that shared a prefix still share one, private ranges stay
private, and loopback, multicast and netmasks are left alone. Reads the
files, or standard input, and writes to standard output.

  -k, --key FILE      key to map with: 64 hex digits, or 32 raw bytes.
                      Without -k a random key is used and then forgotten:
                      stand-ins agree within one run, never across runs.
  -r, --reverse       turn stand-ins back into the original addresses (needs -k)
      --check         list the addresses that would be replaced, as
                      file:line:column, and exit 1 if there are any
      --explain       treat the arguments as addresses and show, bit by bit,
                      how each one maps
      --new-key FILE  write a new random key to FILE (mode 0600) and exit
      --cryptopan     plain Crypto-PAn for IP addresses: nothing pinned or kept
  -h, --help          show this help
      --version       print the version

Exit status: 0 done, 1 --check found addresses, 2 usage or I/O error.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("standin", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var keyFile, newKey string
	var reverse, check, explain, plain, help, showVersion bool
	fs.StringVar(&keyFile, "k", "", "")
	fs.StringVar(&keyFile, "key", "", "")
	fs.BoolVar(&reverse, "r", false, "")
	fs.BoolVar(&reverse, "reverse", false, "")
	fs.BoolVar(&check, "check", false, "")
	fs.BoolVar(&explain, "explain", false, "")
	fs.StringVar(&newKey, "new-key", "", "")
	fs.BoolVar(&plain, "cryptopan", false, "")
	fs.BoolVar(&help, "h", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&showVersion, "version", false, "")

	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "standin: "+format+"\n", a...)
		return 2
	}

	// Options may follow file names. Everything after "--" is a file name.
	var operands, tail []string
	rest := args
	for i, a := range args {
		if a == "--" {
			rest, tail = args[:i], args[i+1:]
			break
		}
	}
	for {
		if err := fs.Parse(rest); err != nil {
			return fail("%v (try --help)", err)
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		operands = append(operands, rest[0])
		rest = rest[1:]
	}
	operands = append(operands, tail...)

	if help {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if showVersion {
		fmt.Fprintln(stdout, "standin", version)
		return 0
	}
	modes := 0
	for _, on := range []bool{check, explain, newKey != ""} {
		if on {
			modes++
		}
	}
	if modes > 1 {
		return fail("--check, --explain and --new-key are separate modes; pick one")
	}
	if newKey != "" {
		if len(operands) > 0 || keyFile != "" || reverse || plain {
			return fail("--new-key takes no other options or arguments")
		}
		if err := writeNewKey(newKey); err != nil {
			return fail("%v", err)
		}
		return 0
	}
	if reverse && check {
		return fail("--check looks for addresses; it has nothing to reverse")
	}
	if reverse && keyFile == "" {
		return fail("--reverse needs the key the stand-ins were made with (-k FILE)")
	}

	var key [32]byte
	if keyFile != "" {
		var err error
		if key, err = readKey(keyFile); err != nil {
			return fail("%v", err)
		}
	} else if _, err := rand.Read(key[:]); err != nil {
		return fail("no randomness for a key: %v", err)
	}
	m := newMapper(key, plain, reverse)

	if explain {
		if len(operands) == 0 {
			return fail("--explain needs at least one address")
		}
		status := 0
		for _, a := range operands {
			if err := m.explain(stdout, a); err != nil {
				fmt.Fprintf(stderr, "standin: %v\n", err)
				status = 2
			}
		}
		fmt.Fprint(stdout, legend)
		return status
	}

	if len(operands) == 0 {
		operands = []string{"-"}
	}
	out := bufio.NewWriterSize(stdout, 1<<16)
	status, found := 0, false
	for _, name := range operands {
		var r io.Reader = stdin
		var f *os.File
		if name != "-" {
			var err error
			if f, err = os.Open(name); err != nil {
				fmt.Fprintf(stderr, "standin: %v\n", err)
				status = 2
				continue
			}
			r = f
		}
		var err error
		if check {
			var n int
			n, err = m.check(r, name, out)
			found = found || n > 0
		} else {
			err = m.stream(r, out)
		}
		if f != nil {
			f.Close()
		}
		if err != nil {
			fmt.Fprintf(stderr, "standin: %s: %v\n", name, err)
			status = 2
		}
	}
	if err := out.Flush(); err != nil {
		return fail("writing output: %v", err)
	}
	if status == 0 && found {
		return 1
	}
	return status
}

// stream copies r to w with every address replaced. Output is flushed
// whenever the input has nothing more buffered, so `tail -f log | standin`
// shows each line as it arrives.
func (m *mapper) stream(r io.Reader, w *bufio.Writer) error {
	buf := make([]byte, 0, 4096)
	return eachLine(r, func(line []byte) error {
		buf = m.rewrite(buf[:0], line)
		_, err := w.Write(buf)
		return err
	}, w.Flush)
}

// check writes one line per address that would be replaced and returns
// how many there were.
func (m *mapper) check(r io.Reader, name string, w io.Writer) (int, error) {
	found, lineNo := 0, 0
	err := eachLine(r, func(line []byte) error {
		lineNo++
		for from := 0; ; {
			t, ok := nextToken(line, from)
			if !ok {
				return nil
			}
			text := string(line[t.start:t.end])
			if label, kept := m.classify(text, t.kind); !kept {
				if t.kind == aIPv4Rev {
					label += ", in-addr.arpa"
				}
				found++
				if _, err := fmt.Fprintf(w, "%s:%d:%d: %s (%s)\n", name, lineNo, t.start+1, text, label); err != nil {
					return err
				}
			}
			from = t.end
		}
	}, nil)
	return found, err
}

// eachLine calls fn on every line of r, newline included; the slice is only
// valid during the call. Before any read that could block it calls idle.
func eachLine(r io.Reader, fn func([]byte) error, idle func() error) error {
	br := bufio.NewReaderSize(r, 1<<16)
	var long []byte
	for {
		if idle != nil && br.Buffered() == 0 {
			if err := idle(); err != nil {
				return err
			}
		}
		chunk, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			long = append(long, chunk...)
			continue
		}
		line := chunk
		if len(long) > 0 {
			long = append(long, chunk...)
			line = long
		}
		if len(line) > 0 {
			if ferr := fn(line); ferr != nil {
				return ferr
			}
		}
		long = long[:0]
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func readKey(path string) ([32]byte, error) {
	var key [32]byte
	data, err := os.ReadFile(path)
	if err != nil {
		return key, err
	}
	text := strings.Join(strings.Fields(string(data)), "")
	if len(text) == 64 {
		if _, err := hex.Decode(key[:], []byte(text)); err == nil {
			return key, nil
		}
	}
	if len(text) == 32 && isHexString(text) {
		return key, fmt.Errorf("%s: 32 hex digits is a 16-byte key; standin needs 32 bytes (64 hex digits)", path)
	}
	if len(data) == 32 {
		copy(key[:], data)
		return key, nil
	}
	return key, fmt.Errorf("%s: a key is 64 hex digits or 32 raw bytes", path)
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return true
}

func writeNewKey(path string) error {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, hex.EncodeToString(key[:])); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
