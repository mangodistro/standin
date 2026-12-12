package main

import (
	"bytes"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/sample.out")

func cli(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errb)
	return out.String(), errb.String(), code
}

func TestHelpAndVersion(t *testing.T) {
	for _, a := range []string{"-h", "--help"} {
		out, _, code := cli(t, "", a)
		if code != 0 || !strings.HasPrefix(out, "usage: standin") {
			t.Errorf("%s: code %d, output %q", a, code, out)
		}
	}
	if out, _, code := cli(t, "", "--version"); code != 0 || out != "standin "+version+"\n" {
		t.Errorf("--version: code %d, output %q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{"--no-such-flag"},
		{"--reverse"},
		{"--check", "--explain", "1.2.3.4"},
		{"--check", "-r", "-k", "testdata/demo.key"},
		{"--explain"},
		{"--new-key", filepath.Join(t.TempDir(), "k"), "extra"},
		{"-k", "testdata/no-such.key"},
	}
	for _, args := range cases {
		_, errOut, code := cli(t, "", args...)
		if code != 2 || !strings.HasPrefix(errOut, "standin: ") {
			t.Errorf("%q: code %d, stderr %q", args, code, errOut)
		}
	}
}

func TestGolden(t *testing.T) {
	out, errOut, code := cli(t, "", "-k", "testdata/demo.key", "testdata/sample.log")
	if code != 0 || errOut != "" {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	if *update {
		if err := os.WriteFile("testdata/sample.out", []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/sample.out")
	if err != nil {
		t.Fatal(err)
	}
	if out != string(want) {
		t.Fatalf("output differs from testdata/sample.out (run go test -update after a deliberate change)\n%s", out)
	}
	back, _, code := cli(t, out, "-k", "testdata/demo.key", "--reverse")
	sample, _ := os.ReadFile("testdata/sample.log")
	if code != 0 || back != string(sample) {
		t.Fatalf("reverse did not restore the sample:\n%s", back)
	}
}

// The key file in testdata holds the Crypto-PAn reference key, so the CLI
// must reproduce the reference sample trace.
func TestCryptoPAnThroughTheCLI(t *testing.T) {
	var in, want strings.Builder
	for _, v := range refVectors4 {
		in.WriteString(v[0] + "\n")
		want.WriteString(v[1] + "\n")
	}
	out, _, code := cli(t, in.String(), "--cryptopan", "-k", "testdata/cryptopan-ref.key")
	if code != 0 || out != want.String() {
		t.Fatalf("code %d, output differs from the reference trace:\n%s", code, out)
	}
}

func TestOptionsAfterFilesAndDoubleDash(t *testing.T) {
	dir := t.TempDir()
	dash := filepath.Join(dir, "-r")
	os.WriteFile(dash, []byte("203.0.113.9\n"), 0o644)
	a, _, c1 := cli(t, "", "testdata/sample.log", "-k", "testdata/demo.key")
	b, _, c2 := cli(t, "", "-k", "testdata/demo.key", "testdata/sample.log")
	if c1 != 0 || c2 != 0 || a != b {
		t.Fatalf("option order changed the result (%d, %d)", c1, c2)
	}
	// After "--", "-r" is a file name, not --reverse.
	out, errOut, code := cli(t, "", "-k", "testdata/demo.key", "--", dash)
	if code != 0 || out == "203.0.113.9\n" || out == "" {
		t.Fatalf("code %d, out %q, stderr %q", code, out, errOut)
	}
}

func TestMissingFileDoesNotStopTheRest(t *testing.T) {
	out, errOut, code := cli(t, "", "-k", "testdata/demo.key", "testdata/missing.log", "testdata/sample.log")
	want, _ := os.ReadFile("testdata/sample.out")
	if code != 2 || out != string(want) || !strings.Contains(errOut, "missing.log") {
		t.Fatalf("code %d, stderr %q, output matches: %v", code, errOut, out == string(want))
	}
}

func TestCheck(t *testing.T) {
	out, _, code := cli(t, "fine 127.0.0.1\nbad 198.51.100.7 and fe80::1\nmac 00:00:5e:00:53:01 ff:ff:ff:ff:ff:ff\n", "--check")
	want := "-:2:5: 198.51.100.7 (public)\n" +
		"-:2:22: fe80::1 (link-local)\n" +
		"-:3:5: 00:00:5e:00:53:01 (unicast)\n"
	if code != 1 || out != want {
		t.Fatalf("code %d, output\n%s", code, out)
	}
	if out, _, code := cli(t, "127.0.0.1 ::1 224.0.0.251 255.255.255.0\n", "--check"); code != 0 || out != "" {
		t.Fatalf("clean input: code %d, output %q", code, out)
	}
	out, _, _ = cli(t, "", "--check", "testdata/sample.log")
	if !strings.Contains(out, "testdata/sample.log:7:67: 42.113.0.203 (public, in-addr.arpa)\n") {
		t.Fatalf("reverse-DNS name not reported:\n%s", out)
	}
}

func TestNewKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "team.key")
	if _, errOut, code := cli(t, "", "--new-key", path); code != 0 {
		t.Fatalf("code %d: %s", code, errOut)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v, want 0600", info.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if _, err := hex.DecodeString(strings.TrimSpace(string(data))); err != nil || len(strings.TrimSpace(string(data))) != 64 {
		t.Errorf("key file holds %q", data)
	}
	if _, _, code := cli(t, "", "--new-key", path); code != 2 {
		t.Errorf("overwrote an existing key file")
	}
}

func TestReadKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, data, 0o600)
		return p
	}
	hexKey := hex.EncodeToString(refKey[:])
	spaced := hexKey[:32] + "\n  " + hexKey[32:] + "\n"
	for _, p := range []string{write("hex", []byte(hexKey+"\n")), write("spaced", []byte(spaced)), write("raw", refKey[:])} {
		if k, err := readKey(p); err != nil || k != refKey {
			t.Errorf("%s: %v", filepath.Base(p), err)
		}
	}
	short := write("short", []byte(hexKey[:32]))
	if _, err := readKey(short); err == nil || !strings.Contains(err.Error(), "16-byte") {
		t.Errorf("16-byte hex key: %v", err)
	}
	for _, data := range [][]byte{[]byte("not a key\n"), make([]byte, 31), []byte(hexKey[:63] + "g")} {
		if _, err := readKey(write("bad", data)); err == nil {
			t.Errorf("accepted %q", data)
		}
	}
}

// With no key, stand-ins agree within a run, including across files, and
// differ between runs.
func TestRandomKey(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	os.WriteFile(a, []byte("198.51.100.7\n"), 0o644)
	os.WriteFile(b, []byte("198.51.100.7\n"), 0o644)
	out1, _, _ := cli(t, "", a, b)
	lines := strings.Split(out1, "\n")
	if lines[0] != lines[1] || lines[0] == "198.51.100.7" {
		t.Fatalf("one run gave %q", lines)
	}
	out2, _, _ := cli(t, "", a)
	if strings.TrimSpace(out2) == lines[0] {
		t.Fatalf("two runs with random keys agreed on %s", lines[0])
	}
}

func TestLongLinesAndMissingNewline(t *testing.T) {
	// The reader buffers 64 KiB at a time; put an address across that edge.
	pad := strings.Repeat("x", 65536-5)
	in := pad + " 198.51.100.7 tail\nlast 203.0.113.9"
	out, _, code := cli(t, in, "-k", "testdata/demo.key")
	if code != 0 || !strings.HasPrefix(out, pad+" ") || strings.Contains(out, "198.51.100.7") ||
		!strings.HasSuffix(strings.Split(out, "\n")[0], " tail") {
		t.Fatalf("long line mangled (code %d)", code)
	}
	last := strings.Split(out, "\n")[1]
	if !strings.HasPrefix(last, "last ") || strings.HasSuffix(out, "\n") || last == "last 203.0.113.9" {
		t.Fatalf("last line %q", last)
	}
}

func TestExplain(t *testing.T) {
	out, _, code := cli(t, "", "-k", "testdata/demo.key", "--explain", "192.168.7.20", "198.51.100.7", "00:00:5e:00:53:01", "fe80::1")
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	for _, want := range []string{
		"192.168.7.20 -> 192.168.", "(private, 16 of 32 bits fixed)",
		"(public, 6 of 32 bits fixed)", "(unicast, 2 of 48 bits fixed)", "(link-local, 64 of 128 bits fixed)",
		"  in   11000000 10101000 00000111 00010100\n",
		"       ======== ======== ", legend,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if _, errOut, code := cli(t, "", "--explain", "10.0.0.0/8"); code != 2 || !strings.Contains(errOut, "not an IPv4, IPv6 or MAC address") {
		t.Errorf("prefix accepted by --explain: %d %q", code, errOut)
	}
	// Reversed, the stand-in leads back to the address.
	fwd, _, _ := cli(t, "", "-k", "testdata/demo.key", "--explain", "198.51.100.7")
	standIn := strings.Fields(fwd)[2]
	rev, _, _ := cli(t, "", "-k", "testdata/demo.key", "-r", "--explain", standIn)
	if !strings.HasPrefix(rev, standIn+" -> 198.51.100.7 ") {
		t.Errorf("reverse explain:\n%s", rev)
	}
}
