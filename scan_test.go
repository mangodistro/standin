package main

import (
	"reflect"
	"testing"
)

var kindName = map[akind]string{aIPv4: "v4", aIPv4Rev: "v4rev", aIPv6: "v6", aMAC: "mac", aMACPair: "macpair"}

func tokens(line string) []string {
	var out []string
	b := []byte(line)
	for from := 0; ; {
		t, ok := nextToken(b, from)
		if !ok {
			return out
		}
		out = append(out, kindName[t.kind]+" "+line[t.start:t.end])
		from = t.end
	}
}

func TestFindsAddresses(t *testing.T) {
	cases := []struct {
		line string
		want []string
	}{
		{"client 203.0.113.9 connected", []string{"v4 203.0.113.9"}},
		{"203.0.113.9", []string{"v4 203.0.113.9"}},
		{"ip:10.0.0.1 port 10.0.0.1:8080", []string{"v4 10.0.0.1", "v4 10.0.0.1"}},
		{"range 10.0.0.1-10.0.0.9", []string{"v4 10.0.0.1", "v4 10.0.0.9"}},
		{"GET http://198.51.100.7/path", []string{"v4 198.51.100.7"}},
		{`{"src":"10.0.0.1","dst":"10.0.0.2"}`, []string{"v4 10.0.0.1", "v4 10.0.0.2"}},
		{"net 10.1.2.0/24, host 10.1.2.7/24.", []string{"v4 10.1.2.0/24", "v4 10.1.2.7/24"}},
		{"sentence ends at 198.51.100.10.", []string{"v4 198.51.100.10"}},
		{"trailing ...10.0.0.1", []string{"v4 10.0.0.1"}},
		{"padded 192.168.001.010", []string{"v4 192.168.001.010"}},
		{"ptr 4.3.2.1.in-addr.arpa", []string{"v4rev 4.3.2.1"}},
		{"PTR 4.3.2.1.IN-ADDR.ARPA.", []string{"v4rev 4.3.2.1"}},
		{"nip 10.0.0.1.nip.example", []string{"v4 10.0.0.1"}},
		{"[2001:db8::1]:8080", []string{"v6 2001:db8::1"}},
		{"fe80::1%eth0", []string{"v6 fe80::1"}},
		{"src=::1 dst=::", []string{"v6 ::1", "v6 ::"}},
		{"addr:2001:db8::1 src:::1", []string{"v6 2001:db8::1", "v6 ::1"}},
		{"2001:db8::/32 and 2001:db8::1/64", []string{"v6 2001:db8::/32", "v6 2001:db8::1/64"}},
		{"::ffff:192.0.2.1 64:ff9b::192.0.2.1", []string{"v6 ::ffff:192.0.2.1", "v6 64:ff9b::192.0.2.1"}},
		{"2001:db8::5. fe80::9: refused", []string{"v6 2001:db8::5", "v6 fe80::9"}},
		{"2001:DB8::AB", []string{"v6 2001:DB8::AB"}},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", []string{"v6 2001:0db8:0000:0000:0000:0000:0000:0001"}},
		{"pool 2001:db8::1-2001:db8::9", []string{"v6 2001:db8::1", "v6 2001:db8::9"}},
		{"mac 00:00:5e:00:53:01", []string{"mac 00:00:5e:00:53:01"}},
		{"00-00-5E-00-53-02 0000.5e00.5303", []string{"mac 00-00-5E-00-53-02", "mac 0000.5e00.5303"}},
		{"0:0:5e:0:53:4", []string{"mac 0:0:5e:0:53:4"}},
		{"hwaddr:00:00:5e:00:53:05 mac:00:00:5e:00:53:06", []string{"mac 00:00:5e:00:53:05", "mac 00:00:5e:00:53:06"}},
		{"MAC=00:00:5e:00:53:07:00:00:5e:00:53:08:08:00 SRC=198.51.100.9",
			[]string{"macpair 00:00:5e:00:53:07:00:00:5e:00:53:08:08:00", "v4 198.51.100.9"}},
		{"00:00:5e:00:53:01-00:00:5e:00:53:09", []string{"mac 00:00:5e:00:53:01", "mac 00:00:5e:00:53:09"}},

		// Prefix lengths that are not prefix lengths.
		{"10.0.0.1/24hours", []string{"v4 10.0.0.1"}},
		{"10.0.0.0/33 10.0.0.0/08", []string{"v4 10.0.0.0", "v4 10.0.0.0"}},
		{"2001:db8::/129", []string{"v6 2001:db8::"}},
		{"10.0.0.0/1.5", []string{"v4 10.0.0.0"}},

		// Things that are not addresses.
		{"version v1.2.3.4", nil},
		{"1.2.3.4.5 and oid 1.3.6.1.4.1", nil},
		{"256.1.1.1 1.2.3.1234 1.2.3 1.2.3.4a x10.0.0.1", nil},
		{"host.10.0.0.1", nil},
		{"std::vector<int> Foo::bar a::b::c", nil},
		{"at 12:34:56, ts 2024-01-02T10:20:30Z, dur 1:02:03.5", nil},
		{"md5 aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99", nil},
		{"hash deadbeefcafe 1:2:3:4:5:6:7:8:9", nil},
		{"seven 00:00:5e:00:53:01:02 bad 00:00:5e:00:53:011", nil},
		{"dead::beefy", nil},
	}
	for _, c := range cases {
		if got := tokens(c.line); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q\n got  %q\n want %q", c.line, got, c.want)
		}
	}
}

func TestJoinedLeft(t *testing.T) {
	cases := []struct {
		line string
		at   int
		want bool
	}{
		{"x fe80::1", 2, false},   // after a space
		{"src:fe80::1", 4, false}, // "src" cannot be a hex group
		{"dead:fe80::1", 5, true}, // "dead" could be
		{"aa-bb", 3, true},        // dash inside a MAC-like run
		{"::1-fe80::1", 4, false}, // dash after a colon address: a range
		{"Foo::bar", 5, true},     // after a scope operator
		{"x::fe80::1", 3, true},   // doubled separator
		{".1.2.3.4", 1, true},     // after a dot
		{"a 1.2.3.4", 2, false},
	}
	for _, c := range cases {
		if got := joinedLeft([]byte(c.line), c.at); got != c.want {
			t.Errorf("joinedLeft(%q, %d) = %v, want %v", c.line, c.at, got, c.want)
		}
	}
}
