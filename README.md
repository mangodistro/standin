# standin

standin replaces the IP and MAC addresses in a log with stand-ins, so you can share the log without handing out your users' or your network's addresses. Each address always gets the same stand-in. Addresses that shared a subnet still share one, private addresses stay private, and whoever holds the key can turn a stand-in back into the real address.

```
$ sed -n '1,2p;5,10p' testdata/sample.log
203.0.113.42 - - [12/Mar/2026:09:14:07 +0000] "GET /api/orders?id=1187 HTTP/1.1" 200 5123 "-" "Mozilla/5.0"
203.0.113.58 - - [12/Mar/2026:09:14:09 +0000] "POST /login HTTP/1.1" 401 112 "-" "curl/8.5.0"
Mar 12 09:15:40 gw dhcpd[812]: DHCPACK on 10.20.30.41 to 00:00:5e:00:53:2a (laptop-7) via eth1
Mar 12 09:16:03 gw kernel: DROP IN=eth0 OUT= MAC=00:00:5e:00:53:01:00:00:5e:00:53:99:08:00 SRC=198.51.100.77 DST=192.0.2.10 PROTO=TCP SPT=50413 DPT=23
Mar 12 09:16:20 gw resolver[640]: client 10.20.30.41#53201: query 42.113.0.203.in-addr.arpa IN PTR
Mar 12 09:17:45 gw app[1022]: upstream 10.20.31.5:9000 timed out after 30s (pool 10.20.31.0/24)
Mar 12 09:17:46 gw app[1022]: retrying via [fd12:3456:789a::5]:9000, then ::ffff:10.20.31.6
Mar 12 09:18:00 gw app[1022]: health 127.0.0.1 ok, mDNS 224.0.0.251 ignored, netmask 255.255.255.0

$ standin -k testdata/demo.key testdata/sample.log | sed -n '1,2p;5,10p'
205.135.246.213 - - [12/Mar/2026:09:14:07 +0000] "GET /api/orders?id=1187 HTTP/1.1" 200 5123 "-" "Mozilla/5.0"
205.135.246.199 - - [12/Mar/2026:09:14:09 +0000] "POST /login HTTP/1.1" 401 112 "-" "curl/8.5.0"
Mar 12 09:15:40 gw dhcpd[812]: DHCPACK on 10.219.158.170 to d8:c1:5e:20:13:2a (laptop-7) via eth1
Mar 12 09:16:03 gw kernel: DROP IN=eth0 OUT= MAC=d8:c1:5e:20:13:f3:d8:c1:5e:20:13:9b:08:00 SRC=196.123.149.45 DST=192.90.118.249 PROTO=TCP SPT=50413 DPT=23
Mar 12 09:16:20 gw resolver[640]: client 10.219.158.170#53201: query 213.246.135.205.in-addr.arpa IN PTR
Mar 12 09:17:45 gw app[1022]: upstream 10.219.159.42:9000 timed out after 30s (pool 10.219.159.0/24)
Mar 12 09:17:46 gw app[1022]: retrying via [fdc1:b4c8:7765:83e1:e29:c070:477:8085]:9000, then ::ffff:10.219.159.40
Mar 12 09:18:00 gw app[1022]: health 127.0.0.1 ok, mDNS 224.0.0.251 ignored, netmask 255.255.255.0
```

The two web clients are still neighbours in one /24. The reverse-DNS query is for the first client's stand-in. The DHCP client is still in 10.0.0.0/8 and has the same stand-in in both lines that mention it. The upstream and the IPv4-mapped retry are still inside the stand-in for the pool's /24, and the three MACs still share their first five bytes, as the originals did. Loopback, multicast and the netmask are untouched.

The mapping is Crypto-PAn (Xu, Fan, Ammar and Moon, 2002), the prefix-preserving scheme used for anonymising packet traces, plus one rule of standin's own: some ranges are pinned so they stay where they are. standin is a single Go binary and uses only the standard library.

## Why it exists

The usual ways of hiding addresses in a log each lose something:

- **Masking.** `x.x.x.x`, or zeroing the last octet, turns every client into the same client. You can no longer tell which requests came from one host.
- **Hashing without a secret.** This can be undone by hashing all 2^32 IPv4 addresses and looking the result up, which takes minutes.
- **A keyed hash or a random lookup table.** These are consistent and safe, but `10.20.30.41` and `10.20.30.42` come out unrelated. "All the failures are from one subnet" disappears from the log.

To debug from a log, a reader needs to know which lines came from the same host or subnet, and whether a host is internal. standin keeps those facts and replaces the addresses.

## Install

You need Go 1.22 or later, and nothing else.

```
go install github.com/mangodistro/standin@latest
```

Or build from a clone:

```
git clone https://github.com/mangodistro/standin
cd standin
go test ./...
go build
```

## Usage

```
standin [options] [file ...]
```

standin reads the named files, or standard input, and writes standard output. It never edits a file in place, and options may come before or after file names.

For one-off sharing, no key is needed:

```
standin access.log > access-shareable.log
```

Without `-k`, standin makes a random key for the run and then forgets it. Stand-ins agree across every file in that run. Nobody can reverse them, including you, and the next run gives different ones.

To get stand-ins that stay the same across runs, and that you can reverse, make a key once and keep it private:

```
standin --new-key team.key
standin -k team.key monday.log tuesday.log > both.log
```

`--new-key` writes 32 random bytes as 64 hex digits with mode 0600, and refuses to overwrite an existing file. `-k` also accepts a file of exactly 32 raw bytes.

When someone answers with a stand-in, `-r` maps it back:

```
$ echo "the 401s all come from 205.135.246.199" | standin -k testdata/demo.key -r
the 401s all come from 203.0.113.58
```

`--check` changes nothing. It lists every address that would be replaced, with file, line and column, and exits 1 if there are any. Running it over test fixtures or documentation in CI keeps real addresses from being committed.

```
$ standin --check testdata/sample.log
testdata/sample.log:1:1: 203.0.113.42 (public)
testdata/sample.log:2:1: 203.0.113.58 (public)
testdata/sample.log:3:1: 2001:db8:4f2a:10::8c1 (public)
testdata/sample.log:4:76: 198.51.100.77 (public)
testdata/sample.log:5:43: 10.20.30.41 (private)
testdata/sample.log:5:58: 00:00:5e:00:53:2a (unicast)
testdata/sample.log:6:50: 00:00:5e:00:53:01:00:00:5e:00:53:99:08:00 (MAC pair)
testdata/sample.log:6:96: 198.51.100.77 (public)
testdata/sample.log:6:114: 192.0.2.10 (public)
testdata/sample.log:7:42: 10.20.30.41 (private)
testdata/sample.log:7:67: 42.113.0.203 (public, in-addr.arpa)
testdata/sample.log:8:40: 10.20.31.5 (private)
testdata/sample.log:8:82: 10.20.31.0/24 (private)
testdata/sample.log:9:45: fd12:3456:789a::5 (unique local)
testdata/sample.log:9:75: ::ffff:10.20.31.6 (IPv4-mapped, private)
```

`--explain` takes addresses as arguments and shows what happened to each bit:

```
$ standin -k testdata/demo.key --explain 192.168.7.20 198.51.100.7 00:00:5e:00:53:2a
192.168.7.20 -> 192.168.135.116  (private, 16 of 32 bits fixed)
  in   11000000 10101000 00000111 00010100
  out  11000000 10101000 10000111 01110100
       ======== ======== ^....... .^^.....
198.51.100.7 -> 196.123.149.102  (public, 6 of 32 bits fixed)
  in   11000110 00110011 01100100 00000111
  out  11000100 01111011 10010101 01100110
       ======^. .^..^... ^^^^...^ .^^....^
00:00:5e:00:53:2a -> d8:c1:5e:20:13:2a  (unicast, 2 of 48 bits fixed)
  in   00000000 00000000 01011110 00000000 01010011 00101010
  out  11011000 11000001 01011110 00100000 00010011 00101010
       ^^.^^.== ^^.....^ ........ ..^..... .^...... ........
= fixed: on the path to a pinned range, or inside a kept one
^ flipped by the key
. left alone by the key
```

Two whole bytes of that MAC came through unchanged, `5e` and `2a`. Nothing pinned them: their bits are marked `.`, not `=`. Each of those bits is a coin the key tossed, and all eight bits of a byte come up "leave it" once in 256 bytes. If the key holder runs `--explain` on an address, the marks show which unchanged bits were chosen by the key and which were forced.

`--cryptopan` turns pinning off. IP stand-ins are then exactly Crypto-PAn's output and match other implementations given the same 32-byte key. This lets text logs line up with packet captures anonymised by a Crypto-PAn tool. The key in `testdata/cryptopan-ref.key` is the one from the Crypto-PAn reference code. This command reproduces the first line of the reference sample trace, and the tests check all 70 lines:

```
$ echo 128.11.68.132 | standin --cryptopan -k testdata/cryptopan-ref.key
135.242.180.132
```

Exit status is 0 when done, 1 when `--check` found addresses, and 2 for a usage or I/O error. A file that cannot be opened is reported and skipped, and the remaining files are still processed.

## What it recognises

| Written as | Examples | Notes |
|---|---|---|
| IPv4 | `203.0.113.42`, `203.0.113.42:51234`, `10.20.31.0/24` | Leading zeros (`192.168.001.010`) are read as decimal and kept in the output |
| IPv4 in reverse DNS | `42.113.0.203.in-addr.arpa` | Reversed before mapping, so it agrees with the forward address |
| IPv6 | `2001:db8::1`, `[2001:db8::1]:8080`, `fe80::1%eth0`, `2001:db8:abcd::/48` | Any form Go's `net/netip` parses. Zone IDs are left as written |
| IPv6 carrying IPv4 | `::ffff:10.20.31.6`, `64:ff9b::198.51.100.7` | The IPv4 part gets the same stand-in as the plain address |
| MAC | `00:00:5e:00:53:2a`, `00-00-5E-00-53-2A`, `0000.5e00.532a`, `0:0:5e:0:53:2a` | |
| iptables `MAC=` field | `MAC=<dst>:<src>:08:00` | Both MACs are mapped and the EtherType is kept |

Spelling is kept: case, zero padding, separators and IPv6 compression style. A network written with its host bits clear (`10.20.31.0/24`) stays a network, and an interface address in it (`10.20.31.5/24`) lands inside the stand-in network. standin works on bytes, so the input need not be UTF-8. Lines are never joined.

## What stays put

*Kept* means the address passes through unchanged. *Pinned* means the range survives and the rest of the address is scrambled inside it.

| Range | Treatment |
|---|---|
| `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4` | Kept. The last one holds netmasks such as `255.255.255.0`, and the broadcast address |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16` | Pinned |
| `::`, `::1`, `ff00::/8` | Kept |
| `fc00::/8`, `fd00::/8`, `fe80::/64`, `ff02::1:ff00:0/104` | Pinned |
| `::ffff:0:0/96`, `64:ff9b::/96` | Prefix kept, last 32 bits mapped as IPv4 |
| Multicast MACs, including `ff:ff:ff:ff:ff:ff` | Kept |
| Unicast MACs | The group and locally-administered bits survive; the other 46 bits are scrambled |
| `33:33:ff:xx:xx:xx` | Pinned |

Solicited-node groups, `ff02::1:ffXX:XXXX` and `33:33:ff:XX:XX:XX`, are the one exception to keeping multicast. Their last 24 bits are copied from a unicast address, which is often derived from the interface's MAC.

## Design decisions

### Crypto-PAn, and what it gives away

Picture every IPv4 address as a leaf of a binary tree 32 levels deep. At each internal node, the key decides whether that node's two subtrees swap places. The decision is the top bit of an AES encryption of the path to that node. Any set of swaps sends leaves to leaves one-to-one and keeps the length of the prefix any two addresses share, so a /24 comes out as a /24 and no two addresses can collide. Reversing is possible because the decision for bit *i* depends only on the bits before it: with the key, you rebuild the original one bit at a time.

This structure is also what leaks. The output shows how many hosts each subnet has and which subnets talk to which. Suppose a reader learns one real address and its stand-in. They have then learned the key's choices along that path, and can tell which other stand-ins share a prefix with that address and how long the shared prefix is. standin is for sharing a log with people you would rather not hand your addresses to. It is not a way to publish a dataset to an adversary who already knows some of your traffic.

### Pinning a range pins the path to it

A pinned range only stays in place if no node above it ever swaps. standin did not choose this; it is forced. A prefix-preserving map that leaves `10.0.0.0/8` in place has to leave every node on the path to it unswapped. The cost lands on public addresses near a pinned range. They keep their leading bits up to the point where their path leaves the path to the pin, plus one bit.

With the default pins, all seven nodes in the top three levels lie on such a path. So every IPv4 stand-in keeps the first 3 bits of its address, which means it stays in the same /3. The tests measure the rest across the whole public space. 98.3% of public /16s keep 8 bits or fewer. The worst cases are `169.255.0.0/16` and `192.169.0.0/16`, the neighbours of the pinned link-local and `192.168` ranges, which keep 16 bits. Global IPv6 addresses keep exactly 3 bits: `2000::/3` stays `2000::/3`. `--explain` prints the count for any address.

That cost is why the list of pins is short. The documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) are not pinned. If `203.0.113.0/24` were pinned, every address in `203.0.112.0/24` would keep 24 bits and lose only its last octet, and that range is real, routed and assigned to someone. The same cost is why there is no `--keep` option for single addresses. Keeping one address pins its whole 32-bit path, so the address that differs from it only in the last bit cannot move either: `--keep 203.0.113.5` would also have published `203.0.113.4`.

### MACs are walked in transmission order

On the wire, each byte of a MAC goes least significant bit first. In that order the first two bits of the tree are I/G (group) and U/L (locally administered). Keeping multicast and preserving the U/L bit therefore costs two forced nodes. In written order those two bits are the last two of the first byte. Keeping multicast in place there would force every node in the top eight levels, and every MAC would keep its whole first byte.

There are costs. The stand-in's vendor prefix says nothing about the vendor, and because the U/L bit is preserved it can coincide with a real vendor's prefix, so do not read a vendor off a stand-in. `00:00:00:00:00:00` is not kept. Keeping it would pin the all-zero path, and every MAC whose vendor prefix starts with `00`, as many older ones do, would keep its first byte.

### A random key by default, and key files rather than passphrases

Without `-k`, a log shared in a hurry cannot be reversed by anyone. The cost is that two runs give different stand-ins, so logs shared on different days cannot be correlated unless both were made with the same key file.

Keys come only from files. A passphrase option would be friendlier, but a reader who knows one real address in the log could test candidate passphrases offline until one reproduces its stand-in. Nobody guesses 32 random bytes.

### Reading addresses out of free text

The scanner is hand-written. Most of its rules are about what sits on either side of a candidate, and Go's `regexp` package has no lookaround:

- **Glued to a word.** A candidate glued to a word is part of that word. `v1.2.3.4`, `x10.0.0.1` and `std::vector` are left alone.
- **Longer numbers.** A dotted quad that runs on into a longer dotted number (`1.2.3.4.5`, the OID `1.3.6.1.4.1`) is a version or an OID, not an address.
- **Separators.** A separator after an ordinary word is just a separator, so `ip:10.0.0.1`, `hwaddr:00:00:5e:00:53:2a` and the range `10.0.0.1-10.0.0.9` are all found. After a hex-looking word the separator is part of the address: `aa:fe80::1` is read as one IPv6 address, not as `aa:` followed by `fe80::1`.
- **Trailing punctuation.** Sentence punctuation is dropped from the end of a candidate: `fe80::9: refused`, `ends at 198.51.100.10.`.
- **Prefix lengths.** A prefix length has to look like one. `/24` counts; `/24hours`, `/33` on IPv4 and `/08` do not.

IPv6 is validated by `net/netip`, not by a pattern. Times (`12:34:56`), SSH fingerprints (16 hex pairs) and 7-group MAC look-alikes are not addresses and pass through.

### What was wrong first

The first version of the IPv6 spelling detection decided that an address without `::` had been written uncompressed. Stand-ins rarely have two zero groups in a row. So `2001:db8::1` went in, came out as `3e06:fe3f:843e:3ff:82c7:843d:5f0e:2cf1`, and reversed to `2001:db8:0:0:0:0:0:1`: the right address, in a spelling the original never used. standin now chooses a non-canonical form only on evidence, meaning a zero-padded group or a run of zero groups left uncompressed. Canonical text round-trips byte for byte, and the tests run the sample log forward and back. A spelling the stand-in cannot show still comes back as the right address, but in canonical form: `2001:db8:0:0:1:0:0:1` returns as `2001:db8::1:0:0:1`, and `0:0:5e:0:53:4` returns zero-padded.

The first cache held up to 2^20 entries per kind of address. On a synthetic log of a million distinct IPv4 addresses, the process grew to 290 MB. With a limit of 2^16 the same log needs 22 MB and is no slower, since a cache miss costs at most one AES block per address bit. A 171 MB log of 1.5 million mixed web, application and firewall lines runs in about a second in 13 MB.

## Limits

standin replaces addresses, not identities. These are not touched:

- **Other identifiers.** Hostnames, email addresses, user names and tokens. Use something else for those.
- **Other ways of writing an address.** IPv4 written as an integer or in hex, host names that spell an address with dashes (`ip-10-0-1-23`), an address after a word and a dot (`host.10.0.0.1`), and `ip6.arpa` nibble names.

It also gets some cases wrong in the other direction:

- **Version numbers after a slash.** A four-part version such as `agent/1.4.2.7` is read as IPv4 and replaced.
- **Hex that parses as IPv6.** Colon-separated hex that happens to be valid IPv6, such as an 8-group EUI-64 or `dead::beef`, is treated as IPv6.
- **Bare network addresses.** A network address written without a prefix length, as in route tables (`10.20.31.0 255.255.255.0`), is mapped like a host. Its stand-in no longer ends in `.0`. The netmask is kept.

## Tests

```
go test ./...
```

There are 30 tests, covering:

- the 70 IPv4 pairs of the Crypto-PAn reference sample trace, and five IPv6 pairs from an independent Go implementation ([Yawning/cryptopan](https://github.com/Yawning/cryptopan)), in both directions;
- prefix preservation and reversibility on 20,000 random pairs per family, with shared prefixes of every length;
- two whole /16s checked to map one-to-one, one of them onto itself;
- pinned and kept ranges staying put, and 100,000 random public addresses never landing in one;
- the fixed-bit counts quoted above, measured over every public /16;
- the canonical IPv6 formatter checked against `net/netip` on 50,000 addresses;
- what the scanner does and does not take for an address;
- the command line: exit codes, key files, `--check` output, a golden file, lines longer than the read buffer, and a last line with no newline.

## License

MIT. See [LICENSE](LICENSE).
