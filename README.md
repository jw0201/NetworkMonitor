# NetworkMonitor

A macOS network monitoring app: Zeek-style per-protocol logging, a storage
layer with configurable retention, a live SwiftUI dashboard, and raw record /
packet browsing.

## App preview

![NetworkMonitor Overview showing demo throughput, active connections, and traffic by process](docs/screenshots/overview.jpg)

The app shows synthetic demo traffic when the monitoring service is unavailable.
Build and open it with these commands.

```bash
Tools/bundle.sh
open build/NetworkMonitor.app
```

## Why PKTAP

macOS exposes a `pktap` pseudo-interface that prefixes every captured packet
with kernel metadata naming the **pid, process name and Mach-O UUID** of the
socket owner -- plus an *effective* pid identifying the application on whose
behalf a proxy process (`nsurlsessiond`, `mDNSResponder`, `trustd`) is acting.

This is what makes the product different from a Zeek port. It needs root, but
no NetworkExtension entitlement, and it is what lets the DNS answer cache be
keyed by `(requesting pid, IP)` rather than by IP alone -- which resolves the
CDN shared-address ambiguity that defeats IP-only tools.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — what each layer does, how data
  flows through it, and what is built so far
- [`docs/DECISIONS.md`](docs/DECISIONS.md) — why, with the evidence. Several
  entries reverse what the original design said; those carry the measurement
  that changed it
- `CLAUDE.md` — working agreements for automated sessions

## Build constraints

This project builds with **Command Line Tools only** -- no Xcode, no Homebrew,
**no third-party dependencies**. That has three consequences worth knowing
before you touch anything:

| Constraint | Consequence |
|---|---|
| `XCTest` and `swift-testing` ship with Xcode, not CLT | `swift test` does not work. Tests are an executable: `swift run nmtest`, built on `Sources/NMTestKit`. |
| `actool` / `ibtool` refuse to run without Xcode | No asset catalogs. The app icon is a plain `.icns` referenced by `CFBundleIconFile` (**not** `CFBundleIconName`, which needs a compiled catalog and silently yields a generic icon). |
| No Developer ID | `SMAppService` cannot register the daemon. Installation is `sudo Tools/install.sh`; peer identity for XPC is pinned by cdhash at install time. |

## Layout

```
Sources/
  CPktap/       C shim. Hand-declared struct pktap_header (net/pktap.h is NOT
                in the SDK) with a _Static_assert on every field offset, plus
                Apple's real pcap headers.
  NMCore/       ByteReader -- the only sanctioned way to read packet bytes.
  NMCapture/    pcap handle, PKTAP decode, capture loop. Root-only surface.
  NMTestKit/    Minimal test harness (see above).
  nmcapd/       The capture daemon.
  nmtest/       Test suite.
```

`NMCapture` must never import the flow or analyzer modules. That boundary is
what keeps a later split into a small root capturer plus an unprivileged
analyzer a `main.swift` change rather than a rewrite.

## The link-type fork

A pktap savefile can carry link type 149 or 258, and the two viewers disagree
about which. Measured here, not inferred from the header comments:

| link type | Apple `tcpdump` (ships with macOS) | Wireshark |
|---|---|---|
| **149** (Apple `DLT_PKTAP`) | dissects fully, with process names | "DLT_USER2 - unknown" |
| **258** (`LINKTYPE_PKTAP`) | `UNSUPPORTED` + raw hex | dissects fully |

libpcap's own `dlt.h` argues for 258 so files read identically on every OS. But
Apple's tcpdump 4.99.1 still only handles 149 -- exactly as that comment
predicted back in the Mavericks era. So the ring writes **149**, because a
capture no tool on the machine can open is worthless, and export for Wireshark
rewrites four header bytes. The packet records are identical either way.

## Two facts that will bite you

1. **Apple's `struct pcap_pkthdr` is 280 bytes**, not the 24 that every
   portable libpcap example assumes -- it carries a trailing `char comment[256]`.
   Never redeclare it in Swift; import it through `CPktap`.

2. **`UnsafeRawBufferPointer`'s bounds check is a `_debugPrecondition`** and is
   compiled out under `-O`. A release build has *no* automatic protection on
   the packet path. Every read goes through `ByteReader`, which checks
   explicitly. This is a lint rule, not a style preference: `nmcapd` runs as
   root and parses attacker-controlled bytes.

## Verify the capture layer

### Run the test suite

From the repository root, run all 55 test suites without administrator
privileges.

```bash
swift run nmtest
```

The current suite reports `244 tests, 701 checks, all passed` on success.

### Compare both decoders on the same fixture

These commands build the daemon and feed the same synthetic PKTAP capture to
NetworkMonitor and the Apple `tcpdump` that ships with macOS. Both readers run
without administrator privileges.

```bash
swift build --product nmcapd
fixture_dir=$(mktemp -d -t nm-pktap-fixture)
.build/debug/nmcapd --make-fixture "$fixture_dir/fixture.pcap" 60
.build/debug/nmcapd --replay "$fixture_dir/fixture.pcap" 78
/usr/sbin/tcpdump -r "$fixture_dir/fixture.pcap" -k -n
```

NetworkMonitor should report 78 decoded packets and zero decode failures.
Compare the source and destination IP addresses, interface, direction (`in` or
`out`), PID and process name for each packet. Both decoders read the low two
direction bits as `in` for `0x1` and `out` for `0x2`. For delegated traffic,
compare NetworkMonitor's `epid` and `ecomm` with tcpdump's `eproc`. Apple tcpdump
omits PKTAP metadata on the fixture's 10 legacy 108-byte headers, so compare the
IP addresses on those rows. Use plain `-k` to print all available metadata.

### Verify live kernel output

Run the live capture check with administrator privileges.

```bash
sudo Tools/verify-pktap.sh 20
```

The script runs Apple tcpdump and NetworkMonitor in sequence on `pktap,all` and
saves both outputs in `verify-pktap.log`. Review sections 1 and 2 for interfaces,
directions and process attribution across the two samples. Generate traffic in
another terminal if the machine is idle.

For a packet-by-packet comparison of real traffic, save the original PKTAP
records once in a classic pcap with link type 149 and open it with both decoders.

```bash
swift build --product nmcapd
live_dir=$(mktemp -d -t nm-pktap-live)
sudo .build/debug/nmcapd --capture-pcap "$live_dir/live.pcap" 200 20
sudo chown "$(id -u):$(id -g)" "$live_dir/live.pcap"
.build/debug/nmcapd --replay "$live_dir/live.pcap" 200
/usr/sbin/tcpdump -r "$live_dir/live.pcap" -# -k -n
```

The capture stops after 200 records or 20 seconds, whichever comes first. It
creates a private file owned by root. The `chown` command lets your account read
it afterward. Apple's tcpdump `-w` on a live PKTAP interface puts the metadata in
pcapng blocks. NetworkMonitor's `--replay` reads the original PKTAP headers from
the classic pcap written by `--capture-pcap`.
