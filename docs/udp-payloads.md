# UDP discovery payloads

RustScan generates its UDP discovery table from the pinned
`nmap-service-probes` at build time. It preserves eligible probe order and
removes byte-identical duplicates per port. Payload bytes are shared in the
compiled table. Explicit supplements are appended after Nmap, with the same
deduplication. No Nmap installation or database download is required at build
or scan time.

## Pinned source and selection

- Nmap version: **7.991SVN** (`nmap.h` at the revision below).
- Commit: **24229f2e65aa11ca860b5c4ec6b4757dc2d8afd0**.
- Database: [upstream nmap-service-probes](https://github.com/nmap/nmap/blob/24229f2e65aa11ca860b5c4ec6b4757dc2d8afd0/nmap-service-probes), vendored without modifications.
- SHA-256: `bd1bc6b1904632c617d6cf70e1f21877f4b0abefc8db977ceaf1699accdde5ff`.
- License: the database retains its copyright notice; the corresponding upstream
  license is included as [`LICENSE.nmap`](../LICENSE.nmap).

The selection follows Nmap's [`init_payloads`](https://github.com/nmap/nmap/blob/24229f2e65aa11ca860b5c4ec6b4757dc2d8afd0/payload.cc):
only `Probe UDP` records without `no-payload` contribute, and only their `ports`
lists supply destinations. Ranges include both endpoints. `sslports`, `Exclude`,
rarity, and service match rules do not affect discovery-payload selection.
Probe strings use Nmap's delimiters and strict `cstring_unescape` rules.
TCP probes and UDP probes without destination ports contribute nothing.
The `no-payload` prefix check deliberately matches Nmap's ten-byte `strncmp`.

This pin has 83 eligible definitions, covering 33,110 ports and 33,204 distinct
(port, payload) pairs; 86 ports have multiple variants before supplements. The
Nmap portion has payload-selection
parity with the pinned Nmap, not parity with its timing or `-sV` service
identification.

The old `nmap-payloads` snapshot and its parser have been removed. Its 47
legacy-only pairs were mostly older or different requests on ports already
covered by Nmap, rather than demonstrated additional coverage. UDP/4500 is the
only destination that loses a specific probe in Nmap. The supplement below
provides a correctly framed replacement for this port. SQL Browser's
`no-payload` exclusion is also preserved.

## Supplemental probes

Eight additional variants cover QUIC/443, Chargen/19, three Digi ADDP/2362
families, WS-Discovery/3702, IPsec NAT-T/4500, and Sentinel/5093. Five packets
are pinned from ZMap; the QUIC packet uses a reserved version and 1200-byte padding to elicit
Version Negotiation. It does not complete TLS or identify HTTP/3. The WSD
Probe has no Types element, so it matches every WS-Discovery service type (see
below). See [provenance and validation limits](../probes/zmap/README.md).

UDP/4500 uses the pinned Nmap `IKE_MAIN_MODE` request prefixed with four zero
bytes, the Non-ESP Marker required by [RFC 3948 section 2.2](https://www.rfc-editor.org/rfc/rfc3948.html#section-2.2).
The 196-byte datagram contains a 192-byte IKE message; the IKE length excludes
the marker. The old `IPSEC_START` mapping sent an unframed IKE request to both
500 and 4500. Gateways that only accept NAT-T after negotiating on port 500 may
still stay silent on 4500. Neither IKE request establishes a VPN.

Fourteen further variants send the request of the matching
[fingerprintx](https://github.com/hadriansecurity/fingerprintx) UDP plugin
(commit 64ef00c, the version service-recognizer pins) to its default port, so
service identification gets to see the ports it can fingerprint. Fixed values
replace the plugins' random message IDs.

| Port | Protocol | Request |
| ---: | --- | --- |
| 500, 4500 | IKEv2 | IKE_SA_INIT (AES-CBC, SHA2/SHA1, DH group 14); Non-ESP Marker on 4500 |
| 2427, 2727 | MGCP | `AUEP 9 * MGCP 1.0` (audit endpoint) |
| 2944, 2945 | Megaco/H.248 | Text-mode ServiceChange (Restart, cold boot) |
| 3386 | GTP′ | v1 Echo Request with the 6-octet header (TS 32.295) |
| 3671 | KNXnet/IP | Search Request with a NAT HPAI |
| 4569 | IAX2 | POKE control frame |
| 5783 | LwM2M bootstrap | Nmap's CoAP `GET /.well-known/core` from 5683 |
| 8805 | PFCP | Heartbeat Request |
| 9600 | OMRON FINS | Controller Data Read |
| 34980 | EtherCAT | Broadcast Read of zero bytes |
| 47808 | BACnet/IP | Unicast Who-Is |

Two more send the requests of the plugins added in
[fingerprintx#105](https://github.com/hadriansecurity/fingerprintx/pull/105):

| Port | Protocol | Request |
| ---: | --- | --- |
| 862 | TWAMP Light | Unauthenticated test packet padded to 41 bytes (RFC 5357) |
| 24224 | Fluentd forward | One `01` byte; the heartbeat listener answers any datagram with `00` |

Four ICS requests come from the UDP plugins added in
[fingerprintx#142](https://github.com/hadriansecurity/fingerprintx/pull/142):

| Port | Protocol | Request |
| ---: | --- | --- |
| 5006 | MELSEC (MELSOFT) | plcscan `melsecq-discover-udp` CPU info request |
| 5094 | HART-IP | Session Initiate, 20 s inactivity timer |
| 20000 | DNP3 | 84 Request Link Status frames in one 840-byte datagram |
| 44818 | EtherNet/IP | List Identity, as Nmap's `enip-info` sends it |

A DNP3 outstation only answers a frame addressed to it from its configured
master, so the datagram carries one frame per pair of 6 common master and 14
common outstation addresses, 0xFFFC (self address) included. An outstation in
UDP-only mode that answers a configured master port instead of the request's
source port stays silent. RustScan never closes the HART-IP session it opens,
so the request asks for the 20 s timer `hartip-info` uses rather than the 60 s
of the fingerprintx TCP plugin; the UDP plugin closes its own session. Some
HART-IP devices answer the request from a per-session port (5095 in the
automayt/ICS-pcap `hart_ip.pcap` capture), so 5094 is scanned on an unconnected
socket that accepts a reply from any port of the target's address. That socket
never sees ICMP rejections, so a closed 5094 waits out every try instead of
ending early. UDP/2222
(EtherNet/IP implicit I/O) gets no probe: it only carries cyclic data after a
connection is opened over TCP/44818.

Existing variants stay first: Nmap's `RPCCheck`, `NetMotionMobility`, `OpenVPN`
and `IKE_MAIN_MODE` on 500, the IKEv1 NAT-T supplement on 4500, `RPCCheck` on
2427, `GPRS_GTPv2prime` (a GTPv2-format Echo) on 3386, and `ONCRPC_CALL` on
34980, 47808 and 44818. The IKEv2 key exchange and nonce use fixed fills instead of
random bytes; any value in [2, p-2] is a valid group 14 public value. The 4500
copy uses its own initiator SPI: with identical requests on both ports,
libreswan treated the second as a retransmit and answered only one of them.

Two requests differ from fingerprintx or may go unanswered. The EtherCAT frame
header is `0c 10` (type 1, commands); fingerprintx sends `0c 40`, which encodes
type 4 (network variables). `AUEP` is a call agent command, so a call agent on
2727 may ignore it: Asterisk drops any AUEP whose endpoint does not name a
configured gateway. fingerprintx sends the same request there.

UDP/1900 also gets an M-SEARCH for `upnp:rootdevice` with `MX: 1` after
Nmap's `UPNP_MSEARCH` (`ssdp:all`, `MX: 5`). libupnp delays its unicast reply
by a random part of MX, up to about 3 s with Nmap's request, so it often misses
a 500 ms timeout; with `MX: 1` gerbera 2.5.0 (libupnp 1.14.20) answered at once.
miniupnpd answers `ssdp:all` with one datagram per device and service (13 in the
lab) and `upnp:rootdevice` with one. libupnp ignored an M-SEARCH without MX.

UDP/3702 gets a WS-Discovery Probe without a Types element, which matches every
target service. ZMap's packet asked for `wsdp:Device`; ONVIF stacks that check
Types (onvif-server, python WSDiscovery publishing `dn:NetworkVideoTransmitter`)
ignored it, and every lab stack answered the Probe without Types. It is a single
variant: gSOAP's wsdd delays each ProbeMatches by up to 500 ms, so a second
Probe cost it replies within the timeout. Spec-following targets drop a
MessageID they have already seen until they reboot, so the scanner puts a new
random UUID in `wsa:MessageID` on every run; retries within a run reuse it.
`payloads_for(3702)` returns the template with a fixed UUID.

Two fingerprintx UDP plugins have no probe here. WireGuard silently drops any
handshake whose MAC1 is not keyed to the server's public key, so no request can
elicit a reply; fingerprintx falls back to a port-based heuristic. RDP-UDP
stays deferred as described below.

The Nmap database and eligibility rules remain unchanged. SQL Browser is still
excluded; RDP is deferred pending Windows validation. Including supplements,
there are 33,128 covered ports, 33,233 pairs, and 94 ports with multiple variants.

## Packet budget

For a target port, an attempt sends each distinct variant once, or one empty
UDP datagram when no variant exists. There is one timeout per attempt, and the
socket stays alive across retries. Successful replies or explicit rejection
can end the scan early.

For ports **1–65535**, per target IP:

| Measure | Nmap-only prerequisite | With supplements |
| --- | ---: | ---: |
| Ports with a specific probe | 33,110 | 33,128 |
| Distinct (port, payload) pairs | 33,204 | 33,233 |
| Maximum variants on one port | 4 | 5 |
| Maximum datagrams, `--tries 1` (default) | 65,629 | **65,640** |
| Maximum datagrams, `--tries 2` | 131,258 | **131,280** |

The bound is `65,535 - 33,128 + 33,233 = 65,640` datagrams per attempt,
eleven more than Nmap alone: one extra QUIC variant, three Digi variants
replacing one empty datagram, and the fingerprintx requests added beside the
Nmap variants on 500, 1900, 2427, 3386, 34980, 47808 and 44818, plus IKEv2 beside the
IKEv1 NAT-T variant on 4500. The other new probes replace empty
datagrams without increasing the count. QUIC contributes 1200 payload bytes
per attempt, and the DNP3 probe 840.
For `--tries N`, multiply by `max(N, 1)`; the CLI treats zero tries as one.
These are transmitted UDP datagrams, excluding IP/UDP headers, ICMP responses,
and any separate Nmap follow-up. Explicitly including port 0 adds one empty
datagram per attempt. These bounds are asserted in `tests/udp_payloads.rs`.

## Independent Nmap reference

`tests/fixtures/nmap-udp-selection.tsv` records the actual pinned Nmap payload
API's output, compressed by grouping identical payload bytes across port ranges.
Its SHA-256 is `71545be7f0133d2ba9e1335adf203775b3e4cd1eb9dacb58122d954ee16c16b6`.
The test compares our Nmap parser directly against that reference for
**every port 0–65535**, then verifies the generated union with the explicit
supplements. Separate tests enforce uniqueness and source ordering.

To regenerate, extract the [pinned Nmap source archive](https://github.com/nmap/nmap/archive/24229f2e65aa11ca860b5c4ec6b4757dc2d8afd0.tar.gz), then run:

```sh
python3 tests/nmap_reference.py /path/to/extracted/nmap-source
cargo test --locked --test udp_payloads
```

The helper verifies the pinned source hashes, builds a temporary source copy,
and inserts an early export in `nmap_main` that calls Nmap's `init_payloads`,
`udp_payload_count`, and `get_udp_payload` for every port. It makes no network
probes. It requires a C/C++ build toolchain and make; normal Rust tests use the
committed fixture and need neither Nmap nor that toolchain. When updating the
pin, review the source rules, regenerate the reference and hashes, and update
the version, coverage counts, and packet-budget assertions together.

## Network validation

The committed `tests/udp_service_probes.py` checks exact probe bytes and
discovery on **523 (DB2 DAS), 3483 (SqueezeCenter), and 5060 (SIP OPTIONS)** over
IPv4 and IPv6, with silent, closed, and alternate-source-port controls (24
scenarios). The six ignored Rust UDP socket tests in
`src/scanner/udp_socket_tests.rs` cover replies, retries, silent-port budgets,
empty probes, closed ports, and the response window for the last variant.
The Python ICMP rejection harness remains removed, as on the prerequisite branch.

Run these on Linux (requires Python, iproute2, and permission to
create a network namespace):

```sh
cargo build --locked
cargo test --locked --lib udp_socket_tests -- --ignored
sudo unshare --net python3 tests/udp_service_probes.py target/debug/rustscan
```

The service-probe script is run manually using the commands above. The Rust
UDP socket tests run in the manually dispatched UDP regression workflow.
These controlled results and payload parity do
not establish detection rates on arbitrary services. The earlier 115-port
full-range testbed result applied to the table that still retained legacy
variants; it is not evidence that removing those variants preserves every
legacy service response.

On 2026-10-07, the build rebased onto the compile-time lookup in PR #11 passed
all 24 service-probe scenarios and all six Rust UDP socket tests in an isolated
Linux container. Rust validation passed: 95 unit/integration tests, seven
doctests (one ignored), Clippy across all targets with warnings denied,
formatting, and the documentation build.

## Supplemental validation

The supplemental wire fixtures check every variant over IPv4 and IPv6, with
silent, closed, and alternate-source-port controls and retry packet counts
(228 scenarios). The NAT-T fixture independently encodes the IKE proposal and
only responds to the complete framed request. Rust tests also verify its marker,
IKE header and length, and agreement with the pinned Nmap IKE body. These checks
validate wire delivery and classification; representative VPN gateway validation
is still needed to establish detection gains.

An independent aioquic 1.3.0 server is found over IPv4 and IPv6 by this build
and missed by the Nmap-only prerequisite binary. This validates a QUIC detection
gain for that implementation, not a customer detection rate. Digi, Sentinel,
Chargen still needs representative service/device validation. WSD was tested
against emulators only (see the 3702 paragraph above), not camera firmware.

```sh
sudo unshare --net python3 tests/udp_supplemental_probes.py target/debug/rustscan
python3 -m venv /tmp/rustscan-udp-tests
/tmp/rustscan-udp-tests/bin/pip install -r tests/udp-requirements.txt
sudo unshare --net /tmp/rustscan-udp-tests/bin/python tests/udp_quic.py target/debug/rustscan
# Optionally append the Nmap-only binary path for a before/after comparison.
```

The new scripts are included in Linux CI. The workflow targets PRs to `master`,
so stacked drafts require local runs until retargeted.
