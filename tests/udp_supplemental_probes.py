"""Supplemental UDP wire tests (fixtures, not real Digi/Sentinel devices).

Run in an isolated Linux network namespace, as root:
  unshare --net python3 tests/udp_supplemental_probes.py target/debug/rustscan
"""
import collections
import hashlib
import pathlib
import re
import socket
import struct
import subprocess
import sys
import threading
import unittest
import xml.etree.ElementTree as ET

BINARY = str(pathlib.Path(sys.argv.pop(1)).resolve())
VENDOR = pathlib.Path(__file__).resolve().parents[1] / "probes/zmap"
QUIC = b"\xc0\x0a\x0a\x0a\x0a\x08rustscan\x08udp-prob" + bytes(1177)
# A Probe without Types. RustScan replaces the MessageID UUID on every run.
WSD = (b'<?xml version="1.0" encoding="utf-8"?>\n<soap:Envelope'
       b' xmlns:soap="http://www.w3.org/2003/05/soap-envelope"'
       b' xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
       b' xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">\n'
       b"<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
       b"<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
       b"<wsa:MessageID>urn:uuid:00000000-0000-4000-8000-000000000000</wsa:MessageID>"
       b"</soap:Header><soap:Body><wsd:Probe></wsd:Probe></soap:Body></soap:Envelope>\n")
WSD_MESSAGE_ID = re.compile(rb"<wsa:MessageID>urn:uuid:([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}"
                            rb"-[89ab][0-9a-f]{3}-[0-9a-f]{12})</wsa:MessageID>")


def without_message_id(payload):
    return WSD_MESSAGE_ID.sub(rb"<wsa:MessageID>urn:uuid:00000000-0000-4000-8000-000000000000"
                              rb"</wsa:MessageID>", payload, count=1)


# Independently encode the IKEv1 SA proposal (RFC 2408/2409), then add
# the Non-ESP Marker (RFC 3948 section 2.2). Do not load the Rust probe bytes.
def ike_natt_request():
    transforms = []
    for index, (cipher, digest) in enumerate([(5, 2), (5, 1), (1, 2), (1, 1)], 1):
        attributes = struct.pack("!10H", 0x8001, cipher, 0x8002, digest,
                                 0x8003, 1, 0x8004, 2, 0x800b, 1)
        attributes += struct.pack("!HHI", 0x000c, 4, 1)  # One-second lifetime.
        transforms.append(struct.pack("!BBHBBBB", 3 if index < 4 else 0,
                                      0, 36, index, 1, 0, 0) + attributes)
    proposal = struct.pack("!BBHBBBB", 0, 0, 152, 1, 1, 0, 4) + b"".join(transforms)
    sa = struct.pack("!BBHII", 0, 0, 164, 1, 1) + proposal
    header = struct.pack("!QQBBBBII", 0x0011223344556677, 0, 1, 0x10, 2, 0, 0, 192)
    return bytes(4) + header + sa


IKE_NAT_T = ike_natt_request()


# Independently encode fingerprintx's IKEv2 IKE_SA_INIT (RFC 7296).
def ikev2_sa_init(initiator_spi):
    def proposal(number, key_bits, integrity, prf):
        transforms = [(1, 12, struct.pack("!HH", 0x800e, key_bits)), (3, integrity, b""),
                      (2, prf, b""), (4, 14, b"")]
        body = b"".join(struct.pack("!BBHBBH", 3 if index < 3 else 0, 0, 8 + len(attributes),
                                    kind, 0, ident) + attributes
                        for index, (kind, ident, attributes) in enumerate(transforms))
        return struct.pack("!BBHBBBB", 2 if number == 1 else 0, 0, 8 + len(body),
                           number, 1, 0, 4) + body
    proposals = proposal(1, 256, 12, 5) + proposal(2, 128, 2, 2)
    sa = struct.pack("!BBH", 34, 0, 4 + len(proposals)) + proposals
    ke = struct.pack("!BBHHH", 40, 0, 264, 14, 0) + b"\x5a" * 256
    nonce = struct.pack("!BBH", 0, 0, 36) + b"\xa5" * 32
    body = sa + ke + nonce
    return initiator_spi + bytes(8) + struct.pack("!BBBBII", 33, 0x20, 34, 8, 0, 28 + len(body)) + body


IKEV2 = ikev2_sa_init(b"rustscan")
MEGACO = (b"MEGACO/1 [0.0.0.0]\nTransaction = 1 {\n  Context = - {\n"
          b"    ServiceChange = ROOT {\n      Services {\n        Method = Restart,\n"
          b"        Reason = \"901 Cold Boot\"\n      }\n    }\n  }\n}\n")
def dnp3_request_link_status():
    def crc(data):
        value = 0
        for byte in data:
            value ^= byte
            for _ in range(8):
                value = (value >> 1) ^ 0xA6BC if value & 1 else value >> 1
        return ~value & 0xFFFF

    probe = b""
    for master in [1, 0, 2, 3, 100, 1024]:
        for outstation in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 100, 1024, 0xFFFC]:
            header = b"\x05\x64\x05\xc9" + struct.pack("<HH", outstation, master)
            probe += header + struct.pack("<H", crc(header))
    return probe


PROBES = {
    19: [b"\x01"],
    443: [QUIC],
    2362: [magic + bytes.fromhex("00010006ffffffffffff")
           for magic in [b"DIGI", b"DVKT", b"DGDP"]],
    3702: [WSD],
    500: [IKEV2],
    4500: [IKE_NAT_T, bytes(4) + ikev2_sa_init(b"rustscnT")],
    5093: [b"\x7a" + bytes(5)],
    # Requests sent by the matching fingerprintx plugins.
    2427: [b"AUEP 9 * MGCP 1.0\r\n\r\n"],
    2727: [b"AUEP 9 * MGCP 1.0\r\n\r\n"],
    2944: [MEGACO],
    3386: [bytes.fromhex("2e01 0000 0000")],
    2945: [MEGACO],
    3671: [bytes.fromhex("0610 0201 000e 0801 00000000 0000")],
    4569: [bytes.fromhex("8000 0000 00000000 00 00 06 1e")],
    5783: [b"@\x01\x01\xce\xbb.well-known\x04core"],
    8805: [bytes.fromhex("20 01 000c 000001 00 0060 0004 00000001")],
    9600: [bytes.fromhex("80 00 02 00 00 00 00 63 00 ef 05 01 00")],
    34980: [bytes.fromhex("0c10 07 00 0000 0000 0000 0000 0000")],
    47808: [bytes.fromhex("810a 0008 0100 1008")],
    24224: [b"\x01"],
    862: [bytes.fromhex("66780001 ed5b2c0000000000 0001") + bytes(27)],
    5006: [bytes.fromhex("5700 0000 0011 1107 0000 ffff 0300 00fe 0300 0014 001c 080a"
                         "0800 0000 0000 0000 0401 0101 0000 0000 01")],
    5094: [bytes.fromhex("0100 0000 5253 000d 01 00004e20")],
    1900: [b'M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: "ssdp:discover"\r\n'
           b"MX: 1\r\nST: upnp:rootdevice\r\n\r\n"],
    20000: [dnp3_request_link_status()],
    44818: [bytes.fromhex("6300 0000 00000000 00000000 c1debed1 00000000 00000000")],
}
# libupnp answers 1900, WS-Discovery stacks 3702 and HART-IP devices 5094 from another port.
REPLY_FROM_ANY_PORT = {1900, 3702, 5094}
# Includes the retained Nmap variants on 443, 500, 1900, 2427, 3386, 34980, 47808 and 44818.
VARIANTS = {19: 1, 443: 4, 500: 5, 2362: 3, 3386: 2, 3702: 1, 4500: 2, 5093: 1,
            2427: 2, 2727: 1, 2944: 1, 2945: 1, 3671: 1, 4569: 1, 5783: 1,
            8805: 1, 9600: 1, 34980: 2, 47808: 2, 862: 1, 24224: 1,
            5006: 1, 5094: 1, 20000: 1, 44818: 2, 1900: 2}


def scan(port, host):
    result = subprocess.run(
        [BINARY, "--no-config", "--addresses", host, "--ports", str(port),
         "--udp", "--greppable", "--timeout", "200", "--tries", "2"],
        text=True, capture_output=True, check=True, timeout=5,
    )
    return f"{host} -> [{port}]" in result.stdout


class SupplementalProbes(unittest.TestCase):
    def test_vendor_hashes_and_wsd_structure(self):
        for line in (VENDOR / "SHA256SUMS").read_text().splitlines():
            expected, filename = line.split()
            self.assertEqual(hashlib.sha256((VENDOR / filename).read_bytes()).hexdigest(),
                             expected, filename)
        namespaces = {"s": "http://www.w3.org/2003/05/soap-envelope",
                      "a": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
                      "d": "http://schemas.xmlsoap.org/ws/2005/04/discovery"}
        root = ET.fromstring(PROBES[3702][0])
        self.assertEqual(root.find("s:Header/a:Action", namespaces).text,
                         namespaces["d"] + "/Probe")
        probe = root.find("s:Body/d:Probe", namespaces)
        self.assertIsNotNone(probe)
        self.assertEqual(list(probe), [])

    def fixture(self, family, host, port, accepted, response):
        with socket.socket(family, socket.SOCK_DGRAM) as server, \
                socket.socket(family, socket.SOCK_DGRAM) as alternate:
            server.bind((host, port))
            alternate.bind((host, 0))
            server.settimeout(0.05)
            stopped = threading.Event()
            received = []
            raw = []

            def serve():
                while not stopped.is_set():
                    try:
                        payload, peer = server.recvfrom(4096)
                    except socket.timeout:
                        continue
                    raw.append(payload)
                    received.append(without_message_id(payload))
                    if received[-1] == accepted:
                        if response == "same-peer":
                            server.sendto(b"reply", peer)
                        elif response == "other-peer":
                            alternate.sendto(b"reply", peer)

            worker = threading.Thread(target=serve)
            worker.start()
            try:
                found = scan(port, host)
            finally:
                stopped.set()
                worker.join(timeout=2)
            self.assertIn(accepted, received)
            self.assertNotIn(b"", received)
            answered = response == "same-peer" or (
                response == "other-peer" and port in REPLY_FROM_ANY_PORT)
            self.assertEqual(found, answered)
            if not answered:
                # Assert the actual retry budget, including preexisting probes.
                self.assertEqual(len(received), VARIANTS[port] * 2)
                self.assertEqual(len(set(received)), VARIANTS[port])
                self.assertEqual(set(collections.Counter(received).values()), {2})
                for probe in PROBES[port]:
                    self.assertIn(probe, received)
        return raw

    def test_wsd_message_id_is_new_each_run_and_kept_across_tries(self):
        runs = [[WSD_MESSAGE_ID.search(payload).group(1)
                 for payload in self.fixture(socket.AF_INET, "127.0.0.1", 3702, WSD, "silent")]
                for _ in range(2)]
        for ids in runs:
            self.assertEqual(len(ids), 2)
            self.assertEqual(ids[0], ids[1])
            self.assertNotEqual(ids[0], b"00000000-0000-4000-8000-000000000000")
        self.assertNotEqual(runs[0][0], runs[1][0])

    def test_each_variant_and_negative_controls(self):
        for family, host in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
            for port, probes in PROBES.items():
                for index, probe in enumerate(probes):
                    with self.subTest(host=host, port=port, variant=index):
                        self.fixture(family, host, port, probe, "same-peer")
                for response in ["silent", "other-peer"]:
                    with self.subTest(host=host, port=port, response=response):
                        self.fixture(family, host, port, probes[-1], response)
                with self.subTest(host=host, port=port, response="closed"):
                    self.assertFalse(scan(port, host))


if __name__ == "__main__":
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    unittest.main()
