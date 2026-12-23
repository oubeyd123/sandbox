"""The fake internet: its answers, what it records and its limits. Runs on 127.0.0.1, spare ports."""

import hashlib
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest import mock

import fakenet


def dns_query(name, qtype=1, ident=7):
    labels = b"".join(bytes([len(p)]) + p for p in name.encode().split(b"."))
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", qtype, 1)


class ParseTest(unittest.TestCase):
    def test_dns_question(self):
        parsed = fakenet.parse_dns(dns_query("Evil.Example.com"))
        self.assertEqual(parsed[2:4], ("evil.example.com", 1))
        for broken in (b"", b"\0" * 11, dns_query("a.b")[:-3], dns_query("a.b")[:12] + b"\xc0\x0c" + b"\0" * 4):
            self.assertIsNone(fakenet.parse_dns(broken))
        answer = fakenet.dns_answer(dns_query("x.com"), fakenet.parse_dns(dns_query("x.com")), "10.1.2.3")
        self.assertEqual(socket.inet_ntoa(answer[-4:]), "10.1.2.3")
        self.assertEqual(struct.unpack(">H", answer[6:8])[0], 1)  # one answer
        aaaa = fakenet.dns_answer(dns_query("x.com", 28), fakenet.parse_dns(dns_query("x.com", 28)), None)
        self.assertEqual(struct.unpack(">H", aaaa[6:8])[0], 0)  # IPv6: no address, so programs use IPv4

    def test_sni(self):
        context = ssl.create_default_context()
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        client = context.wrap_bio(incoming, outgoing, server_hostname="c2.example.org")
        with self.assertRaises(ssl.SSLWantReadError):
            client.do_handshake()
        self.assertEqual(fakenet.parse_sni(outgoing.read()), "c2.example.org")
        for junk in (b"", b"\x16\x03\x01", b"GET / HTTP/1.1\r\n", b"\x16" + b"\xff" * 60):
            self.assertIsNone(fakenet.parse_sni(junk))

    def test_multipart_parts(self):
        body = b"--B\r\nContent-Disposition: form-data; name=f\r\n\r\nsecret\r\n--B--\r\n"
        self.assertEqual(fakenet.part_hashes('multipart/form-data; boundary="B"', body),
                         hashlib.sha256(b"secret").hexdigest())
        self.assertIsNone(fakenet.part_hashes("text/plain", body))


class ServiceTest(unittest.TestCase):
    PORTS = {"dns": 25353, "http": 28080, "https": 28443, "other": [24444, 20025]}

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.certs = fakenet.Certificates(cls.folder.name)
        cls.has_openssl = bool(cls.certs.make_ca())

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def setUp(self):
        self.got, self.lock = [], threading.Lock()

        def store(analysis_id, events):
            with self.lock:
                self.got += [(analysis_id, e) for e in events]
        self.fake = fakenet.FakeInternet(store, host="127.0.0.1", answer_ip="10.9.8.7", ports=self.PORTS,
                                         certs=self.certs)
        self.assertEqual(self.fake.start(42), [])
        self.addCleanup(self.fake.stop)

    def events(self, kind, count=1, seconds=8):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            with self.lock:
                found = [e for _, e in self.got if e["kind"] == kind]
            if len(found) >= count:
                return found
            time.sleep(0.05)
        self.fail(f"no {kind} event")

    def test_dns(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(dns_query("dns.msftncsi.com"), ("127.0.0.1", 25353))
            self.assertEqual(socket.inet_ntoa(s.recv(512)[-4:]), "131.107.255.255")  # Windows' own check
            s.sendto(dns_query("update.bad-example.net"), ("127.0.0.1", 25353))
            self.assertEqual(socket.inet_ntoa(s.recv(512)[-4:]), "10.9.8.7")
        event = self.events("fake_dns", 2)[1]
        self.assertEqual((event["data"]["query"], event["data"]["answer"], event["pid"]),
                         ("update.bad-example.net", "10.9.8.7", None))

    def test_http_download_and_upload(self):
        program = urllib.request.urlopen("http://127.0.0.1:28080/files/tool.exe", timeout=5).read()
        self.assertTrue(program.startswith(b"MZ"))
        page = urllib.request.Request("http://127.0.0.1:28080/form", data=b"x" * 20000,
                                      headers={"Host": "files.example.net"})
        self.assertIn(b"OK", urllib.request.urlopen(page, timeout=5).read())
        download, upload = self.events("fake_http", 2)
        self.assertEqual((download["data"]["served"], download["data"]["served_sha256"]),
                         ("program", hashlib.sha256(program).hexdigest()))
        self.assertEqual((upload["data"]["method"], upload["data"]["host"], upload["data"]["body_size"]),
                         ("POST", "files.example.net", 20000))
        self.assertEqual(len(upload["data"]["body_excerpt"]), fakenet.EXCERPT)  # only the start is kept

    def test_https(self):
        if not self.has_openssl:
            self.skipTest("OpenSSL not found")
        context = ssl.create_default_context(cafile=str(self.certs.ca_crt))
        with socket.create_connection(("127.0.0.1", 28443), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname="c2.example.org") as tls:
                tls.sendall(b"GET /beacon HTTP/1.1\r\nHost: c2.example.org\r\n\r\n")
                self.assertTrue(tls.recv(64).startswith(b"HTTP/1.1 200"))
        with socket.create_connection(("127.0.0.1", 28443), timeout=5) as raw:
            with self.assertRaises(ssl.SSLError):  # a program with its own trusted list refuses
                ssl.create_default_context().wrap_socket(raw, server_hostname="own-list.example")
        tls_events = self.events("fake_tls", 2)
        self.assertEqual({(e["data"]["sni"], e["data"]["handshake"] == "accepted") for e in tls_events},
                         {("c2.example.org", True), ("own-list.example", False)})
        self.assertEqual(self.events("fake_http")[0]["data"]["path"], "/beacon")

    @mock.patch.dict(fakenet.OTHER_PORTS, {20025: fakenet.OTHER_PORTS[25]})  # a mail port, in the test
    def test_other_ports(self):
        with socket.create_connection(("127.0.0.1", 20025), timeout=5) as s:
            self.assertTrue(s.recv(64).startswith(b"220"))  # mail servers speak first
            s.sendall(b"HELO me\r\n")
        with socket.create_connection(("127.0.0.1", 24444), timeout=5) as s:
            s.sendall(b"beacon 1")
        events = self.events("fake_tcp", 2)
        self.assertEqual({(e["data"]["port"], e["data"]["excerpt"]) for e in events},
                         {(20025, "HELO me\r\n"), (24444, "beacon 1")})

    def test_record_limit_and_stop(self):
        with mock.patch.object(fakenet, "MAX_RECORDS", 2):
            for _ in range(4):
                self.fake.record("fake_tcp", port=1)
        kinds = [e["kind"] for _, e in self.got]
        self.assertEqual(kinds, ["fake_tcp", "fake_tcp", "sensor_status"])  # said once, then counted
        self.assertEqual(self.fake.stop(), {"recorded": 2, "dropped": 2})
        self.fake.record("fake_tcp", port=1)  # after the analysis: nothing
        self.assertEqual(len(self.got), 3)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", 28080), timeout=1)

    def test_bad_requests_do_not_stop_it(self):
        for junk in (b"\x00\xff" * 100, b"GET\r\n\r\n", b"POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n"):
            with socket.create_connection(("127.0.0.1", 28080), timeout=5) as s:
                s.sendall(junk)
                s.shutdown(socket.SHUT_WR)
                s.recv(100)
        self.assertTrue(urllib.request.urlopen("http://127.0.0.1:28080/", timeout=5).read())


if __name__ == "__main__":
    unittest.main()
