"""Fake internet for the VM: answers DNS, HTTP, HTTPS and a few other ports on the host-only address.

Nothing is forwarded anywhere. Every answer is made here, and every request becomes an event of the
running analysis, written by this PC: the VM can neither fake these events nor delete them.

    .venv\\Scripts\\python fakenet.py make-ca     (once; build-cd.ps1 does it)

The VM learns to use it from VirtualBox's DHCP server (gateway and DNS = 192.168.56.1, set by
finish-snapshot.ps1). Only the scan running at the time gets the events; between scans nothing listens.
"""

import hashlib
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import config
from agent_api import visible
from db import now

DNS_PORT, HTTP_PORT, HTTPS_PORT = 53, 80, 443
# Other TCP ports that malware often uses. Some protocols wait for the server to speak first.
OTHER_PORTS = {21: b"220 FTP server ready\r\n", 25: b"220 mail ESMTP ready\r\n", 110: b"+OK POP3 ready\r\n",
               143: b"* OK IMAP4 ready\r\n", 465: None, 587: b"220 mail ESMTP ready\r\n", 993: None, 995: None,
               1080: None, 1337: None, 4444: None, 5555: None, 6667: None, 8080: None, 8443: None,
               8888: None, 9001: None, 31337: None}

READ_LIMIT = 1_000_000   # bytes read from one connection; the rest is not read
HEAD_LIMIT = 16_384      # an HTTP request line and headers
EXCERPT = 2048           # bytes of a body kept as text in the event
TIMEOUT = 10             # seconds per connection
MAX_CONNECTIONS = 200    # at once; more are closed at once
MAX_RECORDS = 20_000     # events per analysis; more are counted, not stored
MAX_PARTS = 20           # multipart parts whose SHA-256 is kept

# Windows checks "is there internet?" with these; the right answers make the VM look online.
NCSI_DNS = {"dns.msftncsi.com": "131.107.255.255"}
NCSI_HTTP = {("www.msftconnecttest.com", "/connecttest.txt"): b"Microsoft Connect Test",
             ("www.msftncsi.com", "/ncsi.txt"): b"Microsoft NCSI"}
PROGRAM = re.compile(r"\.(exe|dll|scr|com|msi|bin)$", re.I)
SCRIPT = re.compile(r"\.(ps1|bat|cmd|vbs|hta)$", re.I)  # not .js: web pages load those all the time
HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)*[a-z0-9_-]{1,63}$")
PAGE = b"<!doctype html><html><head><title>OK</title></head><body>OK</body></html>"
SCRIPT_BODY = b"echo Harmless stand-in for a downloaded script, served by the sandbox\r\n"
PROGRAM_FILE = Path(__file__).parent / "fake_files" / "second_stage.exe"


def text(data):
    """Bytes from the VM as short, inert text for an event."""
    return visible(data[:EXCERPT].decode("utf-8", "replace"))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def program_bytes():
    try:
        return PROGRAM_FILE.read_bytes()
    except OSError:
        return b"MZ" + b"\0" * 62  # without the stand-in: an empty program header


# ---- DNS --------------------------------------------------------------------------------------

def parse_dns(packet):
    """(id, flags, name, qtype, end of question) of a one-question DNS query, or None."""
    if len(packet) < 12:
        return None
    ident, flags, questions = struct.unpack(">HHH", packet[:6])
    if flags & 0x8000 or questions != 1:
        return None
    labels, at = [], 12
    while True:
        if at >= len(packet):
            return None
        size = packet[at]
        at += 1
        if size == 0:
            break
        if size > 63 or at + size > len(packet):
            return None  # compression or a broken name: not in a question
        labels.append(packet[at:at + size].decode("ascii", "replace").lower())
        at += size
        if sum(len(label) + 1 for label in labels) > 255:
            return None
    if at + 4 > len(packet):
        return None
    qtype = struct.unpack(">H", packet[at:at + 2])[0]
    return ident, flags, ".".join(labels), qtype, at + 4


def dns_answer(packet, parsed, address):
    """The reply to a query: one A record for IPv4 questions, no record for the others."""
    ident, flags, name, qtype, end = parsed
    answers = b""
    if qtype == 1 and address:
        answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
    header = struct.pack(">HHHHHH", ident, 0x8180 | (flags & 0x0100), 1, 1 if answers else 0, 0, 0)
    return header + packet[12:end] + answers


# ---- TLS --------------------------------------------------------------------------------------

def parse_sni(hello):
    """The server name in a TLS ClientHello, or None."""
    try:
        if hello[0] != 0x16 or hello[5] != 0x01:
            return None
        at = 9 + 2 + 32  # record header, handshake header, version, random
        at += 1 + hello[at]  # session id
        at += 2 + struct.unpack(">H", hello[at:at + 2])[0]  # cipher suites
        at += 1 + hello[at]  # compression methods
        end = at + 2 + struct.unpack(">H", hello[at:at + 2])[0]
        at += 2
        while at + 4 <= end:
            kind, size = struct.unpack(">HH", hello[at:at + 4])
            at += 4
            if kind == 0:
                name_size = struct.unpack(">H", hello[at + 3:at + 5])[0]
                return hello[at + 5:at + 5 + name_size].decode("ascii", "replace").lower()
            at += size
    except (IndexError, struct.error):
        pass
    return None


def find_openssl():
    for candidate in (shutil.which("openssl"), r"C:\Program Files\Git\usr\bin\openssl.exe",
                      r"C:\Program Files\Git\mingw64\bin\openssl.exe", r"C:\msys64\ucrt64\bin\openssl.exe"):
        if candidate and Path(candidate).exists():
            return candidate
    return None


class Certificates:
    """Our own certificate authority, and a certificate per server name signed by it on demand.

    The VM trusts the authority (prepare-snapshot.ps1 installs ca.crt there), so Windows programs
    accept the certificates. The authority is trusted nowhere else.
    """

    def __init__(self, folder=config.DATA / "fakenet"):
        self.folder = Path(folder)
        self.ca_key, self.ca_crt = self.folder / "ca.key", self.folder / "ca.crt"
        self.leaf_key = self.folder / "leaf.key"
        self.openssl = find_openssl()
        self.contexts = {}
        self.lock = threading.Lock()

    def _run(self, *args):
        subprocess.run([self.openssl, *args], check=True, capture_output=True, timeout=30,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def make_ca(self):
        """Create the authority once. Returns the path of ca.crt, or None without OpenSSL."""
        if self.ca_crt.exists() and self.ca_key.exists() and self.leaf_key.exists():
            return self.ca_crt
        if not self.openssl:
            return None
        (self.folder / "certs").mkdir(parents=True, exist_ok=True)
        self._run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                  "-keyout", str(self.ca_key), "-out", str(self.ca_crt), "-days", "3650",
                  "-subj", "/CN=Sandbox fake internet CA",
                  "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        self._run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                  "-out", str(self.leaf_key))
        return self.ca_crt

    def context(self, name):
        """A server TLS context with a certificate for this name, or None if that is impossible."""
        name = name if name and HOSTNAME.match(name) else "fake.internet"
        with self.lock:
            if name in self.contexts:
                return self.contexts[name]
            if not self.make_ca() or len(self.contexts) >= 500:
                return None
            crt, csr = self.folder / "certs" / f"{name}.crt", self.folder / "certs" / f"{name}.csr"
            try:
                if not crt.exists():
                    self._run("req", "-new", "-key", str(self.leaf_key), "-subj", f"/CN={name}",
                              "-addext", f"subjectAltName=DNS:{name}", "-addext", "extendedKeyUsage=serverAuth",
                              "-out", str(csr))
                    self._run("x509", "-req", "-in", str(csr), "-CA", str(self.ca_crt), "-CAkey", str(self.ca_key),
                              "-set_serial", "0x" + secrets.token_hex(8), "-days", "397",
                              "-copy_extensions", "copyall", "-out", str(crt))
                    csr.unlink(missing_ok=True)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(crt), str(self.leaf_key))
            except (OSError, subprocess.SubprocessError, ssl.SSLError):
                return None
            self.contexts[name] = context
            return context


# ---- connections ------------------------------------------------------------------------------

class Connection:
    """Reads from one connection with the size and time limits."""

    def __init__(self, sock):
        self.sock, self.deadline, self.buffer, self.total = sock, time.monotonic() + TIMEOUT, b"", 0

    def _recv(self):
        left = self.deadline - time.monotonic()
        if left <= 0 or self.total >= READ_LIMIT:
            return b""
        self.sock.settimeout(left)
        try:
            data = self.sock.recv(min(65536, READ_LIMIT - self.total))
        except (socket.timeout, OSError, ssl.SSLError):
            return b""
        self.total += len(data)
        return data

    def until(self, marker, limit):
        while marker not in self.buffer and len(self.buffer) < limit:
            data = self._recv()
            if not data:
                break
            self.buffer += data
        head, found, self.buffer = self.buffer.partition(marker)
        return head if found else None

    def exactly(self, size):
        while len(self.buffer) < size:
            data = self._recv()
            if not data:
                break
            self.buffer += data
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data

    def rest(self, idle=None):
        """Whatever arrives until the client stops sending (idle seconds) or a limit is reached."""
        data, self.buffer = self.buffer, b""
        if idle:
            self.deadline = min(self.deadline, time.monotonic() + idle)
        while True:
            more = self._recv()
            if not more:
                return data
            data += more


def read_chunked(conn):
    body = b""
    while len(body) < READ_LIMIT:
        line = conn.until(b"\r\n", 64)
        if line is None:
            break
        try:
            size = int(line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            break
        if size == 0:
            break
        body += conn.exactly(min(size, READ_LIMIT - len(body)))
        conn.exactly(2)
    return body


def part_hashes(content_type, body):
    """SHA-256 of each part of a multipart body (a file sent with a form), comma-joined."""
    match = re.search(r"boundary=\"?([^\";]{1,200})", content_type or "", re.I)
    if not match:
        return None
    hashes = []
    for part in body.split(b"--" + match.group(1).encode("latin-1"))[1:MAX_PARTS + 1]:
        head, found, content = part.partition(b"\r\n\r\n")
        if found:
            hashes.append(sha256(content[:-2] if content.endswith(b"\r\n") else content))
    return ",".join(hashes) or None


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        fake = self.server.fake
        if not fake.slots.acquire(blocking=False):
            return
        try:
            self.serve(fake)
        except (OSError, ValueError, ssl.SSLError):
            pass
        finally:
            fake.slots.release()

    def peer(self):
        return {"src_ip": self.client_address[0], "src_port": self.client_address[1],
                "port": self.server.server_address[1]}


class HTTPHandler(Handler):
    def serve(self, fake, sock=None, tls=None):
        conn = Connection(sock or self.request)
        head = conn.until(b"\r\n\r\n", HEAD_LIMIT)
        if not head:
            data = conn.rest(idle=3)
            fake.record("fake_tcp", **self.peer(), size=len(data), sha256=sha256(data), excerpt=text(data),
                        note="not an HTTP request")
            return
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        method, target = (parts[0], parts[1]) if len(parts) >= 2 else ("?", "")
        headers = {}
        for line in lines[1:101]:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
        if "chunked" in headers.get("transfer-encoding", "").lower():
            body = read_chunked(conn)
        else:
            try:
                length = max(0, int(headers.get("content-length", "0")))
            except ValueError:
                length = 0
            body = conn.exactly(min(length, READ_LIMIT))
        host = headers.get("host", "").split(":")[0].lower()
        path = target.split("?")[0]
        if (host, path) in NCSI_HTTP:
            served, reply, kind = "connectivity check", NCSI_HTTP[(host, path)], "text/plain"
        elif PROGRAM.search(path):
            served, reply, kind = "program", program_bytes(), "application/octet-stream"
        elif SCRIPT.search(path):
            served, reply, kind = "script", SCRIPT_BODY, "text/plain"
        else:
            served, reply, kind = "page", PAGE, "text/html"
        response = (f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {len(reply)}\r\n"
                    "Connection: close\r\n\r\n").encode() + (b"" if method.upper() == "HEAD" else reply)
        try:
            conn.sock.sendall(response)
        except OSError:
            pass
        fake.record("fake_http", **self.peer(), scheme="https" if tls else "http", sni=tls,
                    method=visible(method[:16]), host=visible(host[:255]), path=visible(target[:2048]),
                    user_agent=visible(headers.get("user-agent", "")[:512]) or None,
                    content_type=visible(headers.get("content-type", "")[:200]) or None,
                    body_size=len(body), body_sha256=sha256(body) if body else None,
                    part_sha256=part_hashes(headers.get("content-type"), body),
                    body_excerpt=text(body) if body else None, served=served, served_sha256=sha256(reply))


class HTTPSHandler(HTTPHandler):
    def serve(self, fake, sock=None, tls=None):
        sock = self.request
        sock.settimeout(TIMEOUT)
        hello, deadline = b"", time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:  # look at the hello without taking it from the socket
            hello = sock.recv(16384, socket.MSG_PEEK)
            if not hello or len(hello) >= 5 and len(hello) >= 5 + struct.unpack(">H", hello[3:5])[0]:
                break
            time.sleep(0.05)
        name = parse_sni(hello)
        context = fake.certs.context(name)
        result = "no certificate could be made"
        if context:
            try:
                tls_sock = context.wrap_socket(sock, server_side=True)
                result = "accepted"
            except (ssl.SSLError, OSError) as error:
                result = f"refused by the program: {getattr(error, 'reason', None) or type(error).__name__}"
        fake.record("fake_tls", **self.peer(), sni=visible(name or "")[:255] or None, handshake=result)
        if result == "accepted":
            try:
                HTTPHandler.serve(self, fake, tls_sock, tls=name or "")
            finally:
                tls_sock.close()


class OtherHandler(Handler):
    def serve(self, fake):
        port = self.server.server_address[1]
        if OTHER_PORTS.get(port):
            self.request.sendall(OTHER_PORTS[port])
        data = Connection(self.request).rest(idle=5)
        fake.record("fake_tcp", **self.peer(), size=len(data), sha256=sha256(data) if data else None,
                    excerpt=text(data) if data else None)


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        fake = self.server.fake
        packet, sock = self.request
        parsed = parse_dns(packet)
        if not parsed:
            return
        name, qtype = parsed[2], parsed[3]
        address = NCSI_DNS.get(name, fake.answer_ip) if qtype == 1 else None
        try:
            sock.sendto(dns_answer(packet, parsed, address), self.client_address)
        except OSError:
            pass
        fake.record("fake_dns", src_ip=self.client_address[0], src_port=self.client_address[1],
                    query=visible(name)[:255], type={1: "A", 28: "AAAA", 12: "PTR", 16: "TXT", 15: "MX"}.get(qtype, str(qtype)),
                    answer=address)


class TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    # On Windows, reuse would let another program take the port too. On Linux it does not, and without it
    # the port stays blocked for a minute after each scan.
    allow_reuse_address = sys.platform != "win32"


class UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True
    allow_reuse_address = False


class FakeInternet:
    """Starts the fake services for one analysis and stops them after it."""

    def __init__(self, store, host=config.AGENT_API_HOST, answer_ip=None, ports=None, certs=None):
        self.store = store  # store(analysis_id, events): saves them like events from the agent
        self.host = host
        self.answer_ip = answer_ip or host
        self.ports = ports or {"dns": DNS_PORT, "http": HTTP_PORT, "https": HTTPS_PORT, "other": list(OTHER_PORTS)}
        self.certs = certs or Certificates()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.lock = threading.Lock()
        self.servers = []
        self.analysis_id, self.records, self.dropped = None, 0, 0

    def start(self, analysis_id):
        """Listen for this analysis. Returns sentences about the ports that could not be used."""
        self.stop()
        with self.lock:
            self.analysis_id, self.records, self.dropped = analysis_id, 0, 0
        wanted = [(UDPServer, self.ports["dns"], DNSHandler), (TCPServer, self.ports["http"], HTTPHandler),
                  (TCPServer, self.ports["https"], HTTPSHandler)]
        wanted += [(TCPServer, port, OtherHandler) for port in self.ports["other"]]
        problems = []
        for server_class, port, handler in wanted:
            try:
                server = server_class((self.host, port), handler)
            except OSError as error:
                problems.append(f"port {port}: {error.strerror or error}")
                continue
            server.fake = self
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
            self.servers.append(server)
        return problems

    def stop(self):
        """Stop listening. Returns how many requests were recorded and dropped."""
        servers, self.servers = self.servers, []
        for server in servers:
            server.shutdown()
            server.server_close()
        with self.lock:
            counts = {"recorded": self.records, "dropped": self.dropped}
            self.analysis_id = None
        return counts

    def record(self, kind, **data):
        with self.lock:
            analysis_id = self.analysis_id
            if analysis_id is None:
                return
            if self.records >= MAX_RECORDS:
                self.dropped += 1
                if self.dropped > 1:
                    return
                kind, data = "sensor_status", {"what": "fake_internet_limit"}
            else:
                self.records += 1
        event = {"kind": kind, "ts": now(), "pid": None, "ppid": None, "image": None,
                 "data": {k: v for k, v in data.items() if v is not None}}
        try:
            self.store(analysis_id, [event])
        except Exception as error:  # a broken store must not stop the service
            print(f"Fake internet: could not store an event: {error}", file=sys.stderr)


if __name__ == "__main__":
    if sys.argv[1:] == ["make-ca"]:
        path = Certificates().make_ca()
        if not path:
            sys.exit("OpenSSL was not found (it comes with Git for Windows): HTTPS will only show server names.")
        print(path)
    else:
        sys.exit(__doc__)
