#!/usr/bin/env python3
"""The fake upstream for the netns test, run in the "wan" namespace. Standard library only.

  servers.py --cert CERT --key KEY

- DNS on 198.51.100.53:53 (UDP): the A records in ZONE; NXDOMAIN for other names; AAAA empty;
  no reply at all for slow.example, one after a second for late.example; each question is
  printed as "dns name=<name>"
- TLS on 198.51.100.10:443 ("good") and 198.51.100.20:443 ("elsewhere"): after the handshake the
  server sends "server <name> sni=<sni>", then echoes each line as "echo <line>"
- HTTP on the same two addresses, port 80: the body is "server <name> host=<Host>"; the
  connection stays open for more requests unless the request says "Connection: close"; each
  request is printed as "http host=<Host>"
- the same on two private addresses: 10.20.0.10 ("corp") and 10.21.0.10 ("away")
- a banner on 198.51.100.30:22 ("SSH-2.0-git") and 198.51.100.20:22 ("SSH-2.0-elsewhere"),
  10.20.0.30:22 and 10.20.0.10:22

The addresses of read.example and the others at 198.51.100.40 are served by terminate.py.

These shapes are what this test needs, not copies of real services.
"""

import argparse
import socket
import socketserver
import ssl
import struct
import threading

ZONE = {
    "allowed.example": "198.51.100.10",
    "b-only.example": "198.51.100.10",
    "later.example": "198.51.100.10",
    "late.example": "198.51.100.10",
    **{"n%d.late.example" % n: "198.51.100.10" for n in range(4)},
    "split.example": "198.51.100.10",
    "x.wild.example": "198.51.100.10",
    "y.wild.example": "198.51.100.10",
    "denied.example": "198.51.100.20",
    "git.example": "198.51.100.30",
    "private.example": "10.0.0.5",
    "linklocal.example": "169.254.169.254",
    "self.example": "198.51.100.1",
    "range.example": "203.0.113.10",
    "read.example": "198.51.100.40",
    "all.example": "198.51.100.40",
    "badcert.example": "198.51.100.40",
    "plain.example": "198.51.100.40",
    "forge.example": "198.51.100.40",
    "api.forge.example": "198.51.100.40",
    "x.logs.example": "198.51.100.40",
    "proxy.example": "10.77.0.2",
    "far-proxy.example": "10.20.0.50",
    "corp.example": "10.20.0.10",
    "corp-git.example": "10.20.0.30",
    "away.example": "10.21.0.10",
    "mix.example": ["10.21.0.10", "10.20.0.10", "198.51.100.10"],
    "own.example": "10.20.5.1",
    "lo.example": "127.0.0.1",
    "multi.example": "224.0.0.9",
    "zone.example": "10.100.2.2",
    "gateway.example": "10.100.1.1",
    "host.example": "192.168.127.254",
    "meta.example": "100.100.100.200",
    "near.example": "100.100.100.201",
}
# the first question gets the first answer, all later ones the second; for a second each
MOVING = {"moving.example": ["10.20.0.10", "10.21.0.10"]}
NAMES = {"198.51.100.10": "good", "198.51.100.20": "elsewhere", "198.51.100.30": "git",
         "10.20.0.10": "corp", "10.21.0.10": "away"}


class Threaded(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def dns_reply(q):
    i = 12
    labels = []
    while q[i] != 0:
        labels.append(q[i + 1:i + 1 + q[i]].decode().lower())
        i += 1 + q[i]
    qtype, _ = struct.unpack("!HH", q[i + 1:i + 5])
    question = q[12:i + 5]
    name = ".".join(labels)
    print("dns name=%s" % name, flush=True)
    ips, ttl = ZONE.get(name), 60
    if name in MOVING:
        ips, ttl = MOVING[name][0], 1
        if qtype == 1 and len(MOVING[name]) > 1:
            MOVING[name].pop(0)
    if ips is None:
        return q[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + question
    if qtype != 1:
        return q[:2] + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + question
    ips = [ips] if isinstance(ips, str) else ips
    rr = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip) for ip in ips)
    return q[:2] + struct.pack("!HHHHH", 0x8180, 1, len(ips), 0, 0) + question + rr


def dns_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("198.51.100.53", 53))
    while True:
        q, peer = s.recvfrom(4096)
        try:
            r = dns_reply(q)
            if b"\x04late\x07example" in q:
                threading.Timer(1, s.sendto, (r, peer)).start()
            elif b"\x04slow\x07example" not in q:
                s.sendto(r, peer)
        except Exception:  # noqa: BLE001 - a malformed query gets no answer
            pass


def tls_server(addr, ctx):
    name = NAMES[addr]

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                t = ctx.wrap_socket(self.request, server_side=True)
                sni = getattr(t, "sni", None) or "-"
                t.sendall(("server %s sni=%s\n" % (name, sni)).encode())
                f = t.makefile("rb")
                for line in f:
                    t.sendall(b"echo " + line)
            except (OSError, ssl.SSLError):
                pass

    Threaded((addr, 443), H).serve_forever()


def http_server(addr):
    name = NAMES[addr]

    class H(socketserver.StreamRequestHandler):
        def handle(self):
            while True:
                host, close, seen, first = "-", False, False, b""
                while True:
                    line = self.rfile.readline(4096)
                    if not line:
                        return
                    if line in (b"\r\n", b"\n"):
                        break
                    first, seen = first or line, True
                    k, _, v = line.partition(b":")
                    if k.strip().lower() == b"host":
                        host = v.strip().decode(errors="replace")
                    if k.strip().lower() == b"connection" and v.strip().lower() == b"close":
                        close = True
                if not seen:
                    continue
                print("http host=%s" % host, flush=True)
                if b"/407 " in first:
                    self.wfile.write(b'HTTP/1.1 407 no\r\nProxy-Authenticate: Basic realm="x"\r\nContent-Length: 0\r\n\r\n')
                    return
                body = ("server %s host=%s\n" % (name, host)).encode()
                self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                self.wfile.flush()
                if close:
                    return

    Threaded((addr, 80), H).serve_forever()


def banner(addr, text):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.sendall((text + "\r\n").encode())

    Threaded((addr, 22), H).serve_forever()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    a = ap.parse_args()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert, a.key)

    def remember(sock, sni, _ctx):
        sock.sni = sni

    ctx.sni_callback = remember
    jobs = [(dns_udp, ())]
    for addr in ("198.51.100.10", "198.51.100.20", "10.20.0.10", "10.21.0.10"):
        jobs += [(tls_server, (addr, ctx)), (http_server, (addr,))]
    jobs += [(banner, ("198.51.100.30", "SSH-2.0-git")), (banner, ("198.51.100.20", "SSH-2.0-elsewhere")),
             (banner, ("10.20.0.30", "SSH-2.0-corp")), (banner, ("10.20.0.10", "SSH-2.0-corp-web"))]
    ts = [threading.Thread(target=f, args=args, daemon=True) for f, args in jobs]
    for t in ts:
        t.start()
    print("servers up", flush=True)
    for t in ts:
        t.join()


if __name__ == "__main__":
    main()
