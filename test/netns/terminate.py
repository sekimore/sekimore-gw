#!/usr/bin/env python3
"""The rows of names with a handler (`domain_handlers`): their TLS is terminated and each request
is judged. The clients are the real git and curl, in the zones; the server is git's own
http-backend behind the web server below, in the namespace "wan". Run by run.sh after
approvals.py. Standard library only.

  terminate.py OUT_DIR GW_LOG
  terminate.py --serve DIR          the server, on 198.51.100.40:443
"""

import hashlib
import http.server
import json
import os
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

SERVER = "198.51.100.40"
BIG = 40 << 20


# --- the server
class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, *a):
        pass

    def pieces(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            while True:
                n = int(self.rfile.readline(), 16)
                if n == 0:
                    self.trailers = [t.decode().strip() for t in iter(self.rfile.readline, b"\r\n")]
                    return
                yield self.rfile.read(n)
                self.rfile.readline()
        left = int(self.headers.get("Content-Length") or 0)
        while left:
            b = self.rfile.read(min(left, 65536))
            if not b:
                return
            left -= len(b)
            yield b

    def answer(self, code, body, *headers):
        self.send_response(code)
        for k, v in headers + (("Content-Length", str(len(body))),):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do(self):
        path, _, query = self.path.partition("?")
        with open(self.server.dir + "/requests", "a") as f:
            f.write(json.dumps([self.command, self.path, self.headers.items()]) + "\n")
        if path.startswith("/git/"):
            return self.git(path[4:], query)
        if path == "/big":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for _ in range(BIG >> 16):
                self.wfile.write(b"10000\r\n" + b"x" * 65536 + b"\r\n")
            return self.wfile.write(b"0\r\n\r\n")
        if path == "/hop":
            return self.answer(200, b"x", ("Connection", "X-Hop"), ("X-Hop", "1"), ("Keep-Alive", "timeout=1"), ("X-End", "1"))
        if path == "/switch":
            self.send_response(101)
            self.send_header("Upgrade", "x")
            return self.end_headers()
        if path == "/redirect":
            return self.answer(302, b"", ("Location", "https://denied.example/x"))
        h, n = hashlib.sha256(), 0
        for b in self.pieces():
            h.update(b)
            n += len(b)
        self.answer(200, json.dumps({"method": self.command, "path": self.path, "bytes": n, "sha256": h.hexdigest(),
                                     "headers": dict(self.headers.items()), "trailers": getattr(self, "trailers", [])}).encode())

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do

    def git(self, path, query):
        env = {**os.environ, "GIT_PROJECT_ROOT": self.server.dir + "/repos", "GIT_HTTP_EXPORT_ALL": "1",
               "PATH_INFO": path, "QUERY_STRING": query, "REQUEST_METHOD": self.command, "REMOTE_USER": "x",
               "REMOTE_ADDR": "x", "CONTENT_TYPE": self.headers.get("Content-Type", ""),
               "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
               "GIT_PROTOCOL": self.headers.get("Git-Protocol", "")}
        if self.headers.get("Content-Length"):
            env["CONTENT_LENGTH"] = self.headers["Content-Length"]
        p = subprocess.Popen(["git", "http-backend"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def feed():
            try:
                for b in self.pieces():
                    p.stdin.write(b)
                p.stdin.close()
            except OSError:
                pass
        t = threading.Thread(target=feed)
        t.start()
        code, headers = 200, []
        for line in iter(p.stdout.readline, b"\r\n"):
            k, _, v = line.decode().strip().partition(": ")
            if k == "Status":
                code = int(v.split()[0])
            else:
                headers.append((k, v))
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for b in iter(lambda: p.stdout.read1(65536), b""):
            self.wfile.write(b"%x\r\n" % len(b) + b + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")
        t.join()
        p.wait()


def serve(d):
    good, bad = (ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) for _ in range(2))
    good.load_cert_chain(d + "/server.pem", d + "/server.key")
    bad.load_cert_chain(d + "/bad.pem", d + "/bad.key")

    def by_name(s, sni, _):
        if sni == "badcert.example":
            s.context = bad
    good.sni_callback = by_name

    class Server(http.server.ThreadingHTTPServer):
        dir = d

        def server_bind(self):  # without asking DNS what this host is called
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address

        def get_request(self):
            s, a = self.socket.accept()
            return good.wrap_socket(s, server_side=True, do_handshake_on_connect=False), a

        def handle_error(self, *a):
            pass
    s = Server((SERVER, 443), Web)
    print("up", flush=True)
    s.serve_forever()


if sys.argv[1] == "--serve":
    serve(sys.argv[2])

from harness import *  # noqa: E402 - reads the arguments of the other form

D = tempfile.mkdtemp()
os.chmod(D, 0o755)
os.mkdir(D + "/none")


def sh(*a, **kw):
    kw.setdefault("timeout", 60)
    return subprocess.run(a, capture_output=True, text=True, **kw)


def zone(z, *a, ca=None, **env):
    """In a zone, trusting nothing but the CA of `ca`'s tenant."""
    f = "%s/ca-%s.pem" % (D, ca or z)
    return sh("ip", "netns", "exec", "zone-" + z, *a, env={
        "PATH": os.environ["PATH"], "HOME": D, "GIT_SSL_CAINFO": f, "GIT_SSL_CAPATH": D + "/none", "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t.example", "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@t.example", **env})


def curl(z, *a, ca=None):
    """The status and the body; the status is 000 when there was no response."""
    p = zone(z, "curl", "-sS", "--max-time", "30", "--cacert", "%s/ca-%s.pem" % (D, ca or z), "--capath", D + "/none", "-w", "\n%{http_code}", *a, ca=ca)
    body, _, code = p.stdout.rpartition("\n")
    return code, body or p.stderr.strip()


def server_saw():
    try:
        return [json.loads(line) for line in open(D + "/requests")]
    except FileNotFoundError:
        return []


def tenant(z, names, handlers):
    w = wire(z)
    return ("  - {name: %s, mac: '%s', address: %s, peer: {mac: '%s', address: %s}, allow_domains: [%s], domain_handlers: {%s}}\n" % (
        z, w["mac"], w["address"], w["peer"]["mac"], w["peer"]["address"], ", ".join(names),
        ", ".join("%s: {handler: %s}" % h for h in handlers.items())))


NAMES = ["allowed.example", "read.example", "all.example", "badcert.example", "plain.example"]
HANDLERS = {"read.example": "read-only", "all.example": "forward", "badcert.example": "forward"}


def rules_file(a=HANDLERS, deny=""):
    config("standalone", deny + "tenants:\n" + tenant("a", NAMES, a) + tenant("b", NAMES, HANDLERS))


def reload():
    was = api("GET", "/v1/status")[1]["last_reload"]
    time.sleep(1.1)  # its time is in seconds
    gw.send_signal(signal.SIGHUP)
    for _ in range(100):
        if api("GET", "/v1/status")[1]["last_reload"] != was:
            return
        time.sleep(0.05)


def raw_tls(z, data, name="read.example"):
    """Sends bytes over TLS as they are; the status lines that came back."""
    code = ("import re,socket,ssl,sys\n"
            "c=ssl.create_default_context(cafile=sys.argv[1])\n"
            "s=c.wrap_socket(socket.create_connection((sys.argv[2],443),5),server_hostname=sys.argv[2])\n"
            "s.settimeout(2); s.sendall(sys.stdin.buffer.read()); b=b''\n"
            "try:\n"
            "  while True:\n"
            "    r=s.recv(65536)\n"
            "    if not r: break\n"
            "    b+=r\n"
            "except OSError: pass\n"
            "print(','.join(re.findall('HTTP/1.1 ([0-9]+) ', b.decode())))\n")
    p = sh("ip", "netns", "exec", "zone-" + z, "python3", "-c", code, "%s/ca-%s.pem" % (D, z), name, input=data)
    return p.stdout.strip() or p.stderr.strip()[-200:]


# --- certificates of the server: one of a CA the gateway's host trusts, and one of nobody's
key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
for ca in ("root", "nobody"):
    sh("openssl", "req", "-x509", *key, "-subj", "/CN=test " + ca, "-addext", "keyUsage=critical,keyCertSign", "-keyout", "%s/%s.key" % (D, ca), "-out", "%s/%s.pem" % (D, ca), check=True)
san = "subjectAltName=" + ",".join("DNS:" + n for n in NAMES)
for ca, cert in (("root", "server"), ("nobody", "bad")):
    sh("openssl", "req", "-x509", *key, "-subj", "/CN=server", "-addext", san, "-addext", "basicConstraints=critical,CA:FALSE",
       "-CA", "%s/%s.pem" % (D, ca), "-CAkey", "%s/%s.key" % (D, ca), "-keyout", "%s/%s.key" % (D, cert), "-out", "%s/%s.pem" % (D, cert), check=True)
shutil.copy(D + "/root.pem", "/usr/local/share/ca-certificates/netns-test.crt")
sh("update-ca-certificates", check=True)
for z in "ab":
    os.makedirs("/etc/netns/zone-" + z, exist_ok=True)
    open("/etc/netns/zone-%s/resolv.conf" % z, "w").write("nameserver %s\n" % GW[z])

# --- a repository with a file that does not compress
work, repo = D + "/work", D + "/repos/o/r.git"
G = ["git", "-c", "user.name=t", "-c", "user.email=t@t.example", "-c", "init.defaultBranch=main"]
sh(*G, "init", "-q", "--bare", repo, check=True)
sh("git", "-C", repo, "config", "http.receivepack", "true", check=True)
sh(*G, "init", "-q", work, check=True)
open(work + "/first", "wb").write(os.urandom(BIG))
sh("git", "-C", work, "add", ".", check=True)
sh(*G, "-C", work, "commit", "-qm", "one", check=True)
sh("git", "-C", work, "push", "-q", repo, "HEAD:main", check=True)

web = subprocess.Popen(["ip", "netns", "exec", "wan", "python3", os.path.abspath(__file__), "--serve", D], stdout=subprocess.PIPE)
web.stdout.readline()
rules_file()
gw = start()
for _ in range(100):
    if all(dns(z, "read.example").startswith("ok rcode=0") for z in "ab"):
        break
    time.sleep(0.05)
for z in "ab":
    open("%s/ca-%s.pem" % (D, z), "w").write(sh("sekimore-gw", "ca", z).stdout)

# --- tls.ca
c = Checks("tls.ca")
pem = {z: open("%s/ca-%s.pem" % (D, z)).read() for z in "ab"}
c("one certificate, no key", [(p.count("-----BEGIN CERTIFICATE-----"), p.count("-----BEGIN")) for p in pem.values()], [(1, 1)] * 2)
c("each its own", pem["a"] != pem["b"], True)
c("the same when asked again", sh("sekimore-gw", "ca", "a").stdout, pem["a"])
c("a name with a handler", curl("a", "https://read.example/x")[0], "200")
code, said = curl("a", "https://read.example/x", ca="b")
c("the CA of another tenant", (code, "certificate" in said), ("000", True))
# Python checks certificates to the letter of RFC 5280 (VERIFY_X509_STRICT)
c("a strict client", raw_tls("a", "GET / HTTP/1.1\r\nHost: read.example\r\nConnection: close\r\n\r\n"), "200")
code, said = curl("a", "https://plain.example/x")
c("a name without one: not the gateway's certificate", (code, "certificate" in said), ("000", True))
shutil.copy(D + "/root.pem", D + "/ca-root.pem")
c("but the real server's", curl("a", "https://plain.example/x", ca="root")[0], "200")
p = sh("sekimore-gw", "ca", "nobody")
c("no such tenant", (p.returncode, p.stdout, p.stderr.count("\n")), (1, "", 1))
c("the row says which", tenants()["a"]["domain_handlers"], HANDLERS)
c.done("`sekimore-gw ca` gives each tenant its own certificate and no key; it is good for the names with a handler, not for another tenant's; a name without a handler shows the real server's certificate")

# --- tls.git: git itself, with a repository of 40 MiB
c = Checks("tls.git")


def peak():
    return next(int(line.split()[1]) >> 10 for line in open("/proc/%d/status" % gw.pid) if line.startswith("VmHWM"))


m0 = peak()
p = zone("a", "git", "clone", "-q", "https://read.example/git/o/r.git", D + "/c1")
c("clone", (p.returncode, p.stderr), (0, ""))
c("what was cloned", sh("git", "-C", D + "/c1", "rev-parse", "HEAD").stdout, sh("git", "-C", work, "rev-parse", "HEAD").stdout)
zone("a", "git", "-C", D + "/c1", "commit", "-q", "--allow-empty", "-m", "two")
p = zone("a", "git", "-C", D + "/c1", "push", "origin", "HEAD:main")
c("push where only reading is permitted", (p.returncode != 0, "403" in p.stderr), (True, True))
p = zone("a", "git", "clone", "-q", "https://all.example/git/o/r.git", D + "/c2")
c("clone, forward", (p.returncode, p.stderr), (0, ""))
open(D + "/c2/second", "wb").write(os.urandom(BIG))
zone("a", "git", "-C", D + "/c2", "add", ".")
zone("a", "git", "-C", D + "/c2", "commit", "-qm", "two")
p = zone("a", "git", "-C", D + "/c2", "push", "-q", "origin", "HEAD:main")
c("push", (p.returncode, p.stderr), (0, ""))
c("what was pushed", sh("git", "-C", repo, "rev-parse", "main").stdout, sh("git", "-C", D + "/c2", "rev-parse", "HEAD").stdout)
sent = [dict((k.lower(), v) for k, v in r[2]) for r in server_saw() if r[1].endswith("/git-receive-pack") and r[0] == "POST"]
c("the pack went chunked", any(h.get("transfer-encoding") == "chunked" for h in sent), True)
c("nothing to push with reached the server from read.example", [h["host"] for h in sent if h["host"] != "all.example"], [])
m1 = peak()
c("memory (MiB)", m1 - m0, lambda n: n < 20)
c.done("clone and push of a pack of 40 MiB each, git's own client and server; the push to a read-only name: refused with 403; the service's peak memory grew from %d to %d MiB" % (m0, m1))

OVERRIDES = ["X-HTTP-Method", "X-HTTP-Method-Override", "X-Method-Override", "X-Original-URL", "X-Rewrite-URL"]
TRAILERS = ("import socket,ssl,sys\n"
            "c=ssl.create_default_context(cafile=sys.argv[1])\n"
            "s=c.wrap_socket(socket.create_connection(('all.example',443),5),server_hostname='all.example')\n"
            "s.sendall(b'POST /api HTTP/1.1\\r\\nHost: all.example\\r\\nConnection: close\\r\\nTrailer: Authorization\\r\\n'\n"
            "  b'Transfer-Encoding: chunked\\r\\n\\r\\n3\\r\\nabc\\r\\n0\\r\\nAuthorization: Bearer x\\r\\n\\r\\n')\n"
            "b=b''.join(iter(lambda: s.recv(65536), b''))\n"
            "print(b.split(b'\\r\\n\\r\\n',1)[1].decode())\n")

# --- tls.api: what API clients send
c = Checks("tls.api")
body = os.urandom(3 << 20)
open(D + "/body", "wb").write(body)
want = (len(body), hashlib.sha256(body).hexdigest())


def got(r):
    try:
        v = json.loads(r[1])
        return v["bytes"], v["sha256"]
    except (ValueError, KeyError):
        return r


c("POST with a length", got(curl("a", "-H", "Expect:", "--data-binary", "@%s/body" % D, "https://all.example/api")), want)
c("POST, chunked", got(curl("a", "-H", "Expect:", "-H", "Transfer-Encoding: chunked", "--data-binary", "@%s/body" % D, "https://all.example/api")), want)
t = time.time()
c("Expect: 100-continue", got(curl("a", "-H", "Expect: 100-continue", "--expect100-timeout", "20", "--data-binary", "@%s/body" % D, "https://all.example/api")), want)
c("did not wait for it to time out", time.time() - t, lambda s: s < 10)
for m in ("GET", "DELETE"):
    for how in ([], ["-H", "Transfer-Encoding: chunked"]):
        r = curl("a", "-X", m, "-H", "Expect:", *how, "--data-binary", "@%s/body" % D, "https://all.example/api")
        c("%s with a body %s" % (m, how), got(r), want)
c("HEAD with a body, chunked", raw_tls("a", "HEAD /headbody HTTP/1.1\r\nHost: all.example\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n", "all.example"), "200")
c("HEAD: its body went on", [k.lower() for k, _ in server_saw()[-1][2] if k.lower() == "transfer-encoding"], ["transfer-encoding"])
code, said = curl("a", "-i", "https://read.example/hop")
said = said.lower()
c("headers of the server's connection stay behind", (code, "x-end: 1" in said, [h for h in ("x-hop", "keep-alive") if h in said]), ("200", True, []))
code, said = curl("a", "https://read.example/switch")
c("a change of the protocol", (code, "changed the protocol" in said), ("502", True))
r = zone("a", "python3", "-c", TRAILERS, D + "/ca-a.pem")
c("trailers are dropped", (json.loads(r.stdout or "{}").get("bytes"), json.loads(r.stdout or "{}").get("trailers")), (3, []))
r = curl("a", *[x for h in OVERRIDES for x in ("-H", h + ": DELETE")], "https://read.example/api")
c("nothing that changes the method or the path", [h for h in OVERRIDES if h.lower() in r[1].lower()], [])
c("a query without a path", raw_tls("a", "GET https://all.example?x=1 HTTP/1.1\r\nHost: all.example\r\nConnection: close\r\n\r\n", "all.example"), "200")
c("HEAD", curl("a", "-I", "https://read.example/api?x=1")[0], "200")
c("HTTP/1.0", curl("a", "-0", "https://read.example/api")[0], "200")
r = zone("a", "curl", "--cacert", D + "/ca-a.pem", "-sS", "-o", "/dev/null", "-w", "%{size_download} %{http_code} %{num_connects} ", "https://read.example/big", "-o", "/dev/null", "https://read.example/api")
c("40 MiB down, and a second request on the connection", r.stdout.split()[:3] + r.stdout.split()[4:], [str(BIG), "200", "1", "200", "0"])
r = curl("a", "-H", "X-Mine: 1", "-H", "Connection: x-hop", "-H", "X-Hop: 1", "-H", "Proxy-Authorization: x", "https://read.example/api?a=b%2Fc")
h = {k.lower(): v for k, v in json.loads(r[1])["headers"].items()} if r[0] == "200" else {}
c("headers and query as sent, less those of the connection", (h.get("x-mine"), [k for k in h if k in ("x-hop", "connection", "proxy-authorization", "transfer-encoding", "content-length")], json.loads(r[1])["path"]), ("1", [], "/api?a=b%2Fc"))
n = len(server_saw())
for m in ("POST", "PUT", "PATCH", "DELETE"):
    r = curl("a", "-X", m, "-H", "Expect:", "--data-binary", "@%s/body" % D, "https://read.example/api")
    c(m + " where only reading is permitted", (r[0], "only reading is permitted" in r[1]), ("403", True))
r = curl("a", "--expect100-timeout", "20", "-H", "Expect: 100-continue", "--data-binary", "@%s/body" % D, "https://read.example/api")
c("refused before the body is sent", r[0], "403")
# a client that reads only when it has sent everything: closing at once would reset its connection
c("a refusal is read after 20 MiB", raw_tls("a", "POST /api HTTP/1.1\r\nHost: read.example\r\nContent-Length: %d\r\n\r\n%s" % (20 << 20, "x" * (20 << 20))), "403")
c("a client that waits is not told to go on", raw_tls("a", "POST /api HTTP/1.1\r\nHost: read.example\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\n"), "403")
c("none of them reached the server", len(server_saw()), n)
r = zone("a", "curl", "--cacert", D + "/ca-a.pem", "-sS", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", "https://read.example/redirect")
c("a redirect is the client's to follow", r.stdout, "302 https://denied.example/x")
c.done("bodies of 3 MiB with a length, chunked and after 100-continue arrive whole; a response of 40 MiB; writing to a read-only name gets 403 with a reason, also with the body half sent, and the server sees nothing of it")

# --- tls.strict: requests that two readers could take for different ones
c = Checks("tls.strict")
n = len(server_saw())
ok = "GET /x HTTP/1.1\r\nHost: read.example\r\n"
for what, data, want in (
        ("another Host", "GET /x HTTP/1.1\r\nHost: all.example\r\n\r\n", "421"),
        ("another host in the URI", "GET https://all.example/x HTTP/1.1\r\nHost: read.example\r\n\r\n", "421"),
        ("two Hosts", ok + "Host: all.example\r\n\r\n", "400"),
        ("no Host", "GET /x HTTP/1.1\r\n\r\n", "400"),
        ("..", "GET /a/../x HTTP/1.1\r\nHost: read.example\r\n\r\n", "400"),
        ("encoded ..", "GET /a/%2e%2e/x HTTP/1.1\r\nHost: read.example\r\n\r\n", "400"),
        ("encoded /", "GET /a%2fx HTTP/1.1\r\nHost: read.example\r\n\r\n", "400"),
        ("empty segment", "GET //x HTTP/1.1\r\nHost: read.example\r\n\r\n", "400"),
        ("..;", "GET /a/..;/x HTTP/1.1\r\nHost: read.example\r\n\r\n", "400"),
        ("gzip, chunked", ok + "Transfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", "400"),
        ("CONNECT", "CONNECT read.example:443 HTTP/1.1\r\nHost: read.example\r\n\r\n", "400"),
        ("a bare LF in a header", ok + "X: a\nb\r\n\r\n", lambda s: s in ("400", "")),
        ("a folded header", ok + "X: a\r\n b\r\n\r\n", lambda s: s in ("400", "")),
        ("two lengths", ok + "Content-Length: 1\r\nContent-Length: 2\r\n\r\nab", lambda s: s in ("400", ""))):
    c(what, raw_tls("a", data), want)
c("none of them reached the server", [r[:2] for r in server_saw()[n:]], [])
# a second request hidden in the body of the first, for a reader that goes by the length
hidden = "GET /hidden HTTP/1.1\r\nHost: read.example\r\n\r\n"
raw_tls("a", ok.replace("GET", "OPTIONS") + "Content-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(hidden), len(hidden), hidden))
seen = server_saw()[n:]
c("a length and chunked: one request at most", [r[1] for r in seen], lambda p: p in ([], ["/x"]))
c("with one framing", [sum(k.lower() in ("content-length", "transfer-encoding") for k, _ in r[2]) for r in seen], lambda x: x in ([], [1]))
c("port 80", probe("a", "http", GOOD, "80", "--host", "read.example"), lambda s: s.startswith("fail"))
c("port 80: not even tried", "read.example has a handler: only over TLS" in open(LOG).read(), True)
c.done("a Host, a second Host or a URI for another name, dot segments and slashes in any spelling, CONNECT, broken headers: refused, and the server saw none; a length with chunked goes on as one request with one framing; no plain HTTP to such a name")

# --- tls.upstream: the real server's certificate
c = Checks("tls.upstream")
n = len(server_saw())
r = curl("a", "-d", "x", "https://badcert.example/x")
c("a certificate nobody vouches for", (r[0], "certificate" in r[1]), ("502", True))
c("nothing was sent there", len(server_saw()), n)
c.done("a server whose certificate does not check out gets nothing; the client: %s %s" % (r[0], r[1].strip()))

# --- tls.rules: a change of the handler is a change of the rules
c = Checks("tls.rules")
SLOW = ("import socket,ssl,sys,os,time\n"
        "c=ssl.create_default_context(cafile=sys.argv[1])\n"
        "s=c.wrap_socket(socket.create_connection((sys.argv[2],443),5),server_hostname=sys.argv[2])\n"
        "print('open',flush=True); s.settimeout(8)\n"
        "try: print('closed' if s.recv(1)==b'' else 'data')\n"
        "except socket.timeout: print('still open')\n"
        "except OSError: print('closed')\n")


def idle(name, ca):
    p = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c", SLOW, "%s/ca-%s.pem" % (D, ca), name], stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    return p


kept, changed, added = idle("read.example", "a"), idle("all.example", "a"), idle("plain.example", "root")
rules_file({"read.example": "read-only", "all.example": "read-only", "badcert.example": "forward", "plain.example": "read-only"})
reload()
c("the connection of a name whose handler changed", changed.communicate()[0].strip(), "closed")
c("one that passed through before", added.communicate()[0].strip(), "closed")
c("one that is as before", kept.communicate()[0].strip(), "still open")
c("the new handler", curl("a", "-d", "x", "https://all.example/x")[0], "403")
c("the CA is the same", sh("sekimore-gw", "ca", "a").stdout, pem["a"])
c("the other tenant", curl("b", "-d", "x", "https://all.example/x")[0], "200")
# a download under way when the server's address is refused from then on
p = subprocess.Popen(["ip", "netns", "exec", "zone-a", "curl", "-sS", "--limit-rate", "1M", "-o", "/dev/null", "-w", "%{size_download}",
                      "--cacert", D + "/ca-a.pem", "https://read.example/big"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
time.sleep(1)
rules_file(deny="deny: [%s]\n" % SERVER)
reload()
t = time.time()
size = int(p.communicate(timeout=60)[0])
c("a download from an address that is refused now", (p.returncode != 0, 0 < size < BIG), (True, True))
c("ended at once", time.time() - t, lambda s: s < 10)
c.done("a changed or added handler closes the open connections of that name at once and judges the next ones; the others stay, and so does the CA; a transfer from an address that is refused from now on ends")

# --- tls.records
c = Checks("tls.records")
want = {"git-fetch", "read", "forward"}
for _ in range(50):
    v = api("GET", "/v1/records/tenant/a/conn?limit=1000")[1]["records"]
    req = [r for r in v if r["event"] == "request"]
    if want <= {r.get("operation") for r in req} and any(r["event"] == "request failed" and "certificate" in r["reason"] for r in v):
        break
    time.sleep(0.1)
c("operations", {r.get("operation") for r in req}, want)
c("where to", {r["to"] for r in req}, {SERVER + ":443"})
c("refused", {r["reason"] for r in v if r["event"] == "request refused"}, lambda s: any("only reading" in x for x in s) and any("git push" in x for x in s))
c("failed", [r["reason"] for r in v if r["event"] == "request failed"], lambda s: any("certificate" in x for x in s))
c("the handler", {(r["name"], r["handler"]) for r in req} >= {("read.example", "read-only"), ("all.example", "forward")}, True)
c("a client without the CA", [r["reason"] for r in v if r["event"] == "fail"], lambda s: any(x.startswith("TLS with the client") for x in s))
c("the bytes of the push", max(r["up"] or 0 for r in v if r["event"] == "end"), lambda n: n > BIG)
everything = json.dumps(v) + open(LOG).read()
c("no path or query", [w for w in ("/git/", "o/r.git", "/api", "a=b", "X-Mine") if w in everything], [])
c.done("each request with its operation or why not, never its path or query, in the records and in the log")

# --- tls.flood: many refused requests on one connection
c = Checks("tls.flood")


def lines():
    return [x for x in open(LOG) if x.startswith("request tenant=a ")]


rules_file()
reload()
time.sleep(5.5)  # the budget is full again
n, seen = len(lines()), len(open(LOG).readlines())
many = 3000
c("all answered", raw_tls("a", "POST /x HTTP/1.1\r\nHost: read.example\r\n\r\n" * many).count("403"), many)
grown = len(lines()) - n
c("lines in the log", grown, lambda x: 90 <= x <= 250)
curl("a", "https://read.example/after")
c("a permitted one has its line meanwhile", "allow operation=read" in lines()[-1], True)
time.sleep(3)
c("how many had none is said when it is over", "refused lines suppressed: %d\n" % (many - grown) in open(LOG).readlines()[seen:], True)
c.done("%d refused requests on one connection: %d lines in the log, and when it is over one that says how many had none; a permitted request in between has its line" % (many, grown))

gw.kill()
gw.wait()
web.kill()
done()
