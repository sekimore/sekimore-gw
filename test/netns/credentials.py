#!/usr/bin/env python3
"""The rows of secrets (`mode: managed`): the gateway asks the host for them by name on the stream
of events, adds them to requests and takes them out of responses. The host is a client of the API's
socket, the zones use curl, and the server below says back what it got, in the namespace "wan". Run
by run.sh after terminate.py. Standard library only.

  credentials.py OUT_DIR GW_LOG
  credentials.py --serve DIR          the server, on 198.51.100.40:443
"""

import base64
import gzip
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
import urllib.parse

SERVER = "198.51.100.40"


class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, *a):
        pass

    def do(self):
        path = self.path.partition("?")[0]
        got = self.headers.get("Authorization") or self.headers.get("X-Key") or ""
        with open(self.server.dir + "/requests", "a") as f:
            f.write(json.dumps([self.command, self.path, [[k.lower(), v] for k, v in self.headers.items()]]) + "\n")
        value = got.split(" ")[-1]
        body, code, more = got.encode(), 200, []
        if path == "/forms":
            body = "\n".join([value, urllib.parse.quote(value, safe=""), json.dumps(value).replace("/", "\\/"),
                              base64.b64encode(b"x" + value.encode() + b"y").decode(),
                              base64.b64encode(b"user:" + value.encode()).decode()]).encode()
        elif path == "/header":
            more = [("X-Echo", got), ("Location", "https://read.example/?t=" + urllib.parse.quote(value, safe=""))]
            code = 302
        elif path == "/gzip":
            body, more = gzip.compress(body), [("Content-Encoding", "gzip")]
        elif path == "/401" or (path == "/rotated" and value != open(self.server.dir + "/good").read()):
            code = 401
        if path in ("/say", "/end"):  # says back what it was sent, and with /say goes on after it
            said = b"not found: " + urllib.parse.unquote(self.path.partition("?")[2]).encode()
            self.send_response(404)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for piece in [said] + [b"." * 3000, b"."] * (path == "/say"):
                self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                self.wfile.flush()
                time.sleep(0.05)
            return self.wfile.write(b"0\r\n\r\n")
        if path == "/endless":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                while True:
                    self.wfile.write(b"10000\r\n" + b"x" * 65536 + b"\r\n")
            except OSError:
                self.close_connection = True
                return
        if path == "/silent":
            self.connection.settimeout(60)
            try:  # until the other end is gone
                self.rfile.read(1)
            except OSError:
                pass
            self.close_connection = True
            return
        if path == "/slow":  # in two pieces
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for piece in (b"<" + body[:-6], body[-6:] + b">"):
                self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                self.wfile.flush()
                time.sleep(0.3)
            return self.wfile.write(b"0\r\n\r\n")
        self.send_response(code, value if path == "/phrase" else None)
        for k, v in more + [("Content-Length", str(len(body)))]:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_POST = do


def serve(d):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d + "/server.pem", d + "/server.key")

    class Server(http.server.ThreadingHTTPServer):
        dir = d

        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address

        def get_request(self):
            s, a = self.socket.accept()
            return ctx.wrap_socket(s, server_side=True, do_handshake_on_connect=False), a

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
NAMES = ["read.example", "all.example", "plain.example"]
MASK = "[redacted by the gateway]"


def sh(*a, **kw):
    return subprocess.run(a, capture_output=True, text=True, timeout=60, **kw)


def curl(z, *a):
    """The status, the body with the headers, and the seconds it took."""
    t = time.time()
    p = sh("ip", "netns", "exec", "zone-" + z, "curl", "-sS", "-i", "--max-time", "40", "--cacert", "%s/ca-%s.pem" % (D, z), "--capath", D + "/none",
           "-w", "\n%{http_code}", *a, errors="replace")
    body, _, code = p.stdout.rpartition("\n")
    return code, body or p.stderr.strip(), time.time() - t


PROBE = """import json,socket,ssl,sys,time
c=ssl.create_default_context(cafile=sys.argv[1])
for path in json.load(sys.stdin):
    s=c.wrap_socket(socket.create_connection(("read.example",443),5),server_hostname="read.example")
    s.settimeout(8); s.sendall(b"GET %s HTTP/1.1\\r\\nHost: read.example\\r\\n\\r\\n" % path.encode())
    got,t=[],time.time()
    try:
        while True:
            b=s.recv(65536)
            if not b: break
            got.append(b.decode())
            if sys.argv[2]=="body" and "\\r\\n0\\r\\n\\r\\n" in "".join(got)[-60:]: break
    except TimeoutError: got.append("TIMEOUT")
    print(json.dumps([got,time.time()-t]),flush=True)
"""


def probe(paths, until="body"):
    """For each path on a connection of its own: each TLS record's text, and the seconds."""
    p = subprocess.run(["ip", "netns", "exec", "zone-a", "python3", "-c", PROBE, D + "/ca-a.pem", until], input=json.dumps(paths), capture_output=True, text=True, timeout=100)
    return [json.loads(x) for x in p.stdout.splitlines()] or [p.stderr[-300:]]


def saw():
    try:
        return [(m, p, h) for m, p, h in map(json.loads, open(D + "/requests"))]
    except FileNotFoundError:
        return []


def last(name):
    return [v for k, v in saw()[-1][2] if k == name]


class Host:
    """What listens on the stream and answers from `values`: a value, None for "not set", or a
    function of the event."""

    def __init__(self, values, reads=True):
        self.values, self.asked, self.codes = values, [], []
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(SOCK)
        self.s.sendall(b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.f = self.s.makefile("rb")
        while self.f.readline() != b"\r\n":
            pass
        self.first = json.loads(self.f.readline())
        self.ended = False
        self.t = threading.Thread(target=self.run, daemon=True)
        if reads:
            self.t.start()

    def run(self):
        for line in self.f:
            e = json.loads(line)
            if e["event"] == "secret":
                self.asked.append(e)
                v = self.values.get((e["tenant"], e["name"]), self.values.get(e["name"]))
                threading.Thread(target=v if callable(v) else self.say, args=(e,) if callable(v) else (e, v), daemon=True).start()
        self.ended = True

    def say(self, e, v, **other):
        body = {"tenant": e["tenant"], "name": e["name"], **({"missing": True} if v is None else {"value_base64": b64(v)}), **other}
        self.codes.append(api("POST", "/v1/events/%s/answer" % e["id"], body)[0])

    def names(self):
        return [(e["tenant"], e["name"], e["reason"]) for e in self.asked]

    def close(self):
        self.s.shutdown(socket.SHUT_RDWR)
        self.s.close()


def secrets(what, z="a", more=""):
    return apply(z, "allow_domains: [%s]\nsecrets: {%s}\n%s" % (", ".join(NAMES), what, more))


def secret_of(record):
    return record.get("data", record).get("secret")


def forget(name):
    return api("POST", "/v1/secrets/%s/forget" % name)


def kept(z="a"):
    return {s["name"]: s["kept"] for s in tenants()[z]["secrets"]}


ONE = "npm: {to: [read.example], as: bearer, zone: both}"
V, W = "tok_AbC/9+x-0123456789", "new_ZyX-9876543210"
# --- certificates, as in terminate.py
key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
sh("openssl", "req", "-x509", *key, "-subj", "/CN=test secrets", "-addext", "keyUsage=critical,keyCertSign", "-keyout", D + "/root.key", "-out", D + "/root.pem", check=True)
sh("openssl", "req", "-x509", *key, "-subj", "/CN=server", "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in NAMES), "-addext", "basicConstraints=critical,CA:FALSE",
   "-CA", D + "/root.pem", "-CAkey", D + "/root.key", "-keyout", D + "/server.key", "-out", D + "/server.pem", check=True)
shutil.copy(D + "/root.pem", "/usr/local/share/ca-certificates/netns-test-secrets.crt")
sh("update-ca-certificates", check=True)
for z in "ab":
    os.makedirs("/etc/netns/zone-" + z, exist_ok=True)
    open("/etc/netns/zone-%s/resolv.conf" % z, "w").write("nameserver %s\n" % GW[z])
web = subprocess.Popen(["ip", "netns", "exec", "wan", "python3", os.path.abspath(__file__), "--serve", D], stdout=subprocess.PIPE)
web.stdout.readline()
log0 = os.path.getsize(LOG)
config("managed")
gw = start()
for z in "ab":
    create(z)
    open("%s/ca-%s.pem" % (D, z), "w").write(sh("sekimore-gw", "ca", z).stdout)

# --- secrets.rules: what a person is shown, and what is refused
c = Checks("secrets.rules")
BASE = "allow_domains: [read.example, github.com, .githubusercontent.com]\n"
r = check(BASE + "secrets: {%s}\n" % ONE, approved=BASE)[1]
c("shown", ([(x["key"], x["entry"], x["effect"]) for x in r["changes"]["added"]], r["changes"]["opens"]),
  ([("secrets", "npm -> read.example as bearer, reads everything that npm can read (%s)" % z, "opens") for z in ("sandbox", "trusted")], True))
r = check(BASE + "secrets: {%s}\n" % ONE.replace("bearer", "'header:X-Key'"), approved=BASE + "secrets: {%s}\n" % ONE)[1]["changes"]
c("another way to add it", (r["opens"], len(r["added"]), len(r["removed"])), (True, 2, 2))
for what, s in [("a forge", "gh: {to: [github.com], as: bearer, zone: both}"), ("a forge's files", "gh: {to: [raw.githubusercontent.com], as: bearer, zone: both}"),
                ("not allowed", "a: {to: [other.example], as: bearer, zone: both}"), ("a value", "a: {to: [read.example], as: bearer, zone: both, value: x}"),
                ("no zone", "a: {to: [read.example], as: bearer}"), ("two for a host", ONE + ", b: {to: [read.example], as: bearer, zone: both}")]:
    r = check(BASE + "secrets: {%s}\n" % s)[1]
    c(what, (r["ok"], len(r["errors"]), "secrets: " in "".join(r["errors"])), (False, 1, True))
    c(what + ", applied", apply("a", BASE + "secrets: {%s}\n" % s)[0], 422)
c.done("each secret is a line with its host, the way it is added, the zone and what it opens; the hosts of a forge, a host that is not allowed, a value in the document: refused, by the check and when applied")

# --- secrets.added: to that host only, in place of what the zone sent
c = Checks("secrets.added")
c("applied", secrets(ONE + ", key: {to: [all.example], as: 'header:X-Key', zone: sandbox}")[0], 200)
host = Host({"npm": V, "key": "hdr-0123456789"})
c("the stream", host.first, {"event": "listening"})
c("not asked before a request", (host.names(), kept()), ([], {"npm": False, "key": False}))
r = curl("a", "https://read.example/x", "-H", "Authorization: Bearer zone", "-H", "authorization: Basic em9uZQ==", "-H", "Range: bytes=0-4")
c("status", (r[0], "" if r[0] == "200" else r[1]), ("200", ""))
c("the server got", (last("authorization"), last("range"), last("accept-encoding")), (["Bearer " + V], [], ["identity"]))
c("asked", host.names(), [("a", "npm", "needed")])
curl("a", "https://read.example/y")
c("asked once", len(host.asked), 1)
c("the other", (curl("a", "https://all.example/x", "-H", "X-Key: zone", "-H", "Authorization: Bearer zone")[0], last("x-key"), last("authorization")), ("200", ["hdr-0123456789"], []))
n = len(saw())
r = curl("a", "-X", "POST", "-d", "x", "https://read.example/x")
c("a write", (r[0], len(saw()) - n), ("403", 0))
c("the row", (kept(), tenants()["a"]["domain_handlers"]), ({"npm": True, "key": True}, {"read.example": "read-only", "all.example": "read-only"}))
page, records = 0, []
while page is not None:  # those of the rows before are there as well
    r = api("GET", "/v1/records/tenant/a/conn?limit=1000&after=%d" % page)[1]
    page, records = r["next"], records + r["records"]
c("recorded by name", [secret_of(r) for r in records if r["event"] == "request"][-3:], ["npm", "npm", "key"])
c.done("asked for at the first request and once; the server gets it as the rules say, and none of the zone's own headers for it; a write is refused and not sent; the records name the secret")

# --- secrets.echo
c = Checks("secrets.echo")
got = {p: curl("a", "https://read.example/" + p) for p in ("x", "forms", "header", "slow", "gzip")}
parts = [V, urllib.parse.quote(V, safe=""), base64.b64encode(V.encode()).decode()[2:-4], base64.b64encode(b"x" + V.encode()).decode()[4:-4]]
for p, (code, body, _) in got.items():
    c(p, [x for x in parts if x in body], [])
c("as it is", got["x"][1].endswith("Bearer " + MASK), True)
c("each form", got["forms"][1].count(MASK), 5)
c("in headers", (got["header"][0], got["header"][1].count(MASK)), ("302", 3))
c("in two pieces", "<Bearer %s>" % MASK in got["slow"][1], True)
c("packed", (got["gzip"][0], "compressed" in got["gzip"][1]), ("502", True))
r = curl("a", "https://read.example/phrase")
c("in the text after the status", (r[0], [x for x in parts if x in r[1]]), ("200", []))
r = curl("a", "-I", "https://read.example/x")
c("the length after HEAD", (r[0], "content-length" in r[1].lower()), ("200", False))
c.done("a server that says it back: masked as it is, as in URLs, JSON and base64, in headers and across two pieces, and gone from the text after the status; no length after HEAD; a compressed response is refused with 502")

# --- secrets.guess: what a zone can measure of an answer with something it wrote itself
c = Checks("secrets.guess")
forms = {"as it is": V, "in base64": base64.b64encode(V.encode()).decode().rstrip("="), "in base64 after one byte": base64.b64encode(b":" + V.encode()).decode()[2:].rstrip("="), "hexadecimal": V.encode().hex(),
         "as in URLs": "".join("%%%02x" % x for x in V.encode())}
pairs = []
for form, f in forms.items():
    for n in range(1, len(f)):
        pairs.append((form, f[:n], f[:n - 1] + ("1" if f[n - 1] == "0" else "0")))
paths = ["/%s?%s" % (p, urllib.parse.quote(x, safe="")) for _, a, b in pairs for p in ("say", "end") for x in (a, b)]
parted = parallel([lambda p=paths[i::8]: probe(p) for i in range(8)])
got = [parted[i % 8][i // 8] for i in range(len(paths))]
sizes = [[len(x) for x in g[0]] for g in got]
told = [paths[i] for i in range(0, len(paths), 2) if sizes[i] != sizes[i + 1]]
# the last letters of a form are not needed to know it, and it is masked without them
whole = [paths[i] for i in range(0, len(paths), 2) if MASK in "".join(got[i][0]) and sizes[i] != sizes[i + 1]]
told = [p for p in told if p not in whole]
c("pairs to look at again", len(told), lambda n: n < 20)
for _ in range(4):  # on a busy machine two pieces can arrive as one; what tells of a guess does each time
    again = [paths[paths.index(p) + i] for p in told for i in (0, 1)]
    once = [[len(x) for x in g[0]] for g in (probe(again) if again else [])]
    told = [p for i, p in enumerate(told) if once[2 * i] != once[2 * i + 1]]
c("a right letter and a wrong one differ", told, [])
c("known whole, but for its last letters", len(whole), lambda n: n < 24)
c("it was compared", (len(got), min(len(s) for s in sizes) >= 1, "not found: " in "".join(got[0][0])), (len(paths), True, True))
first = [g[0][0] for g in got if len(g[0]) > 2]
c("nothing of it before enough came", [x for x in first if "not found" in x], [])
c.done("%d right and wrong guesses in %d forms, each at the end of a piece and of the answer: the same TLS records of the same lengths until the guess is a whole form of the value" % (len(pairs), len(forms)))

# --- secrets.once: many at once
c = Checks("secrets.once")
forget("npm")
host.values["npm"] = lambda e: (time.sleep(1), host.say(e, V))
n = len(host.asked)
rs = parallel([lambda: curl("a", "https://read.example/m") for _ in range(20)])
c("all", {r[0] for r in rs}, {"200"})
c("asked", len(host.asked) - n, 1)
c.done("20 requests while the host takes a second to answer: one question, 20 answers")

# --- secrets.unanswered
c = Checks("secrets.unanswered")
n, said = len(saw()), {}


def fails_with(what, v, within=3.0):
    forget("npm")
    host.values["npm"] = v
    said[what] = curl("a", "https://read.example/no")
    c(what, (said[what][0], "secret npm: " in said[what][1], V in said[what][1]), ("403", True, False))
    c(what + ": seconds", said[what][2], lambda t: t < within)


fails_with("not set", None)
c("said", "secret npm: not set on the host. Nothing was sent" in said["not set"][1], True)
fails_with("not set, with a hint", lambda e: host.say(e, None, hint="run: example login npm"))
c("the hint", "secret npm: not set on the host: run: example login npm. Nothing was sent" in said["not set, with a hint"][1], True)
fails_with("a hint with escapes", lambda e: host.say(e, None, hint="a\x1b[31m\r\nX: 1 \u202eb"))
c("the hint in one line", "on the host: a [31m X: 1 b. Nothing" in said["a hint with escapes"][1], True)
fails_with("for another tenant", lambda e: host.say(e, V, tenant="b"))
fails_with("for another name", lambda e: host.say(e, V, name="key"))
fails_with("not a value", lambda e: host.say(e, "a b\r\nX: 1"))
c("refused", host.codes[-3:], [409, 409, 422])
fails_with("no answer", lambda e: None, within=22)
late = host.asked[-1]
host.say(late, V)
c("late", host.codes[-1], 404)
c("late: not kept", kept()["npm"], False)
forget("npm")
host.values["npm"] = None
asked = len(host.asked)
for _ in range(4):
    curl("a", "https://read.example/no")
    time.sleep(1)
c("not set: not asked again for a while", len(host.asked) - asked, 1)
forget("npm")
curl("a", "https://read.example/no")
c("not set, then `forget`: asked", len(host.asked) - asked, 2)
forget("npm")
host.values["npm"] = lambda e: host.say(e, V, name="key")
asked = len(host.asked)
for _ in range(4):
    curl("a", "https://read.example/no")
c("a useless answer: not asked at once", len(host.asked) - asked, 1)
forget("npm")
host.values["npm"] = V
c("then", curl("a", "https://read.example/x")[0], "200")
host.say(host.asked[-1], W)
curl("a", "https://read.example/x")
c("twice", (host.codes[-1], last("authorization")), (404, ["Bearer " + V]))
host.values["npm"] = lambda e: host.close()
forget("npm")
r = curl("a", "https://read.example/no")
c("the stream ends", (r[0], r[2] < 3), ("403", True))
forget("npm")
r = curl("a", "https://read.example/no")
c("no listener", (r[0], "nobody on the host" in r[1], r[2] < 3), ("403", True, True))
c("nothing was sent", [x[1] for x in saw()[n:] if x[1] == "/no"], [])
c("status", api("GET", "/v1/status")[1]["secrets"], {"listener": False, "error": None})
c.done("not set, for another tenant or name, not a value, no listener, the stream gone: 403 with the reason at once; no answer: after %.0f s; a late and a second answer: 404 and not used; nothing was sent" % said["no answer"][2])

# --- secrets.slow-reader: a host that stops reading, and one that is replaced
c = Checks("secrets.slow-reader")
secrets(ONE, "b")
deaf = Host({}, reads=False)
t = parallel([lambda: curl("a", "https://read.example/no"), lambda: curl("b", "https://plain.example/x")])
c("another tenant meanwhile", t[1][2] < 3, True)
c("the API meanwhile", api("GET", "/v1/status")[0], 200)
first = Host({"npm": lambda e: None})
forget("npm")
waiting = threading.Thread(target=lambda: said.update(old=curl("a", "https://read.example/no")))
waiting.start()
time.sleep(1)
host = Host({"npm": V})
waiting.join()
c("what the older one was asked ends with it", (len(first.asked), said["old"][0], said["old"][2] < 3), (1, "403", True))
first.say(first.asked[0], W)
c("and is not answered any more", first.codes, [404])
time.sleep(0.3)
c("the older one ended", first.ended, True)
forget("npm")
c("the newer one answers", (curl("a", "https://read.example/x")[0], len(host.asked), len(first.asked)), ("200", 1, 1))
c("held streams do not use up the API", [api("GET", "/v1/version")[0] for _ in range(40)], [200] * 40)
c.done("a host that does not answer holds up its own request only; the stream opened last is the one that is asked, the older one ends")

# --- secrets.changed: rotated, refused by the server, withdrawn
c = Checks("secrets.changed")
open(D + "/good", "w").write(W)
host.values["npm"] = W
n = len(host.asked)
c("the old value", curl("a", "https://read.example/rotated")[0], "401")
c("the next request", (curl("a", "https://read.example/rotated")[0], host.names()[n:]), ("200", [("a", "npm", "rejected")]))
for _ in range(5):
    curl("a", "https://read.example/401")
c("401 to anything: not asked each time", len(host.asked) - n, 1)
host.values["npm"] = V
c("told to forget", forget("npm")[1], {"name": "npm", "tenants": 2})
curl("a", "https://read.example/x")
c("the new one", last("authorization"), ["Bearer " + V])
answers = [V, W]
host.values["npm"] = lambda e: (forget("npm") if len(answers) == 2 else None, host.say(e, answers.pop(0)))
forget("npm")
r = curl("a", "https://read.example/x")
c("`forget` while the host is asked", (r[0], last("authorization"), answers), ("200", ["Bearer " + W], []))
c("no such name", forget("nothing")[1]["tenants"], 0)
n, asked = len(saw()), len(host.asked)
gone = []
t = threading.Thread(target=lambda: gone.extend(probe(["/x"], "closed")))
t.start()
time.sleep(1.5)
secrets(ONE.replace("bearer", "'header:X-Key'"))
t.join()
c("only the way to add it changes: a connection that was open is cut", (gone[0][1] < 6, "TIMEOUT" in gone[0][0]), (True, False))
n, asked = len(saw()), len(host.asked)
secrets("")
r = curl("a", "https://read.example/x", "-H", "Authorization: Bearer zone")
c("withdrawn", (len(saw()) - n, len(host.asked) - asked, tenants()["a"]["secrets"]), (0, 0, []))
shutil.copy(D + "/root.pem", D + "/ca-a.pem")
c("and passed on as it comes", (curl("a", "https://read.example/x", "-H", "Authorization: Bearer zone")[0], last("authorization")), ("200", ["Bearer zone"]))
open(D + "/ca-a.pem", "w").write(sh("sekimore-gw", "ca", "a").stdout)
secrets(ONE)
host.values["npm"] = lambda e: (secrets(""), host.say(e, V))
r = curl("a", "https://read.example/no")
c("withdrawn while the host is asked", (r[0] != "200", host.codes[-1] in (404, 200), [x for x in saw() if x[1] == "/no"]), (True, True, []))  # 200: it came before the question was withdrawn
c.done("a 401 makes the gateway ask again at the next request, not at each; after `forget` the next request has the new value; withdrawn rules: not asked, not added, also while a question is open")

# --- secrets.tenants: each its own
c = Checks("secrets.tenants")
host.values.update({("a", "npm"): V, ("b", "npm"): W})
secrets(ONE)
forget("npm")
curl("a", "https://read.example/x")
one = last("authorization")
curl("b", "https://read.example/x")
c("each its own value", (one, last("authorization")), (["Bearer " + V], ["Bearer " + W]))
c("sandbox only", secrets("npm: {to: [read.example], as: bearer, zone: sandbox}", "b")[0], 200)
c("the trusted zone", (put("b", signed("b", rules("allow_domains: [read.example]\nsecrets: {npm: {to: [read.example], as: bearer, zone: sandbox}}", trusted=True, **now("b"))))[0], tenants()["b"]["secrets"]), (200, []))
c.done("two tenants with a secret of one name: each is asked for and gets its own; a secret for the sandbox is not there in the trusted zone")

# --- secrets.unread: all the connections two zones can have, with answers they do not read
c = Checks("secrets.unread")
CLIENT = """
import socket, ssl, sys
tls = ssl._create_unverified_context()
def ask(path):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.settimeout(30)
    s.connect((%r, 443))
    s = tls.wrap_socket(s, server_hostname="read.example")
    s.sendall(b"GET " + path + b" HTTP/1.1\\r\\nHost: read.example\\r\\n\\r\\n")
    return s
how, n = sys.argv[1], int(sys.argv[2])
if how == "hold":
    all = [ask(b"/endless") for _ in range(n)]
    print("begun", flush=True)
    sys.stdin.readline()
    print([s.recv(12)[9:].decode() for s in all].count("200"), flush=True)
else:
    for i in range(n):
        s = ask(how.encode())
        if how == "/endless":
            s.recv(12)
        s.close()
""" % SERVER


def client(z, *a):
    return subprocess.Popen(["ip", "netns", "exec", "zone-" + z, "python3", "-c", CLIENT, *map(str, a)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def memory():
    """MiB of the service: now, and the most there was."""
    s = dict(l.split(":", 1) for l in open("/proc/%d/status" % gw.pid))
    return [int(s[k].split()[0]) >> 10 for k in ("VmRSS", "VmHWM")]


def files():
    return len(os.listdir("/proc/%d/fd" % gw.pid))


def settles(want, secs=15):
    """How many files are open once it is no more than `want`, and the seconds until then."""
    t = time.time()
    while files() > want and time.time() - t < secs:
        time.sleep(0.2)
    return files(), time.time() - t


for z in "ab":
    secrets(ONE, z)
    c("a value for " + z, curl(z, "https://read.example/x", "-k")[0], "200")
time.sleep(1)
(before, _), open0, rounds, back = memory(), files(), [], []
for i in range(3):
    both = [client(z, "hold", 500) for z in "ab"]
    c("begun %d" % i, [p.stdout.readline() for p in both], ["begun\n"] * 2)
    time.sleep(10)
    rounds.append(memory()[0])
    c("answered %d" % i, [p.communicate("\n")[0] for p in both], ["500\n"] * 2)
    left, secs = settles(open0 + 4)
    c("files left %d" % i, left, lambda n: n <= open0 + 4)
    time.sleep(3)
    back.append(memory()[0])
most = memory()[1]
# 1,000 answers take 400 MiB. Where there is swap the memory is locked, and the kernel takes nothing
# back: each of the two areas of the allocator (`wipe.rs`) keeps the most it ever had, and which one
# has how much of the 400 differs from round to round. So there it may be twice as much, not more.
swap = len(open("/proc/swaps").readlines()) > 1
c("the most there was", most, lambda n: n < (832 if swap else 512))
c("hardly more from round to round", max(rounds) - rounds[0], lambda n: n < (448 if swap else 64))
c("given back", max(back) - before, lambda n: swap or n < 64)
# more than its connections at once, one after the other
loops = {}
for path, times in (("/endless", 1500), ("/silent", 1500)):
    p = client("a", path, times)
    top = files()
    while p.poll() is None:
        top = max(top, files())
        time.sleep(0.05)
    c("opened and dropped: " + path, (p.returncode, p.stderr.read()[-300:]), (0, ""))
    left, secs = settles(open0 + 4)
    c("files left: " + path, left, lambda n: n <= open0 + 4)
    loops[path] = (top - open0, secs)
c.done("two zones with 500 answers each that they do not read, three times: %s MiB, %d at most, %s once they are gone (%d before%s); 1,500 connections opened and dropped one after the other: with an answer without end %d files more at most and gone after %.1f s, with a server that says nothing %d and %.1f s" % (
    ", ".join(map(str, rounds)), most, ", ".join(map(str, back)), before, "; memory is locked here, so none is given back" if swap else "", *loops["/endless"], *loops["/silent"]))

# --- secrets.memory: where the values are not
c = Checks("secrets.memory")
status = dict(l.split(":", 1) for l in open("/proc/%d/status" % gw.pid))
lim = open("/proc/%d/limits" % gw.pid).read()
c("locked where there is swap", int(status["VmLck"].split()[0]) > 1000, swap)
c("no core", [l.split()[4:6] for l in lim.splitlines() if l.startswith("Max core")], [["0", "0"]])
c("resident (MiB)", int(status["VmRSS"].split()[0]) >> 10, lambda n: swap or n < 60)
held = V


def in_memory(what):
    found = 0
    with open("/proc/%d/mem" % gw.pid, "rb", 0) as mem:
        for line in open("/proc/%d/maps" % gw.pid):
            at, perms = line.split()[:2]
            if "rw" in perms:
                a, b = (int(x, 16) for x in at.split("-"))
                try:
                    mem.seek(a)
                    found += mem.read(b - a).count(what)
                except (OSError, ValueError):
                    pass
    return found


c("the search finds what is there", in_memory(held.encode()) > 0, True)
stop("a")
delete("b")
c("left in memory once both tenants are gone", sum(in_memory(v) for v in [V.encode(), W.encode(), b64(V).encode(), b64(W).encode(), b"hdr-0123456789"]), 0)
gw.send_signal(signal.SIGTERM)
gw.wait(15)
values = [V, W, b64(V), b64(W), "hdr-0123456789"]
hits = [p for p in sh("grep", "-rlF", *sum((["-e", v] for v in values), []), "/var/lib/sekimore-gw", "/run/sekimore-gw").stdout.split() if p]
c("on disk", hits, [])
with open(LOG) as f:
    f.seek(log0)
    log = f.read()
c("in the log", [v for v in values if v in log], [])
c("the log names it", "secret tenant=a name=npm: answered" in log, True)
c.done(("all memory is locked" if swap else "no swap here, so nothing is locked") + " and there is no core dump; no value in the records or the log; once both tenants are gone no copy is left in the memory of the process")
web.kill()
done()
