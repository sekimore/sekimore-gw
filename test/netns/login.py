#!/usr/bin/env python3
"""The rows of the sign-in to a forge: `POST /v1/logins` against a fake forge in the namespace
"wan", which never is a real one. Run by run.sh after credentials.py. Standard library only.

  login.py OUT_DIR GW_LOG
  login.py --serve DIR          the forge, on 198.51.100.40:443
"""

import base64
import http.server
import json
import os
import shutil
import socketserver
import ssl
import subprocess
import sys
import tempfile
import time

SERVER = "198.51.100.40"
TOKEN = "gho_FakeForge0123456789"


class Forge(http.server.BaseHTTPRequestHandler):
    """A server with the API under /api/v3. What it says to the polls is in the file `polls`."""
    timeout = 60

    def log_message(self, *a):
        pass

    def say(self, code, v):
        body = v if isinstance(v, bytes) else json.dumps(v).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do(self):
        d = self.server.dir
        form = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        with open(d + "/requests", "a") as f:
            f.write(json.dumps([time.time(), self.path, form, self.headers.get("Authorization")]) + "\n")
        if self.path == "/login/device/code":
            if "client_id=nobody" in form:
                return self.say(404, b"<html>Not Found")
            if "client_id=off" in form:
                return self.say(200, {"error": "device_flow_disabled"})
            page = "https://evil.example/" if "client_id=evil" in form else "https://read.example/login/device"
            return self.say(200, {"device_code": "dc-1", "user_code": "ABCD-1234", "verification_uri": page, "expires_in": 900, "interval": 1})
        if self.path == "/login/oauth/access_token":
            polls = json.load(open(d + "/polls"))
            json.dump(polls[1:] or polls, open(d + "/polls", "w"))
            return self.say(200, polls[0])
        if self.path == "/api/v3/user" and self.headers.get("Authorization") == "Bearer " + TOKEN:
            return self.say(200, {"login": "me"})
        self.say(401, {})

    do_GET = do_POST = do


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
    s = Server((SERVER, 443), Forge)
    print("up", flush=True)
    s.serve_forever()


if sys.argv[1] == "--serve":
    serve(sys.argv[2])

from harness import *  # noqa: E402 - reads the arguments of the other form

D = tempfile.mkdtemp()


def sh(*a, **kw):
    return subprocess.run(a, capture_output=True, text=True, timeout=60, **kw)


def saw():
    try:
        return [json.loads(line) for line in open(D + "/requests")]
    except FileNotFoundError:
        return []


class Login:
    """A sign-in as the host asks for one."""

    def __init__(self, polls=({"error": "authorization_pending"},), **over):
        json.dump(list(polls), open(D + "/polls", "w"))
        body = {"name": "github", "host": "read.example", "client_id": "test-id", "scopes": ["repo", "project", "security_events"], **over}
        body = json.dumps(body).encode()
        self.s = socket.socket(socket.AF_UNIX)
        self.s.settimeout(60)
        self.s.connect(SOCK)
        self.s.sendall(b"POST /v1/logins HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        self.f = self.s.makefile("rb")
        self.code = int(self.f.readline().split()[1])
        while self.f.readline() != b"\r\n":
            pass

    def line(self):
        return json.loads(self.f.readline() or b"null")

    def close(self):
        self.s.shutdown(socket.SHUT_RDWR)
        self.s.close()


key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
sh("openssl", "req", "-x509", *key, "-subj", "/CN=test login", "-addext", "keyUsage=critical,keyCertSign", "-keyout", D + "/root.key", "-out", D + "/root.pem", check=True)
sh("openssl", "req", "-x509", *key, "-subj", "/CN=server", "-addext", "subjectAltName=DNS:read.example", "-addext", "basicConstraints=critical,CA:FALSE",
   "-CA", D + "/root.pem", "-CAkey", D + "/root.key", "-keyout", D + "/server.key", "-out", D + "/server.pem", check=True)
shutil.copy(D + "/root.pem", "/usr/local/share/ca-certificates/netns-test-login.crt")
sh("update-ca-certificates", check=True)
web = subprocess.Popen(["ip", "netns", "exec", "wan", "python3", os.path.abspath(__file__), "--serve", D], stdout=subprocess.PIPE)
web.stdout.readline()
log0 = os.path.getsize(LOG)
config("managed")
gw = start()


def manage():
    """What the list of streams says of gateway/manage."""
    return next(s for s in api("GET", "/v1/records")[1]["streams"] if s["source"] == "gateway" and s["stream"] == "manage")


seq0 = manage()["newest"]

# --- login.flow
c = Checks("login.flow")
events = socket.socket(socket.AF_UNIX)
events.connect(SOCK)
events.sendall(b"GET /v1/events HTTP/1.1\r\n\r\n")
time.sleep(0.3)
events.recv(65536)
pending = {"error": "authorization_pending"}
l = Login([pending, {"access_token": TOKEN, "scope": "repo,project"}])
first = l.line()
c("the page", (l.code, first), (200, {"event": "device", "name": "github", "host": "read.example", "client_id": "test-id", "scopes": ["repo", "project", "security_events"],
                                      "url": "https://read.example/login/device", "code": "ABCD-1234", "expires_secs": 900}))
last = l.line()
c("the token", (base64.b64decode(last.pop("value_base64", "")).decode(), last),
  (TOKEN, {"event": "value", "name": "github", "host": "read.example", "scopes": ["repo", "project"], "missing_scopes": [], "extra_scopes": []}))
c("whose it is", l.line(), {"event": "who", "login": "me", "note": None})
c("then nothing", l.line(), None)
at = [t for t, path, *_ in saw() if path == "/login/oauth/access_token"]
c("asked every 5 s", [round(b - a) for a, b in zip([saw()[0][0]] + at, at)], [5, 5])
events.settimeout(0.5)
try:
    c("nothing on the stream of events", events.recv(65536), b"")
except TimeoutError:
    pass
c.done("the page and the code, then the token with its scopes, then whose it is, on the connection that asked; asked every 5 seconds though the forge said 1; nothing of it on the stream of events")

# --- login.fails
c = Checks("login.fails")
got = []
for what, polls, over, why in [
        ("no such app", [pending], {"client_id": "nobody"}, "has no OAuth app with the client ID nobody"),
        ("the device flow is off", [pending], {"client_id": "off"}, "device flow switched off"),
        ("another host's page", [pending], {"client_id": "evil"}, "not its own"),
        ("a host that is not there", [pending], {"host": "nowhere.example"}, "does not resolve")]:
    l = Login(polls, **over)
    line = l.line()
    c(what, (line["event"], why in line["why"], l.line()), ("failed", True, None))
    got.append(what)
for what, polls, why in [("refused", [{"error": "access_denied"}], "you refused it"), ("too late", [{"error": "expired_token"}], "not typed in time"),
                         ("the answer with the token was lost", [{"error": "incorrect_device_code"}], "An unused token may be left"), ("a GitHub App", [{"access_token": TOKEN, "expires_in": 28800}], "one of a GitHub App")]:
    l = Login(polls)
    l.line()
    line = l.line()
    c(what, (line["event"], why in line["why"]), ("failed", True))
r = api("POST", "/v1/logins", {"name": "github", "host": "ghes.example", "client_id": "", "scopes": ["repo"]})
c("a server without a client ID", (r[0], "an administrator of that server registers an OAuth app" in r[1]["error"]), (422, True))
c.done("unknown app, device flow off, a page of another host, no such host, refused, too late, a token that was lost, one that ends after hours: one line with the reason; without a client ID: 422 and what an administrator has to do")

# --- login.gone: the person stops it
c = Checks("login.gone")
l = Login([pending, {"access_token": TOKEN, "scope": "repo"}])
l.line()
n = len(saw())
l.close()
time.sleep(7)
c("the forge is not asked any more", len(saw()) - n, 0)
l = Login([{"error": "access_denied"}])
c("the name is free", (l.code, l.line()["event"]), (200, "device"))
l.close()
time.sleep(0.5)
old = Login([pending])  # its client says nothing any more, and nobody notices
old.line()
new = Login([pending])
c("started again", (new.code, new.line()["event"]), (200, "device"))
said = old.line()
c("the old one ends", (said["event"], "another sign-in for github" in said["why"], old.line()), ("failed", True, None))
t = time.time()
said = [new.line(), new.line()]
c("a sign of life", (said, 28 < time.time() - t < 33), ([{"event": "alive"}] * 2, True))
new.close()
time.sleep(0.5)
many = [Login(name="n%d" % i) for i in range(9)]
c("nine at once", [m.code for m in many], [200] * 8 + [429])
c("the API meanwhile", api("GET", "/v1/status")[0], 200)
for m in many:
    m.close()
c.done("the connection closed before the code was typed: the forge is not asked again; started again under the same name: the old one ends at once, the new one goes on; a line every 15 seconds; a ninth sign-in at once: 429")

# --- login.secret
c = Checks("login.secret")


def recorded():
    """The records of sign-ins since the start above: the rows before this file leave more than one page."""
    out, after = [], seq0
    while after is not None:
        p = api("GET", "/v1/records/gateway/manage?limit=1000&after=%d" % after)[1]
        out += [r for r in p["records"] if r["event"] == "login"]
        after = p["next"]
    return len(out)


end = time.time() + 15
while recorded() < 8 and time.time() < end:
    time.sleep(0.2)
recorded_n = recorded()
c("recorded", recorded_n, lambda n: n >= 8)
c("none lost", manage()["lost"], 0)
gw.send_signal(signal.SIGTERM)
gw.wait(15)
hits = sh("grep", "-rlF", "-e", TOKEN, "-e", b64(TOKEN), "-e", "ABCD-1234", "-e", "dc-1", "/var/lib/sekimore-gw", "/run/sekimore-gw").stdout.split()
c("on disk", hits, [])
with open(LOG) as f:
    f.seek(log0)
    log = f.read()
c("in the log", [v for v in (TOKEN, b64(TOKEN), "ABCD-1234") if v in log], [])
c("the log says who", "login name=github host=read.example: handed over me" in log, True)
config("standalone")
gw = start()
c("mode standalone", api("POST", "/v1/logins", {"name": "github", "host": "read.example", "client_id": "x", "scopes": ["repo"]})[0], 409)
gw.kill()
gw.wait()
c.done("log and records (%d of sign-ins, after number %d) say that and as whom, never the token or the code; mode standalone: 409" % (recorded_n, seq0))
web.kill()
done()
