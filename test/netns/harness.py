"""What managed.py and records.py share: the rows they write, the API over its socket, the probes
from the zones, and the service itself. Standard library only."""

import base64
import binascii
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

from approval import Signer

OUT, LOG = sys.argv[1], sys.argv[2]
HERE = os.path.dirname(os.path.abspath(__file__))
SOCK = "/run/sekimore-gw/api.sock"
CONF = "/etc/sekimore-gw/gateway.yml"
GOOD, ELSE, GIT = "198.51.100.10", "198.51.100.20", "198.51.100.30"
GW = {"a": "10.100.1.1", "b": "10.100.2.1", "c": "10.100.3.1"}
NX, YES = "ok rcode=3 answers=", "ok rcode=0 answers=" + GOOD
SETTINGS = "{}"
# the approval key, a new one for each run; the gateway is given the public part only (`config`)
KEY = Signer(os.urandom(32))
fails = 0


def row(name, ok, detail):
    global fails
    fails += not ok
    res = "PASS" if ok else "FAIL"
    print("%-5s %-34s %s" % (res, name, detail[:300]))
    with open(OUT + "/rows", "a") as f:
        f.write("| %s | %s | %s |\n" % (name, res, detail.replace("\n", " ").replace("|", "/")[:900]))


class Checks:
    """Collects the conditions of one row; the detail names the ones that failed."""
    open = None

    def __init__(self, name):
        self.name, self.bad = name, []
        Checks.open = self

    def __call__(self, what, got, want):
        ok = want(got) if callable(want) else got == want
        if not ok:
            self.bad.append("%s: got %r" % (what, got))
        return ok

    def done(self, detail):
        Checks.open = None
        row(self.name, not self.bad, "; ".join(self.bad) if self.bad else detail)


def crashed(kind, e, trace):
    """A script that ends in the middle of a row fails that row, with what it had found."""
    if Checks.open:
        Checks.open("the script", "%s: %s" % (kind.__name__, e), None)
        Checks.open.done("")
    sys.__excepthook__(kind, e, trace)


sys.excepthook = crashed


def raw(data, sock=SOCK):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(sock)
    try:
        s.sendall(data)
    except OSError:
        pass  # answered before it had read everything
    b = b""
    while True:
        c = s.recv(65536)
        if not c:
            break
        b += c
    head, _, body = b.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), json.loads(body)


def api(method, path, body=None):
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
    h = "%s %s HTTP/1.1\r\nHost: localhost\r\n" % (method, path)
    if body is not None:
        h += "Content-Length: %d\r\n" % len(body)
    return raw(h.encode() + b"\r\n" + (body or b""))


def wire(z, **over):
    n = {"a": 1, "b": 2, "c": 3, "d": 9}[z]
    w = {"mac": "02:00:5e:10:0%d:01" % n, "address": "10.100.%d.1/24" % n,
         "peer": {"mac": "02:00:5e:10:0%d:02" % n, "address": "10.100.%d.2" % n}}
    w.update(over)
    return w


def b64(x):
    return base64.b64encode(x if isinstance(x, bytes) else x.encode()).decode()


def rules(config, settings=SETTINGS, trusted=False, **over):
    r = {"config_base64": b64(config), "settings_base64": b64(settings), "project": "shop", "trusted": trusted}
    r.update(over)
    return {k: v for k, v in r.items() if v is not None}


def signed(z, r, key=KEY, name=None, wired=None, **meant):
    """The request with the signature of the approval key: for tenant `name` on the wire `wired`, z's
    own if not said, and with the fields as they are in it, unless `meant` has another value."""
    r = {"approval_id": "4f4e67c", **r}
    try:
        return {**r, "signature_base64": key.signed(name or z, wired or wire(z), {**r, **meant})["signature_base64"]}
    except (KeyError, AttributeError, TypeError, binascii.Error):
        return {**r, "signature_base64": b64("nothing to sign")}  # refused for what is missing


def check(config, approved=None, settings=SETTINGS, **over):
    r = {"config_base64": b64(config or ""), "settings_base64": b64(settings), "project": "shop"}
    if approved is not None:
        r["approved_base64"] = b64(approved)
    r.update(over)
    return api("POST", "/v1/requests:check", r)


def tenants():
    return {t["name"]: t for t in api("GET", "/v1/tenants")[1]["tenants"]}


def now(z):
    """What a caller has seen of the tenant when it decides about it."""
    t = tenants().get(z)
    return {"instance": t["instance"], "token": t["token"] or "none"} if t else {"instance": "none", "token": "none"}


def put(z, body):
    return api("PUT", "/v1/tenants/%s/rules" % z, body)


def apply(z, *a, **k):
    return put(z, signed(z, rules(*a, **{**now(z), **k})))


def create(z, **k):
    return api("PUT", "/v1/tenants/" + z, wire(z, **k))


def target(z):
    t = tenants().get(z)
    return {"instance": t["instance"] if t else None}


def stop(z):
    return api("POST", "/v1/tenants/%s/stop" % z, target(z))


def delete(z):
    return api("DELETE", "/v1/tenants/" + z, target(z))


def probe(z, *args):
    p = subprocess.run(["ip", "netns", "exec", "zone-" + z, "python3", HERE + "/probe.py", *args],
                       capture_output=True, text=True)
    return p.stdout.strip()


def dns(z, name):
    return probe(z, "dns", GW[z], name, "--timeout", "1")


def tls(z, name, ip=GOOD):
    return probe(z, "tls", ip, "443", "--sni", name)


def passes(s):
    return s.startswith("ok server good")


def refused(s):
    return s.startswith("fail")


class Hold:
    """A TLS connection of a zone, kept open until `end`, which says whether it still echoes."""
    n = 0

    def __init__(self, z, name):
        Hold.n += 1
        self.go = "%s/go-m%d" % (OUT, Hold.n)
        if os.path.exists(self.go):
            os.remove(self.go)
        self.p = subprocess.Popen(
            ["ip", "netns", "exec", "zone-" + z, "python3", HERE + "/probe.py", "hold", GOOD, "443",
             "--sni", name, "--wait", self.go], stdout=subprocess.PIPE, text=True)
        self.opened = self.p.stdout.readline().strip()

    def end(self):
        open(self.go, "w").close()
        last = self.p.communicate(timeout=30)[0].strip()
        return last if self.opened.startswith("open") else "never opened: " + self.opened


ECHO = "ok echo ping"


def start():
    unit = open("/usr/lib/systemd/system/sekimore-gw.service").read()
    caps = next(l for l in unit.splitlines() if l.startswith("CapabilityBoundingSet=")).split("=")[1]
    caps = ",".join("+" + c.lower().replace("cap_", "") for c in caps.split())
    # without the capabilities the service cannot raise this limit itself
    limit = ["prlimit", "--memlock=unlimited"] if "LimitMEMLOCK=infinity" in unit.splitlines() else []
    p = subprocess.Popen([*limit, "setpriv", "--bounding-set", "-all," + caps, "--groups", str(GID),
                          "/usr/bin/sekimore-gw", "serve"], stdout=open(LOG, "a"), stderr=subprocess.STDOUT)
    for _ in range(100):
        try:
            if api("GET", "/v1/version")[0] == 200:
                return p
        except OSError:
            time.sleep(0.05)
    raise SystemExit("the service did not start")


def config(mode, extra="", keys=None):
    """`keys` are the public approval keys, KEY's if not said."""
    if mode == "managed" and keys != []:
        extra += "approval: {keys: %s}\n" % json.dumps(keys or [KEY.public])
    with open(CONF, "w") as f:
        f.write("mode: %s\ndns:\n  upstream: [198.51.100.53]\n%s" % (mode, extra))


def ns_exists(z):
    return os.path.exists("/run/netns/gwt-" + z)


def parallel(fs):
    out = [None] * len(fs)

    def run(i):
        out[i] = fs[i]()
    ts = [threading.Thread(target=run, args=(i,)) for i in range(len(fs))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return out


GID = int(subprocess.run(["getent", "group", "sekimore-gw-admin"], capture_output=True, text=True).stdout.split(":")[2])


def done():
    sys.exit(1 if fails else 0)
