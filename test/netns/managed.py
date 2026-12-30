#!/usr/bin/env python3
"""The rows of `mode: managed`: tenants and rules through the API, judged by what the API answers
over the real socket and by what the zones reach. Run by run.sh, which has set up the zones a and
b on their wires and the fake upstream, and stopped the standalone service. Standard library only.

  managed.py OUT_DIR GW_LOG
"""

import base64
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

OUT, LOG = sys.argv[1], sys.argv[2]
HERE = os.path.dirname(os.path.abspath(__file__))
SOCK = "/run/sekimore-gw/api.sock"
CONF = "/etc/sekimore-gw/gateway.yml"
GOOD, ELSE, GIT = "198.51.100.10", "198.51.100.20", "198.51.100.30"
GW = {"a": "10.100.1.1", "b": "10.100.2.1", "c": "10.100.3.1"}
NX, YES = "ok rcode=3 answers=", "ok rcode=0 answers=" + GOOD
SETTINGS = "{}"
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

    def __init__(self, name):
        self.name, self.bad = name, []

    def __call__(self, what, got, want):
        ok = want(got) if callable(want) else got == want
        if not ok:
            self.bad.append("%s: got %r" % (what, got))
        return ok

    def done(self, detail):
        row(self.name, not self.bad, "; ".join(self.bad) if self.bad else detail)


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
    return {"instance": t["instance"], "if_revision": (t["applied"] or {"revision": 0})["revision"]} if t else {"instance": "none", "if_revision": 0}


def apply(z, *a, **k):
    return api("PUT", "/v1/tenants/%s/rules" % z, rules(*a, **{**now(z), **k}))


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
    p = subprocess.Popen(["setpriv", "--bounding-set", "-all," + caps, "--groups", str(GID),
                          "/usr/bin/sekimore-gw", "serve"], stdout=open(LOG, "a"), stderr=subprocess.STDOUT)
    for _ in range(100):
        try:
            if api("GET", "/v1/version")[0] == 200:
                return p
        except OSError:
            time.sleep(0.05)
    raise SystemExit("managed.py: the service did not start")


def config(mode, extra=""):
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

# --- standalone: the API only reads
config("standalone", """tenants:
  - name: a
    mac: "02:00:5e:10:01:01"
    address: 10.100.1.1/24
    peer: { mac: "02:00:5e:10:01:02", address: 10.100.1.2 }
    allow_domains: [allowed.example]
""")
gw = start()
c = Checks("api.standalone.read-only")
for _ in range(50):
    if "a" in tenants():
        break
    time.sleep(0.1)
before = {k: v for k, v in tenants()["a"].items() if k != "guard"}
codes = [create("b"), delete("a"), stop("a"),
         apply("a", "allow_domains: [later.example]")]
c("writes", [x[0] for x in codes], [409] * 4)
c("rows", {k: v for k, v in tenants()["a"].items() if k != "guard"}, before)
c("dns", (dns("a", "allowed.example"), dns("a", "later.example")), (YES, NX))
c("a check is a read", check("allow_domains: [later.example]")[1]["ok"], True)
c("and changes nothing", dns("a", "later.example"), NX)
config("managed")
gw.send_signal(signal.SIGHUP)
time.sleep(0.5)
st = api("GET", "/v1/status")[1]
c("mode by reload", (st["mode"], st["last_reload"]["ok"]), ("standalone", False))
c("still", dns("a", "allowed.example"), YES)
c.done("create, delete, stop and rules: 409 (%s); tenant a unchanged; a reload that changes mode is refused (%s)"
       % (codes[0][1]["error"], st["last_reload"]["error"]))
gw.kill()
gw.wait()

# --- managed, no tenants. The wires a and b are still in the namespaces of the service before.
gw = start()
c = Checks("api.managed.none")
v = api("GET", "/v1/version")[1]
c("version", (v["mode"], v["api"], v["rules_schema"]), ("managed", {"min": 1, "max": 1}, {"min": 1, "max": 1}))
c("tenants", api("GET", "/v1/tenants"), (200, {"tenants": [], "leftovers": [{"name": z, "netns": "gwt-" + z} for z in "ab"]}))
st = api("GET", "/v1/status")[1]
c("status", (st["state"], st["tenants"]), ("running", {"total": 0, "up": 0, "stopped": 0, "failed": 0}))
c("unknown tenant", [apply("a", "{}")[0], stop("a")[0], api("DELETE", "/v1/tenants/a", {"instance": "none"})[0]], [404] * 3)
c("zones", (dns("a", "allowed.example"), tls("a", "allowed.example"), dns("b", "allowed.example")),
  lambda g: all(map(refused, g)))
c("left namespaces", (ns_exists("a"), ns_exists("b")), (True, True))
c("delete them", [delete(z)[0] for z in "aabb"], [200, 404, 200, 404])
c("gone", (ns_exists("a"), ns_exists("b"), api("GET", "/v1/tenants")[1]["leftovers"]), (False, False, []))
c.done("no tenants: %s; rules and stop: 404; the zones reach nothing; the two namespaces left by the run before are listed and deleted by name, a second time 404" % st["tenants"])

# --- one tenant, closed until it has rules
c = Checks("api.tenant.closed")
r = api("PUT", "/v1/tenants/a", wire("a", label="shop.sandbox"))
c("create", (r[0], r[1].get("state"), r[1].get("rules"), r[1].get("detail"), r[1].get("label")),
  (201, "up", False, "no rules yet", "shop.sandbox"))
closed = (dns("a", "allowed.example"), tls("a", "allowed.example"), probe("a", "http", GOOD, "80", "--host", "allowed.example"),
          probe("a", "tcp", GIT, "22"))
c("closed", closed, lambda g: g[0] == NX and all(map(refused, g[1:])))
r2 = create("a", label="shop.sandbox")
c("again", (r2[0], r2[1]["instance"]), (200, r[1]["instance"]))
c("instance", r[1]["instance"], lambda i: isinstance(i, str) and len(i) == 32)
c("other wire, same name", api("PUT", "/v1/tenants/a", wire("a", address="10.100.1.3/24"))[0], 409)
c("apply {}", apply("a", "{}")[0], 200)
c("empty rules", (dns("a", "allowed.example"), tls("a", "allowed.example")), lambda g: g[0] == NX and refused(g[1]))
c("apply", apply("a", "allow_domains: [allowed.example]")[0], 200)
c("control", (dns("a", "allowed.example"), tls("a", "allowed.example")), lambda g: g[0] == YES and passes(g[1]))
c.done("created: DNS '%s', TLS '%s', HTTP '%s', SSH '%s'; the same with empty rules; after rules that allow it: passes. The same PUT again 200, another wire under the name 409" % closed)

# --- what does not make a tenant
c = Checks("api.tenant.refused")
h = Hold("a", "allowed.example")
cases = [
    ("name", "PUT", "/v1/tenants/B", wire("b"), 400), ("name ..", "PUT", "/v1/tenants/..", wire("b"), 400),
    ("long name", "PUT", "/v1/tenants/abcdefghijkl", wire("b"), 400), ("empty name", "PUT", "/v1/tenants/", wire("b"), 400),
    ("not JSON", "PUT", "/v1/tenants/b", b"{", 400), ("rules in it", "PUT", "/v1/tenants/b", wire("b", allow_domains=["x.example"]), 400),
    ("duplicate key", "PUT", "/v1/tenants/b", json.dumps(wire("b")).replace("{", '{"mac": "02:00:5e:10:02:01", ', 1).encode(), 400),
    ("no peer", "PUT", "/v1/tenants/b", {"mac": "02:00:5e:10:02:01", "address": "10.100.2.1/24"}, 400),
    ("label", "PUT", "/v1/tenants/b", wire("b", label="a\nb"), 400),
    ("a's MAC", "PUT", "/v1/tenants/b", wire("b", mac="02:00:5e:10:01:01"), 409),
    ("a's address", "PUT", "/v1/tenants/b", wire("a", mac="02:00:5e:10:02:01", peer=wire("b")["peer"]) | {"address": "10.100.1.1/24", "peer": {"mac": "02:00:5e:10:02:02", "address": "10.100.1.9"}}, 409),
    ("no interface", "PUT", "/v1/tenants/d", wire("d"), 500),
    ("method", "PATCH", "/v1/tenants/b", wire("b"), 405), ("path", "PUT", "/v1/tenants/b/rule", wire("b"), 404),
    ("delete, no instance", "DELETE", "/v1/tenants/a", {}, 400), ("delete, no body", "DELETE", "/v1/tenants/a", None, 400),
    ("delete, null", "DELETE", "/v1/tenants/a", {"instance": None}, 409), ("delete, another", "DELETE", "/v1/tenants/a", {"instance": "0" * 32}, 409),
    ("stop, no body", "POST", "/v1/tenants/a/stop", None, 400), ("stop, another", "POST", "/v1/tenants/a/stop", {"instance": "0" * 32}, 409),
]
got = []
for what, m, path, body, want in cases:
    code, b = api(m, path, body)
    got.append("%s %d" % (what, code))
    c(what, (code, "error" in b and "\n" not in b["error"]), (want, True))
c("tenants", sorted(tenants()), ["a"])
c("nothing left of d", ns_exists("d"), False)
c("status", api("GET", "/v1/status")[1]["state"], "running")
c("a's connection", h.end(), ECHO)
c.done(", ".join(got) + "; only a is there and its open connection works")

# --- several tenants; the trusted difference; the ceiling
subprocess.run("ip link add wc address 02:00:5e:10:03:01 type veth peer name wc-z address 02:00:5e:10:03:02", shell=True, check=True)
c = Checks("api.rules.zones")
made = parallel([lambda: create("b")[0], lambda: create("c")[0]])
c("two at once", made, [201, 201])
PROJECT = """schema: 1
allow_domains: [allowed.example, .wild.example]
trusted:
  add: [b-only.example, "git.example:22"]
  remove: [allowed.example]
ports: {web: 8080}
"""
OWN = """schema: 1
ceiling: { deny_domains: [y.wild.example, denied.example] }
projects:
  shop: { trusted: { add: [later.example, denied.example] } }
"""
ra = apply("a", PROJECT, OWN, caller_keys=["ports"])
rb = apply("b", PROJECT, OWN, trusted=True, caller_keys=["ports"])
c("apply", (ra[0], rb[0], ra[1].get("own_section"), rb[1].get("revision")), (200, 200, True, ra[1].get("revision", 0) + 1))
names = ["allowed.example", "b-only.example", "later.example", "x.wild.example"]
sa, sb = [dns("a", n) for n in names], [dns("b", n) for n in names]
c("sandbox", sa, [YES, NX, NX, YES])
c("trusted", sb, [NX, YES, YES, YES])
c("ssh", (dns("b", "git.example"), probe("b", "tcp", GIT, "22"), dns("a", "git.example"), probe("a", "tcp", GIT, "22")),
  lambda g: g[0].endswith(GIT) and g[1] == "ok SSH-2.0-git" and g[2] == NX and refused(g[3]))
rows = tenants()
c("rows", {k: (v["state"], v["rules"], (v["applied"] or {}).get("trusted")) for k, v in rows.items()},
  {"a": ("up", True, False), "b": ("up", True, True), "c": ("up", False, None)})
c("status", api("GET", "/v1/status")[1]["tenants"], {"total": 3, "up": 3, "stopped": 0, "failed": 0})
c.done("one config.yml, sandbox a and trusted b: %s -> a %s, b %s; git.example:22 only in b; c has no rules" % (
    names, [x[9:10] for x in sa], [x[9:10] for x in sb]))

# --- the check of a request before it is approved
c = Checks("api.check.result")
row0 = {k: v["applied"] for k, v in tenants().items()}
own = {"caller_keys": ["ports"]}


def said(r):
    """The changes as lines: +key entry effect."""
    ch = r["changes"]
    return ch and (ch["opens"], [s + "%(key)s %(entry)s %(effect)s" % x for s, l in (("-", ch["removed"]), ("+", ch["added"])) for x in l])


PORTS = {"key": "ports", "shown": "ports", "callers": True}
code, r = check(PROJECT, settings=OWN, **own)
c("first", (code, r["ok"], r["errors"], r["others_keys"]), (200, True, [], [PORTS]))
c("all new", said(r), (True, ["+allow_domains allowed.example opens", "+allow_domains .wild.example opens", "+trusted.add b-only.example opens",
                              "+trusted.add git.example:22 opens", "+trusted.remove allowed.example none"]))
c("ceiling", r["over_ceiling"], [{"key": "allow_domains", "entry": ".wild.example", "whole": False, "by": ["y.wild.example"], "by_count": 1}])
r = check("# same\nports: {db: 1}\n" + PROJECT.replace("ports: {web: 8080}\n", "").replace("allowed.example, .wild", "ALLOWED.example., .wild"), PROJECT, OWN, **own)[1]
c("layout", (r["ok"], said(r)), (True, (False, [])))
r = check(PROJECT.replace(".wild.example]", "denied.example]"), PROJECT, OWN, **own)[1]
c("a change", (said(r), [(x["entry"], x["whole"]) for x in r["over_ceiling"]]),
  ((False, ["-allow_domains .wild.example closes", "+allow_domains denied.example none"]), [("denied.example", True)]))
HIDES = "allow_domains: [.wild.example]\ntrusted: {remove: [y.wild.example]}"
r = check("allow_domains: [.wild.example]", HIDES)[1]
c("less in the file, more in effect", (r["ok"], said(r)), (True, (True, ["-trusted.remove y.wild.example opens"])))
KEEPS = "projects: {shop: {trusted: {remove: [later.example, y.wild.example]}}}"
r = check("trusted: {add: [later.example, .wild.example, b-only.example]}", "{}", KEEPS)[1]
c("held back by the person", (said(r), r["held_back"]),
  ((True, ["+trusted.add later.example none", "+trusted.add .wild.example opens", "+trusted.add b-only.example opens"]),
   [{"key": "trusted.add", "entry": "later.example", "whole": True, "by": ["later.example"], "by_count": 1},
    {"key": "trusted.add", "entry": ".wild.example", "whole": False, "by": ["y.wild.example"], "by_count": 1}]))
c("nothing held back", (check(PROJECT, settings=OWN, **own)[1]["held_back"], check("[", settings=KEEPS)[1]["held_back"]), ([], None))
r = check("allow_domains: [.wild.example]", "allow_domains: [.wild.example, x.wild.example]")[1]
c("less in the file, the same in effect", said(r), (False, ["-allow_domains x.wild.example none"]))
r = check(PROJECT + '"\\u202Enope": 1\n', PROJECT, OWN, **own)[1]
c("unknown key", (r["ok"], r["errors"], r["others_keys"], r["changes"], r["over_ceiling"]),
  (False, ['config: "\\\\u{202e}nope": unknown key'.replace("\\\\", "\\")], [PORTS, {"key": "\u202enope", "shown": "\\u{202e}nope", "callers": False}], None, None))
r = check(PROJECT, PROJECT, '"\\u202Ex": 1', **own)[1]
c("unknown setting", (r["ok"], r["errors"][0].startswith("settings: \\u{202e}x: unknown field"), r["errors"][0].isascii(), r["changes"]), (False, True, True, None))
r = check(PROJECT, "schema: 9\n", OWN, **own)[1]
c("approved copy that does not read", (r["ok"], len(r["changes"]["added"]), bool(r["approved_error"])), (True, 5, True))
c("requests", [check("{}", settings_base64=None)[0], check("{}", project=None)[0], check("{}", project="a/b")[0], api("POST", "/v1/requests:check", b"[")[0], api("GET", "/v1/requests:check")[0]], [400, 400, 400, 400, 405])
full = "#" * (256 * 1024 - 4) + "\n{}\n"
c("three documents at the limit", (len(full), check(full, full, full)[1].get("ok")), (256 * 1024, True))
c("one byte more", check(full + "\n", full, full)[1].get("ok"), False)
c("nothing changed", ({k: v["applied"] for k, v in tenants().items()}, dns("a", "denied.example")), (row0, NX))
c.done("a first request: every entry new, with what it opens, .wild.example cut in part by y.wild.example; layout, case and the caller's own keys are no change; an entry the ceiling cuts opens nothing; dropping an entry of trusted.remove: opens; dropping one a wildcard covers: none; an unknown key, U+202E in it: not ok, escaped in the error and in the form to show; the rules in force stay")

# --- many checks at once leave room for an apply and a stop
c = Checks("api.check.busy")


class Slow:
    """A check of which the last byte arrives at `end`."""

    def __init__(self):
        body = json.dumps({"config_base64": b64("{}"), "settings_base64": b64("{}"), "project": "shop"}).encode()
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(SOCK)
        self.s.sendall(b"POST /v1/requests:check HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body) + body[:-1])

    def answered(self):
        self.s.settimeout(2)
        try:
            return int(self.s.recv(9999).split()[1])
        except socket.timeout:
            return None

    def end(self):
        self.s.sendall(b"}")
        return self.answered()


t0 = time.time()
slow = [Slow() for _ in range(40)]
c("apply, stop and start meanwhile", (apply("a", PROJECT, OWN, caller_keys=["ports"])[0], stop("c")[0], create("c")[0]), (200, 200, 201))
took = time.time() - t0
c("at once", took, lambda t: t < 0.7)
early = parallel([x.answered for x in slow])
c("beyond the places", (early.count(503), early.count(None)), (32, 8))
more = check("{}")
c("one more", (more[0], more[1].get("error")), (503, "too many checks at once"))
c("those with a place", [x.end() for x, e in zip(slow, early) if e is None], [200] * 8)
for x in slow:
    x.s.close()
c("room again", check("{}")[0], 200)
c.done("40 checks that send their last byte late: 32 answered 503 before that, 8 answered 200 after it; an apply, a stop and a create in the meantime took %.2f s together" % took)

c = Checks("api.rules.ceiling")
in_wild = [(dns(z, "y.wild.example"), tls(z, "y.wild.example"), probe(z, "http", GOOD, "80", "--host", "y.wild.example")) for z in "ab"]
c("denied inside an allowed wildcard", in_wild, lambda g: all(x[0] == NX and refused(x[1]) and refused(x[2]) for x in g))
c("the rest of the wildcard", [tls(z, "x.wild.example") for z in "ab"], lambda g: all(map(passes, g)))
c("denied, added by the person", (dns("b", "denied.example"), tls("b", "denied.example", ELSE)), lambda g: g[0] == NX and refused(g[1]))
c("without the ceiling", (apply("b", PROJECT, OWN.replace("y.wild.example, ", ""), trusted=True, caller_keys=["ports"])[0], dns("b", "y.wild.example")), (200, YES))
c.done(".wild.example allowed, y.wild.example in the ceiling: DNS, TLS and HTTP to it refused in both zones, x.wild.example passes; control without that ceiling entry: answered. denied.example stays refused although the person's own settings add it")

# --- a change of rules and the connections that are open
c = Checks("api.rules.connections")
TWO = "allow_domains: [allowed.example, later.example]"
apply("a", TWO)
keep, drop = Hold("a", "allowed.example"), Hold("a", "later.example")


def halves(name):
    """A request of which the end of the head is sent only after the rules changed."""
    p = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c",
                          "import socket,sys\ns=socket.create_connection(('%s',80),3)\ns.settimeout(5)\n"
                          "s.sendall(b'GET / HTTP/1.1\\r\\nHost: %s\\r\\n')\nprint('sent',flush=True)\nsys.stdin.readline()\n"
                          "try:\n s.sendall(b'\\r\\n'); print(len(s.recv(999)))\nexcept OSError: print(0)" % (GOOD, name)],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    return p


def upstream_saw(name):
    return open(OUT + "/servers.log").read().count("http host=%s\n" % name)


# a question of which the upstream's answer comes only after the rules changed
apply("a", TWO[:-1] + ", late.example]")
late = []
asking = threading.Thread(target=lambda: late.append(probe("a", "dns", GW["a"], "late.example", "--timeout", "3")))
asking.start()
time.sleep(0.6)
apply("a", TWO)
asking.join()
c("late, no longer allowed", late, [NX])
apply("a", TWO[:-1] + ", late.example]")
c("late, allowed again", dns("a", "late.example"), YES)
apply("a", TWO)

saw = [upstream_saw(n) for n in ("allowed.example", "later.example")]
half = halves("allowed.example"), halves("later.example")
time.sleep(0.3)
pid0 = api("GET", "/v1/status")[1]["started_unix"]
c("apply", apply("a", "allow_domains: [allowed.example, x.wild.example]")[0], 200)
time.sleep(0.3)
closed_line = sum("tenant=a" in l and "name=later.example" in l and "no longer allowed" in l for l in open(LOG))
half = [int(p.communicate("\n")[0]) for p in half]
c("half-sent requests", half, lambda g: g[0] > 0 and g[1] == 0)
c("reached the upstream", [upstream_saw(n) - was for n, was in zip(("allowed.example", "later.example"), saw)], [1, 0])
ends = keep.end(), drop.end()
c("ends", ends, lambda g: g[0] == ECHO and refused(g[1]))
c("closed at once", closed_line, 1)
c("new", (dns("a", "x.wild.example"), dns("a", "later.example")), (YES, NX))
c("no restart", api("GET", "/v1/status")[1]["started_unix"], pid0)
c.done("still allowed: '%s'; no longer allowed: '%s', closed when the rules were applied; a request begun before and finished after: reaches the upstream only for the name still allowed; a question answered upstream after its name was dropped: NXDOMAIN; no restart" % ends)

# --- documents that are refused change nothing
c = Checks("api.rules.invalid")
apply("a", "allow_domains: [allowed.example]")
h = Hold("a", "allowed.example")
row0 = {k: v for k, v in tenants()["a"].items() if k != "guard"}
OPEN = "allow_domains: [allowed.example, later.example]\n"
bad = [
    ("unknown key", rules(OPEN + "allow_ips: [192.0.2.1]"), 422), ("caller's key not named", rules(OPEN + "ports: {a: 1}"), 422),
    ("gateway's key claimed", rules(OPEN, caller_keys=["allow_domains"]), 422),
    ("not enforced yet", rules(OPEN + "allow_urls: [https://later.example/x]"), 422), ("secrets", rules(OPEN + "secrets: {}"), 422),
    ("duplicate key", rules(OPEN + "allow_domains: [later.example]"), 422), ("duplicate, escaped", rules(OPEN + '"allow\\x5fdomains": []'), 422),
    ("not YAML", rules(OPEN + "x: ["), 422), ("not UTF-8", rules(b"allow_domains: [later.example, \xff]"), 422),
    ("empty", rules(""), 422), ("two documents", rules(OPEN + "---\n" + OPEN), 422),
    ("last entry bad", rules("allow_domains: [later.example, '*']"), 422), ("bad trusted part", rules(OPEN + "trusted: {add: ['*.com']}"), 422),
    ("schema 2", rules("schema: 2\n" + OPEN), 422), ("too large", rules(OPEN + "#" * (256 * 1024)), 422),
    ("bad settings", rules(OPEN, "ceiling: {deny_domain: [later.example]}"), 422), ("duplicate in settings", rules(OPEN, "ceiling: {}\nceiling: {}"), 422),
    ("bracket nesting", rules("a: " + "[" * 260000), 422), ("nesting behind quotes", rules("a: " + "[ \"]\", " * 40000), 422), ("nesting behind comments", rules("a: " + "[ #]\n" * 50000), 422),
    ("alias bomb", rules("a: &a [%s]\nb: [%s]\n" % ("x," * 65000, "*a," * 43000)), 422), ("alias bomb in settings", rules(OPEN, "a: &a [%s]\nb: [%s]\n" % ("x," * 65000, "*a," * 43000)), 422),
    ("directives", rules("".join("%%TAG !a%d! b\n" % i for i in range(15000)) + "---\n" + OPEN), 422),
    ("no instance", rules(OPEN, instance=None), 400), ("no revision", rules(OPEN, if_revision=None), 400), ("another instance", rules(OPEN, instance="0" * 32), 409),
    ("older revision", rules(OPEN, if_revision=1), 409), ("revision 0", rules(OPEN, if_revision=0), 409), ("newer revision", rules(OPEN, if_revision=1 << 40), 409),
    ("U+202E as a key", rules('"\\u202Ex": 1'), 422), ("in settings", rules(OPEN, '"\\u202Ex": 1'), 422), ("in the request", rules(OPEN, **{"\u202ex": 1}), 400),
    ("no settings", rules(OPEN, settings_base64=None), 400), ("no trusted", rules(OPEN, trusted=None), 400), ("trusted as text", rules(OPEN, trusted="false"), 400),
    ("not base64", rules(OPEN, config_base64="%%"), 400), ("unknown field", rules(OPEN, force=True), 400), ("project", rules(OPEN, project="a/b"), 400),
    ("duplicate field", json.dumps(rules(OPEN)).replace("{", '{"trusted": true, ', 1).encode(), 400),
    ("body too large", b"x" * (1536 * 1024 + 1), 413), ("not JSON", b"\x00", 400),
]
got, reasons, slowest, at = [], [], 0, now("a")
for what, body, want in bad:
    if isinstance(body, dict):
        body = {**at, **body}
        body.pop({"no instance": "instance", "no revision": "if_revision"}.get(what), None)
        body = json.dumps(body).encode()
    t0 = time.time()
    code, b = api("PUT", "/v1/tenants/a/rules", body)
    slowest = max(slowest, time.time() - t0)
    if code == 422:
        r = check(None, **{k: v for k, v in json.loads(body).items() if k not in ("trusted", "instance", "if_revision")})
        reasons.append((what, [b["error"]], [e + "; nothing applied" for e in r[1]["errors"]], r[1]["ok"]))
    got.append("%s %d" % (what, code))
    c(what, (code, all(" " <= x <= "~" for x in b.get("error", "\n"))), (want, True))
    c(what + ": verdict", (dns("a", "allowed.example"), dns("a", "later.example")), (YES, NX))
c("slowest answer", slowest, lambda t: t < 2)
c("short body", raw(b"PUT /v1/tenants/a/rules HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}")[0], 400)
c("chunked", raw(b"PUT /v1/tenants/a/rules HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")[0], 411)
c("row", {k: v for k, v in tenants()["a"].items() if k != "guard"}, row0)
c("connection", h.end(), ECHO)
c.done(", ".join(got) + "; after each one the old verdicts hold (allowed.example answered, later.example not), the revision is the old one and the open connection works")

c = Checks("api.check.agrees")
c("reasons", [x for x in reasons if x[1] != x[2] or x[3]], [])
c("compared", len(reasons), lambda n: n >= 15)
c("a good one", (check(OPEN)[1]["ok"], apply("a", OPEN)[0]), (True, 200))
c.done("%d refused documents: the check gives the reason the apply gives, for each; a document it accepts is applied" % len(reasons))

# --- concurrent applies: decided on the same revision, one is carried out
c = Checks("api.rules.concurrent")
SETS = ["allow_domains: [allowed.example, x.wild.example]", "allow_domains: [later.example, y.wild.example]"]
PAD = "\nports: [%s]\n" % ("a," * 120000)  # takes the reader some milliseconds
NAMES = ("allowed.example", "x.wild.example", "later.example", "y.wild.example")
out = []
for _ in range(3):
    at = now("a")
    rs = parallel([lambda i=i: (i % 2, apply("a", SETS[i % 2] + PAD, caller_keys=["ports"], **at)) for i in range(24)])
    won = [(i, r[1]["revision"]) for i, r in rs if r[0] == 200]
    c("one carried out", (len(won), {r[0] for _, r in rs}), (1, {200, 409}))
    c("in force", now("a")["if_revision"], won[0][1])
    out.append([dns("a", n) == YES for n in NAMES])
    c("that set, whole", out[-1], [[True, True, False, False], [False, False, True, True]][won[0][0]])
at = now("a")
ok = [apply("a", SETS[i], **now("a"))[0] for i in (0, 1, 0)]
c("one after the other", (ok, apply("a", SETS[1], **at)[0], dns("a", "later.example")), ([200] * 3, 409, NX))
c.done("3 times 24 at once on the same revision, two sets: one 200 and 23 times 409 each time, the set answered with 200 is in force, whole: %s; one after the other, each with the revision before it: 200" % out)

# --- a decision that arrives late is not carried out on what came since
c = Checks("api.rules.late")
WIDE, NARROW = "allow_domains: [allowed.example, later.example]", "allow_domains: [allowed.example]"


class Late:
    """An apply of which the last byte arrives at `end`."""

    def __init__(self, z, config):
        body = json.dumps(rules(config, **now(z))).encode()
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(SOCK)
        self.s.sendall(b"PUT /v1/tenants/%s/rules HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % (z.encode(), len(body)) + body[:-1])
        self.last = body[-1:]

    def end(self):
        self.s.sendall(self.last)
        return int(self.s.recv(999).split()[1])


apply("a", NARROW)
late = Late("a", WIDE)
c("narrower first", apply("a", NARROW)[0], 200)
c("wide body ends after it", (late.end(), dns("a", "later.example")), (409, NX))
# both under way: whichever is first, the one answered with 200 is in force
order = []
for wide_first in (True, False) * 4:
    apply("a", NARROW)
    at = now("a")
    fs = [lambda: apply("a", WIDE + PAD, caller_keys=["ports"], **at)[0], lambda: time.sleep(0.004 if wide_first else 0) or apply("a", NARROW, **at)[0]]
    got = parallel(fs)
    c("at once", sorted(got), [200, 409])
    c("in force", dns("a", "later.example"), YES if got[0] == 200 else NX)
    order.append("wide" if got[0] == 200 else "narrow")
create("b")
apply("b", WIDE)
late, old = Late("b", WIDE), now("b")
delete("b")
r = create("b")
c("another instance", (r[0], r[1]["instance"] != old["instance"]), (201, True))
c("body ends after delete and create", (late.end(), dns("b", "later.example")), (409, NX))
c("whole request after it", (apply("b", WIDE, **old)[0], apply("b", WIDE, instance=old["instance"])[0], dns("b", "later.example")), (409, 409, NX))
c("old stop, old delete", [api(m, "/v1/tenants/b" + p, {"instance": old["instance"]})[0] for m, p in (("POST", "/stop"), ("DELETE", ""))], [409, 409])
# really queued: the delete waits for 20 open connections, create and apply behind it
apply("b", WIDE)
flood = subprocess.Popen(["ip", "netns", "exec", "zone-b", "python3", "-c",
                          "import socket,time\nl=[socket.create_connection(('%s',443)) for _ in range(20)]\nprint('open',flush=True)\ntime.sleep(30)" % GOOD], stdout=subprocess.PIPE, text=True)
flood.stdout.readline()
old = now("b")
queued = parallel([lambda: api("DELETE", "/v1/tenants/b", {"instance": old["instance"]})[0], lambda: time.sleep(0.05) or create("b")[0],
                   lambda: time.sleep(0.1) or apply("b", WIDE, **old)[0]])
flood.kill()
c("queued behind delete and create", (queued, dns("b", "later.example")), ([200, 201, 409], NX))
apply("b", WIDE)
old = now("b")
stop("b")
r = create("b")
c("stopped and started", (r[0], apply("b", WIDE, **old)[0], dns("b", "later.example")), (201, 409, NX))
c.done("refused with 409 and nothing opened: a wide apply whose body ends after a narrower one was answered; one for a tenant deleted (or stopped) and made again, whether sent, ended or queued before that; an old stop and delete. Both under way: only one 200, and that one is in force (%s)" % ", ".join(order))

# --- costly documents of one tenant and the others
c = Checks("api.rules.costly")
apply("b", "allow_domains: [allowed.example]")
size = 256 * 1024
costly = [WIDE + "\nports: " + "[" * 90 + "a," * ((size - 300) // 2) + "]" * 90, WIDE + "\nports:\n" + "- ? \n" * ((size - 100) // 5),
          "ports: " + "[" * 240 + "a," * ((size - 300) // 2), "a: " + "[" * 260000, "a: &a [%s]\nb: [%s]\n" % ("x," * 65000, "*a," * 43000),
          WIDE + "\nports:\n" + "".join(" %d.5:\n" % i for i in range(27000)), WIDE + "\nports:\n" + "".join(" ? - %d.5\n" % i for i in range(20000))]
busy, codes, checks = [True], [], []


def feed(d, z):
    while busy:
        if z == "check":
            checks.append(check(d, d, caller_keys=["ports"])[0])
        else:
            codes.append(apply(z, d, caller_keys=["ports"])[0])


feeders = [threading.Thread(target=feed, args=(d, z)) for d in costly for z in ("a", "a", "c", "check")]
for t in feeders:
    t.start()
answers, waits = [], []
for i in range(12):
    t0 = time.time()
    answers.append(dns("b", "allowed.example"))
    r = apply("b", ["allow_domains: [allowed.example]", "allow_domains: [allowed.example, x.wild.example]"][i % 2])[0]
    waits.append(time.time() - t0)
    c("b's apply", r, 200)
busy.clear()
for t in feeders:
    t.join()
rss = next(int(l.split()[1]) // 1024 for l in open("/proc/%d/status" % gw.pid) if l.startswith("VmHWM"))
c("b's DNS", answers, [YES] * 12)
c("slowest of b", max(waits), lambda t: t < 1)
c("theirs were read", (codes.count(200) > 0, codes.count(422) > 0, set(codes) <= {200, 409, 422}), (True, True, True))
c("checks", set(checks), {200})
c("memory at most, MiB", rss, lambda m: m < 600)
c.done("%d callers applying the costliest documents to a and c, or checking them, without a pause (%d applies, %d checks answered): b's DNS answers every time, a question and an apply of b together take at most %.2f s; the service's memory stayed under %d MiB" % (len(feeders), len(codes), len(checks), max(waits), rss))

# --- a refused address added by a reload
c = Checks("api.deny.reload")
apply("a", "allow_domains: [allowed.example, denied.example]")


class Two:
    """From zone a: a TLS connection to `name`, open, and an HTTP request half sent; both go on at `end`."""

    def __init__(self, name, ip):
        code = """import socket,ssl,sys
h=socket.create_connection(("%s",80),3); h.settimeout(5); h.sendall(b"GET / HTTP/1.1\\r\\n")
x=ssl.create_default_context(); x.check_hostname=False; x.verify_mode=0
t=x.wrap_socket(socket.create_connection(("%s",443),3),server_hostname="%s"); t.settimeout(5); t.recv(200)
print("ready",flush=True); sys.stdin.readline()
def go(s,d):
    try: s.sendall(d); return len(s.recv(400))>0
    except OSError: return False
print(go(h,b"Host: %s\\r\\n\\r\\n"), go(t,b"ping\\n"))
""" % (ip, ip, name, name)
        self.p = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.p.stdout.readline()

    def end(self):
        return self.p.communicate("\n", timeout=20)[0].strip()


def reload(extra):
    config("managed", extra)
    gw.send_signal(signal.SIGHUP)
    time.sleep(0.5)


hit, control = Two("denied.example", ELSE), Two("allowed.example", GOOD)
saw = upstream_saw("denied.example")
reload("deny: [%s]\n" % ELSE)
c("reload", api("GET", "/v1/status")[1]["last_reload"]["ok"], True)
c("closed at once", sum("name=denied.example" in l and "to=%s:443" % ELSE in l and "no longer allowed" in l for l in open(LOG)), 1)
ends = hit.end(), control.end()
c("half-sent, open", ends, ("False False", "True True"))
c("reached the upstream", upstream_saw("denied.example") - saw, 0)
c("new", (dns("a", "denied.example"), dns("a", "allowed.example")), (NX, YES))
reload("")
c("allowed again", tls("a", "denied.example", ELSE), lambda g: g.startswith("ok server elsewhere"))
c.done("%s added to deny: an open TLS connection to it is closed at once, a request half sent before never reaches it; the same two to %s go on; after another reload without it: passes" % (ELSE, GOOD))

# --- stop
c = Checks("api.tenant.stop")
for z in "ab":
    apply(z, "allow_domains: [allowed.example]")
ha, hb = Hold("a", "allowed.example"), Hold("b", "allowed.example")
r = stop("b")
c("stop", (r[0], r[1].get("state"), r[1].get("rules"), r[1].get("applied")), (200, "stopped", False, None))
c("again", stop("b")[0], 200)
c("rules refused", apply("b", "allow_domains: [allowed.example]")[0], 409)
c("b", (dns("b", "allowed.example"), tls("b", "allowed.example")), lambda g: all(map(refused, g)))
c("status", api("GET", "/v1/status")[1], lambda s: s["state"] == "running" and s["tenants"]["stopped"] == 1)
ends = ha.end(), hb.end()
c("ends", ends, lambda g: g[0] == ECHO and refused(g[1]))
r = create("b")
c("start", (r[0], r[1].get("rules")), (201, False))
c("closed again", (dns("b", "allowed.example"), tls("b", "allowed.example")), lambda g: g[0] == NX and refused(g[1]))
c("rules", (apply("b", "allow_domains: [allowed.example]")[0], dns("b", "allowed.example")), (200, YES))
# a start that fails (its interface has another MAC) leaves it stopped, and it can start later
stop("b")
subprocess.run(["ip", "-n", "gwt-b", "link", "set", "lan0", "address", "02:00:5e:10:02:99"], check=True)
c("failed start", create("b")[0], 500)
c("still stopped", (tenants()["b"]["state"], ns_exists("b"), apply("b", OPEN)[0]), ("stopped", False, 409))
subprocess.run(["ip", "-n", "gw-parked", "link", "set", "gx02005e100299", "address", "02:00:5e:10:02:01"], check=True)
c("start after that", (create("b")[0], dns("b", "allowed.example")), (201, NX))
# at once, with questions in flight: the upstream never answers slow.example
flood = subprocess.Popen(["ip", "netns", "exec", "zone-b", "python3", "-c",
                          "import socket,time\ns=socket.socket(2,2)\nq=bytes.fromhex('5a5a01000001000000000000')+b'\\x04slow\\x07example\\0\\0\\1\\0\\1'\n"
                          "t=time.time()\nwhile time.time()-t<6:\n  s.sendto(q,('10.100.2.1',53)); time.sleep(.0005)"], stderr=subprocess.DEVNULL)
codes = []
for _ in range(4):
    apply("b", "allow_domains: [slow.example]")
    time.sleep(0.3)
    codes += [stop("b")[0], create("b")[0]]
flood.kill()
c("stop and start under load", codes, [200, 201] * 4)
c("closed after that", dns("b", "allowed.example"), NX)
c.done("b stopped: its connection '%s', DNS and TLS answer nothing, rules are refused (409); a's connection '%s'. Created again: closed until rules are applied; a start that fails leaves it stopped" % (ends[1], ends[0]))

# --- delete, alone and against an apply
c = Checks("api.tenant.delete")
apply("b", "allow_domains: [allowed.example]")
ha, hb = Hold("a", "allowed.example"), Hold("b", "allowed.example")
c("delete", delete("b"), (200, {"name": "b", "deleted": True}))
ends = ha.end(), hb.end()
c("ends", ends, lambda g: g[0] == ECHO and refused(g[1]))
c("again", (delete("b")[0], ns_exists("b"), sorted(tenants())), (404, False, ["a", "c"]))
parked = subprocess.run("ip -n gw-parked -o link show gx02005e100201", shell=True, capture_output=True, text=True).stdout
c("parked", "state DOWN" in parked, True)
ha = Hold("a", "allowed.example")
seen, kinds = [], set()
for i in range(12):
    if create("b")[0] != 201:
        seen.append("not created")
    seen_b = now("b")
    it = {"instance": seen_b["instance"]}
    end = (lambda: api("DELETE", "/v1/tenants/b", it)[0]) if i % 3 else (lambda: api("POST", "/v1/tenants/b/stop", it)[0])
    fs = [lambda: apply("b", "allow_domains: [allowed.example]", **seen_b)[0] for _ in range(6)]
    fs.insert(i % 7, end)
    got = parallel(fs)
    kinds |= set(got)
    if got.pop(i % 7) != 200 or not set(got) <= {200, 404, 409} or got.count(200) > 1:
        seen.append(got)
    after = dns("b", "allowed.example")
    if not refused(after):
        seen.append("open after: " + after)
    if i % 3 == 0:
        delete("b")
    if ns_exists("b") or "b" in tenants():
        seen.append("left behind")
    # the same name again starts closed, whatever was applied before
    create("b")
    if dns("b", "allowed.example") != NX:
        seen.append("not closed when made again")
    delete("b")
c("races", seen, [])
c("a's connection through all of it", ha.end(), ECHO)
c.done("b deleted: its connection '%s', a's '%s'; interface parked down. 12 rounds of 6 applies against a delete or a stop: answers %s, never open afterwards, closed when made again; a's connection works throughout" % (ends[1], ends[0], sorted(kinds)))

# --- a caller that hangs up
c = Checks("api.client.gone")
body = json.dumps(wire("b")).encode()
s = socket.socket(socket.AF_UNIX)
s.connect(SOCK)
s.sendall(b"PUT /v1/tenants/b HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
s.close()
for _ in range(50):
    if tenants().get("b", {}).get("state") == "up":
        break
    time.sleep(0.1)
c("created", tenants().get("b", {}).get("state"), "up")
c("usable", (apply("b", "allow_domains: [allowed.example]")[0], dns("b", "allowed.example")), (200, YES))
c.done("a create whose caller left at once runs to its end; the tenant is whole")

# --- who may write
c = Checks("api.socket.unauthorised")
code = ("import socket,sys\ns=socket.socket(1)\ntry:\n s.connect('%s')\nexcept OSError as e:\n print(type(e).__name__); sys.exit()\n"
        "s.sendall(b'DELETE /v1/tenants/a HTTP/1.1\\r\\n\\r\\n' if len(sys.argv)>1 else b'GET /v1/version HTTP/1.1\\r\\n\\r\\n')\nprint(s.recv(99).split()[1].decode())" % SOCK)


def as_nobody(groups, *args):
    return subprocess.run(["setpriv", "--reuid", "65534", "--regid", "65534", *groups, "python3", "-c", code, *args],
                          capture_output=True, text=True).stdout.strip()


mode = subprocess.run(["stat", "-c", "%a %U:%G", SOCK], capture_output=True, text=True).stdout.strip()
c("mode", mode, "660 root:sekimore-gw-admin")
c("read", as_nobody(["--clear-groups"]), "PermissionError")
c("write", as_nobody(["--clear-groups"], "write"), "PermissionError")
c("control: in the group", as_nobody(["--groups", str(GID)]), "200")
c("a", (tenants()["a"]["state"], tenants()["a"]["rules"]), ("up", True))
c.done("socket %s: a user outside the group cannot connect to read or to write; the same user in the group can" % mode)

# --- never from a wire
c = Checks("api.managed.not-on-wire")
drops0 = tenants()["a"]["guard"]["in_drop"]
req = "PUT /v1/tenants/a/rules HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Length: 2\\r\\n\\r\\n{}"
tries = {"%s:%s" % (ip, p): probe("a", "raw", ip, str(p), "--data", req) for ip, p in
         [(GW["a"], 53), (GW["a"], 80), (GW["a"], 443), (GW["a"], 8080), (GW["a"], 15001), (GW["b"], 80), ("127.0.0.1", 80), ("198.51.100.1", 80)]}
c("answers", tries, lambda t: all(map(refused, t.values())))
c("they arrived", tenants()["a"]["guard"]["in_drop"] - drops0, lambda n: n >= 4)
ss = subprocess.run("ss -Hltunp; for t in a b c; do ip netns exec gwt-$t ss -Hltunp; done", shell=True, capture_output=True, text=True).stdout
ports = sorted({l.split()[4] for l in ss.splitlines() if "sekimore-gw" in l})
c("listeners", ports, sorted(g + p for g in GW.values() for p in (":53", ":15001")))
c("a", (dns("a", "allowed.example"), tenants()["a"]["rules"]), (YES, True))
c.done("the same request from zone a to the gateway's addresses gets no answer; the service listens on IP only at %s" % ports)

# --- a reload leaves the tenants of the API alone; a restart starts with none
c = Checks("api.managed.reload")
h = Hold("a", "allowed.example")
before = {k: (v["state"], v["applied"]) for k, v in tenants().items()}
config("managed", "deny: [203.0.113.0/24]\n")
gw.send_signal(signal.SIGHUP)
time.sleep(0.5)
c("reload", api("GET", "/v1/status")[1]["last_reload"]["ok"], True)
c("rows", {k: (v["state"], v["applied"]) for k, v in tenants().items()}, before)
c("connection", h.end(), ECHO)
config("managed", "tenants: [{name: a}]\n")
gw.send_signal(signal.SIGHUP)
time.sleep(0.5)
lr = api("GET", "/v1/status")[1]["last_reload"]
c("tenants in the file", lr["ok"], False)
c("dns", dns("a", "allowed.example"), YES)
config("managed")
c.done("tenants, rules and an open connection stay across a reload; a file with tenants in this mode is refused")

c = Checks("api.managed.not-persisted")
apply("a", "allow_domains: [allowed.example, marker-7f3a.example]")
gw.kill()
gw.wait()
down = dns("a", "allowed.example"), tls("a", "allowed.example")
c("while down", down, lambda g: all(map(refused, g)))
hits = subprocess.run("grep -rlaF marker-7f3a /etc /var /run /tmp /usr/lib/sekimore-gw --exclude-dir=proc 2>/dev/null",
                      shell=True, capture_output=True, text=True).stdout.split()
c("on disk", hits, [])
gw = start()
c("tenants", tenants(), {})
c("before create", dns("a", "allowed.example"), refused)
r = create("a")
c("create", (r[0], r[1].get("rules")), (201, False))
c("closed", (dns("a", "allowed.example"), tls("a", "allowed.example")), lambda g: g[0] == NX and refused(g[1]))
c("rules", (apply("a", "allow_domains: [allowed.example]")[0], dns("a", "allowed.example")), (200, YES))
c.done("after kill -9: no file under /etc, /var, /run or /tmp holds the rules; the new start has no tenants, the zone reaches nothing (%s); created again it is closed until rules are applied" % down[0])
gw.terminate()
gw.wait()
sys.exit(1 if fails else 0)
