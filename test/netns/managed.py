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


def apply(z, *a, **k):
    return api("PUT", "/v1/tenants/%s/rules" % z, rules(*a, **k))


def check(config, approved=None, settings=SETTINGS, **over):
    r = {"config_base64": b64(config), "settings_base64": b64(settings)}
    if approved is not None:
        r["approved_base64"] = b64(approved)
    r.update(over)
    return api("POST", "/v1/requests:check", r)


def tenants():
    return {t["name"]: t for t in api("GET", "/v1/tenants")[1]["tenants"]}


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
codes = [api("PUT", "/v1/tenants/b", wire("b")), api("DELETE", "/v1/tenants/a"), api("POST", "/v1/tenants/a/stop"),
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
c("tenants", api("GET", "/v1/tenants"), (200, {"tenants": []}))
st = api("GET", "/v1/status")[1]
c("status", (st["state"], st["tenants"]), ("running", {"total": 0, "up": 0, "stopped": 0, "failed": 0}))
c("unknown tenant", [apply("a", "{}")[0], api("POST", "/v1/tenants/a/stop")[0]], [404, 404])
c("zones", (dns("a", "allowed.example"), tls("a", "allowed.example"), dns("b", "allowed.example")),
  lambda g: all(map(refused, g)))
c("left namespaces", (ns_exists("a"), ns_exists("b")), (True, True))
c("delete them", [api("DELETE", "/v1/tenants/" + z)[0] for z in "aabb"], [200, 404, 200, 404])
c("gone", (ns_exists("a"), ns_exists("b")), (False, False))
c.done("no tenants: %s; rules and stop: 404; the zones reach nothing; namespaces left by the run before are deleted by name, a second time 404" % st["tenants"])

# --- one tenant, closed until it has rules
c = Checks("api.tenant.closed")
r = api("PUT", "/v1/tenants/a", wire("a", label="shop.sandbox"))
c("create", (r[0], r[1].get("state"), r[1].get("rules"), r[1].get("detail"), r[1].get("label")),
  (201, "up", False, "no rules yet", "shop.sandbox"))
closed = (dns("a", "allowed.example"), tls("a", "allowed.example"), probe("a", "http", GOOD, "80", "--host", "allowed.example"),
          probe("a", "tcp", GIT, "22"))
c("closed", closed, lambda g: g[0] == NX and all(map(refused, g[1:])))
c("again", api("PUT", "/v1/tenants/a", wire("a", label="shop.sandbox"))[0], 200)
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
    ("body on delete", "DELETE", "/v1/tenants/a", {}, 400),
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
made = parallel([lambda: api("PUT", "/v1/tenants/b", wire("b"))[0], lambda: api("PUT", "/v1/tenants/c", wire("c"))[0]])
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
code, r = check(PROJECT, settings=OWN, **own)
c("first", (code, r["ok"], r["errors"], r["others_keys"], r["changes"]["removed"]), (200, True, [], ["ports"], []))
c("all new", ["%(key)s %(entry)s" % x for x in r["changes"]["added"]],
  ["allow_domains allowed.example", "allow_domains .wild.example", "trusted.add b-only.example", "trusted.add git.example:22", "trusted.remove allowed.example"])
c("ceiling", r["over_ceiling"], [{"key": "allow_domains", "entry": ".wild.example", "whole": False, "by": ["y.wild.example"], "by_count": 1}])
r = check("# same\nports: {db: 1}\n" + PROJECT.replace("ports: {web: 8080}\n", "").replace("allowed.example, .wild", "ALLOWED.example., .wild"), PROJECT, OWN, **own)[1]
c("layout", (r["ok"], r["changes"]), (True, {"added": [], "removed": []}))
r = check(PROJECT.replace(".wild.example]", "denied.example]"), PROJECT, OWN, **own)[1]
c("a change", (r["changes"], [(x["entry"], x["whole"]) for x in r["over_ceiling"]]),
  ({"removed": [{"key": "allow_domains", "entry": ".wild.example"}], "added": [{"key": "allow_domains", "entry": "denied.example"}]}, [("denied.example", True)]))
r = check(PROJECT + "nope: 1\n", PROJECT, OWN, **own)[1]
c("unknown key", (r["ok"], r["errors"], r["others_keys"], r["changes"], r["over_ceiling"]), (False, ['config: "nope": unknown key'], ["ports", "nope"], None, None))
r = check(PROJECT, "schema: 9\n", OWN, **own)[1]
c("approved copy that does not read", (r["ok"], len(r["changes"]["added"]), bool(r["approved_error"])), (True, 5, True))
c("requests", [check("{}", settings_base64=None)[0], api("POST", "/v1/requests:check", b"[")[0], api("GET", "/v1/requests:check")[0]], [400, 400, 405])
full = "#" * (256 * 1024 - 4) + "\n{}\n"
c("three documents at the limit", (len(full), check(full, full, full)[1].get("ok")), (256 * 1024, True))
c("one byte more", check(full + "\n", full, full)[1].get("ok"), False)
c("nothing changed", ({k: v["applied"] for k, v in tenants().items()}, dns("a", "denied.example")), (row0, NX))
c.done("a first request: every entry new, .wild.example cut in part by y.wild.example; layout, case and the caller's own keys are no change; .wild.example replaced by denied.example: one removed, one added, wholly over the ceiling; an unknown key: not ok, no difference given; the rules in force stay")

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
    ("no settings", rules(OPEN, settings_base64=None), 400), ("no trusted", rules(OPEN, trusted=None), 400), ("trusted as text", rules(OPEN, trusted="false"), 400),
    ("not base64", rules(OPEN, config_base64="%%"), 400), ("unknown field", rules(OPEN, force=True), 400), ("project", rules(OPEN, project="a/b"), 400),
    ("duplicate field", json.dumps(rules(OPEN)).replace("{", '{"trusted": true, ', 1).encode(), 400),
    ("body too large", b"x" * (1536 * 1024 + 1), 413), ("not JSON", b"\x00", 400),
]
got, reasons = [], []
for what, body, want in bad:
    code, b = api("PUT", "/v1/tenants/a/rules", body)
    if code == 422:
        r = api("POST", "/v1/requests:check", {k: v for k, v in body.items() if k not in ("project", "trusted")})[1]
        reasons.append((what, [b["error"]], [e + "; nothing applied" for e in r["errors"]], r["ok"]))
    got.append("%s %d" % (what, code))
    c(what, (code, "error" in b and "\n" not in b["error"]), (want, True))
    c(what + ": verdict", (dns("a", "allowed.example"), dns("a", "later.example")), (YES, NX))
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

# --- concurrent applies
c = Checks("api.rules.concurrent")
SETS = ["allow_domains: [allowed.example, x.wild.example]", "allow_domains: [later.example, y.wild.example]"]
rs = parallel([lambda i=i: (i % 2, apply("a", SETS[i % 2])) for i in range(24)])
c("codes", {r[1][0] for r in rs}, {200})
revs = {r[1][1]["revision"]: r[0] for r in rs}
c("revisions", len(revs), 24)
last = max(revs)
c("in force", tenants()["a"]["applied"]["revision"], last)
verdicts = [dns("a", n) == YES for n in ("allowed.example", "x.wild.example", "later.example", "y.wild.example")]
c("one set, whole", verdicts, [[True, True, False, False], [False, False, True, True]][revs[last]])
c.done("24 at once, two different sets: all 200 with their own revision; in force is the last one (%d), whole: %s" % (last, verdicts))

# --- stop
c = Checks("api.tenant.stop")
for z in "ab":
    apply(z, "allow_domains: [allowed.example]")
ha, hb = Hold("a", "allowed.example"), Hold("b", "allowed.example")
r = api("POST", "/v1/tenants/b/stop")
c("stop", (r[0], r[1].get("state"), r[1].get("rules"), r[1].get("applied")), (200, "stopped", False, None))
c("again", api("POST", "/v1/tenants/b/stop")[0], 200)
c("rules refused", apply("b", "allow_domains: [allowed.example]")[0], 409)
c("b", (dns("b", "allowed.example"), tls("b", "allowed.example")), lambda g: all(map(refused, g)))
c("status", api("GET", "/v1/status")[1], lambda s: s["state"] == "running" and s["tenants"]["stopped"] == 1)
ends = ha.end(), hb.end()
c("ends", ends, lambda g: g[0] == ECHO and refused(g[1]))
r = api("PUT", "/v1/tenants/b", wire("b"))
c("start", (r[0], r[1].get("rules")), (201, False))
c("closed again", (dns("b", "allowed.example"), tls("b", "allowed.example")), lambda g: g[0] == NX and refused(g[1]))
c("rules", (apply("b", "allow_domains: [allowed.example]")[0], dns("b", "allowed.example")), (200, YES))
# a start that fails (its interface has another MAC) leaves it stopped, and it can start later
api("POST", "/v1/tenants/b/stop")
subprocess.run(["ip", "-n", "gwt-b", "link", "set", "lan0", "address", "02:00:5e:10:02:99"], check=True)
c("failed start", api("PUT", "/v1/tenants/b", wire("b"))[0], 500)
c("still stopped", (tenants()["b"]["state"], ns_exists("b"), apply("b", OPEN)[0]), ("stopped", False, 409))
subprocess.run(["ip", "-n", "gw-parked", "link", "set", "gx02005e100299", "address", "02:00:5e:10:02:01"], check=True)
c("start after that", (api("PUT", "/v1/tenants/b", wire("b"))[0], dns("b", "allowed.example")), (201, NX))
# at once, with questions in flight: the upstream never answers slow.example
flood = subprocess.Popen(["ip", "netns", "exec", "zone-b", "python3", "-c",
                          "import socket,time\ns=socket.socket(2,2)\nq=bytes.fromhex('5a5a01000001000000000000')+b'\\x04slow\\x07example\\0\\0\\1\\0\\1'\n"
                          "t=time.time()\nwhile time.time()-t<6:\n  s.sendto(q,('10.100.2.1',53)); time.sleep(.0005)"], stderr=subprocess.DEVNULL)
codes = []
for _ in range(4):
    apply("b", "allow_domains: [slow.example]")
    time.sleep(0.3)
    codes += [api("POST", "/v1/tenants/b/stop")[0], api("PUT", "/v1/tenants/b", wire("b"))[0]]
flood.kill()
c("stop and start under load", codes, [200, 201] * 4)
c("closed after that", dns("b", "allowed.example"), NX)
c.done("b stopped: its connection '%s', DNS and TLS answer nothing, rules are refused (409); a's connection '%s'. Created again: closed until rules are applied; a start that fails leaves it stopped" % (ends[1], ends[0]))

# --- delete, alone and against an apply
c = Checks("api.tenant.delete")
apply("b", "allow_domains: [allowed.example]")
ha, hb = Hold("a", "allowed.example"), Hold("b", "allowed.example")
c("delete", api("DELETE", "/v1/tenants/b"), (200, {"name": "b", "deleted": True}))
ends = ha.end(), hb.end()
c("ends", ends, lambda g: g[0] == ECHO and refused(g[1]))
c("again", (api("DELETE", "/v1/tenants/b")[0], ns_exists("b"), sorted(tenants())), (404, False, ["a", "c"]))
parked = subprocess.run("ip -n gw-parked -o link show gx02005e100201", shell=True, capture_output=True, text=True).stdout
c("parked", "state DOWN" in parked, True)
ha = Hold("a", "allowed.example")
seen, kinds = [], set()
for i in range(12):
    if api("PUT", "/v1/tenants/b", wire("b"))[0] != 201:
        seen.append("not created")
    end = (lambda: api("DELETE", "/v1/tenants/b")[0]) if i % 3 else (lambda: api("POST", "/v1/tenants/b/stop")[0])
    fs = [lambda: apply("b", "allow_domains: [allowed.example]")[0] for _ in range(6)]
    fs.insert(i % 7, end)
    got = parallel(fs)
    kinds |= set(got)
    if got[i % 7] != 200 or not set(got) <= {200, 404, 409}:
        seen.append(got)
    after = dns("b", "allowed.example")
    if not refused(after):
        seen.append("open after: " + after)
    if i % 3 == 0:
        api("DELETE", "/v1/tenants/b")
    if ns_exists("b") or "b" in tenants():
        seen.append("left behind")
    # the same name again starts closed, whatever was applied before
    api("PUT", "/v1/tenants/b", wire("b"))
    if dns("b", "allowed.example") != NX:
        seen.append("not closed when made again")
    api("DELETE", "/v1/tenants/b")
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
r = api("PUT", "/v1/tenants/a", wire("a"))
c("create", (r[0], r[1].get("rules")), (201, False))
c("closed", (dns("a", "allowed.example"), tls("a", "allowed.example")), lambda g: g[0] == NX and refused(g[1]))
c("rules", (apply("a", "allow_domains: [allowed.example]")[0], dns("a", "allowed.example")), (200, YES))
c.done("after kill -9: no file under /etc, /var, /run or /tmp holds the rules; the new start has no tenants, the zone reaches nothing (%s); created again it is closed until rules are applied" % down[0])
gw.terminate()
gw.wait()
sys.exit(1 if fails else 0)
