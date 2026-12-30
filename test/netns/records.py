#!/usr/bin/env python3
"""The rows of the records: what the service writes down about each tenant, read through the API
and the CLI, with the zones as the ones that fill it. Run by run.sh after managed.py, which leaves
the wires of a, b and c parked and no service. Standard library only.

  records.py OUT_DIR GW_LOG
"""

import glob
import json
import os
import shutil
import socket
import subprocess
import threading
import time

from harness import *

DIR = "/var/lib/sekimore-gw/records"
SEEN = "allow_domains: [allowed.example]"


def page(stream, **q):
    q = "&".join("%s=%s" % x for x in q.items())
    return api("GET", "/v1/records/" + stream + ("?" + q if q else ""))


def source(z):
    """The tenant of that name that is there, or the last one."""
    return page("tenant/%s/dns" % z, limit=1)[1]["source"]


def streams():
    """By `tenant/<name>/<stream>`, of the source above."""
    out, last = {}, {}
    for s in api("GET", "/v1/records")[1]["streams"]:
        z = s["tenant"]
        if z and s["source"] != last.setdefault(z, source(z)):
            continue
        out["%s/%s" % ("tenant/" + z if z else s["source"], s["stream"])] = s
    return out


def seen(z, verdict):
    return [r for r in every("tenant/%s/first" % z) if r.get("verdict") == verdict]


def every(stream):
    out, after = [], 0
    while after is not None:
        p = page(stream, after=after, limit=1000)[1]
        out += p["records"]
        after = p["next"]
    return out


def tail(stream):
    """What is there after the old lines the restart row put in."""
    return [r for r in every(stream) if r["event"] != "old"]


def until(f, secs=10):
    """Records are written a moment after what they are about."""
    end = time.time() + secs
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(0.1)
    return f()


def pick(r, *keys):
    return tuple(r.get(k) for k in keys)


def cli(*args):
    p = subprocess.run(["/usr/bin/sekimore-gw", *args], capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def status():
    return api("GET", "/v1/status")[1]


FLOOD = """import socket,sys,struct,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for i in range(int(sys.argv[2])):
    n=sys.argv[3].encode()%i
    q=b"".join(bytes([len(x)])+x for x in n.split(b"."))+b"\\0"
    s.sendto(struct.pack(">6H",i&65535,256,1,0,0,0)+q+b"\\0\\1\\0\\1",(sys.argv[1],53))
    if i%20==0: time.sleep(float(sys.argv[4]))
"""


def flood(z, n, name="n%06d.flood-7f3a.example", pause=0.004):
    subprocess.run(["ip", "netns", "exec", "zone-" + z, "python3", "-c", FLOOD, GW[z], str(n), name, str(pause)], check=True)


# --- a first start
shutil.rmtree(DIR, ignore_errors=True)
config("managed", "records: {stream_mib: 1}\n")
gw = start()
c = Checks("records.empty")
s = until(lambda: streams()["gateway/manage"]["newest"] and streams())
c("streams", list(s), ["gateway/manage"])
first = page("gateway/manage")[1]
c("first", [pick(r, "seq", "event", "mode") for r in first["records"]], [(1, "service started", "managed")])
p = page("gateway/manage", after=1)
c("none", (p[0], p[1]["records"], p[1]["next"]), (200, [], None))
c("no such", [page(x)[0] for x in ("tenant/a/dns", "gateway/dns", "tenant/a", "x", "tenant/../manage", "gateway/manage/")], [404] * 6)
c("bad", [page("gateway/manage", **q)[0] for q in ({"limit": 0}, {"limit": 1001}, {"after": -1}, {"after": "x"}, {"x": 1}, {"after": "+1"}, {"after": ""})]
  + [api("GET", "/v1/records?after=1")[0], api("GET", "/v1/records/gateway/manage?after=1&after=2")[0]], [400] * 9)
c("method", [api("DELETE", "/v1/records")[0], api("POST", "/v1/records/gateway/manage", {})[0]], [405] * 2)
c("private", [oct(os.stat(x).st_mode & 0o777) for x in (DIR, DIR + "/gateway/manage", glob.glob(DIR + "/gateway/manage/*")[0])], ["0o700", "0o700", "0o600"])
out = cli("records")
c("cli list", out, lambda o: o[0] == 0 and o[1].startswith("gateway/manage 1-1 ") and o[1].count("\n") == 1)
c("cli no such", cli("records", "tenant/a/dns"), (1, "", "sekimore-gw: 404: no such stream\n"))
c.done("only gateway/manage, with the start of the service; after it an empty page without `next`; other names 404, bad parameters 400; the files are the service's own")

# --- what is recorded, and what is not
c = Checks("records.content")
c("create", (create("a")[0], create("b")[0], apply("a", SEEN)[0], apply("b", SEEN)[0]), (201, 201, 200, 200))
inst = tenants()["a"]["instance"]
dns("a", "allowed.example")
dns("a", "denied.example")
tls("a", "allowed.example")
tls("a", "denied.example")
SECRET = "hunter2-7f3a"
req = "GET /p-%s?token=%s HTTP/1.1\\r\\nHost: %s\\r\\nCookie: %s\\r\\nContent-Length: 12\\r\\n\\r\\n%s"
http = lambda host: probe("a", "raw", GOOD, "80", "--data", req % (SECRET, SECRET, host, SECRET, SECRET))
http("allowed.example")
http("denied.example")
http("denied.example/?token=" + SECRET)
http("user:%s@denied.example" % SECRET)
http("x\u202e\u2066y\"z.example")
probe("a", "tcp", GOOD, "8443")
conns = until(lambda: (lambda v: v if sum(r["event"] in ("deny", "end") for r in v) >= 8 else None)(every("tenant/a/conn"))) or every("tenant/a/conn")
c("start", pick(conns[0], "event", "instance"), ("start", inst))
# each stream is written after the other: what is in conn may not be in this one yet
firsts = until(lambda: (lambda v: v if len(v) >= 9 else None)(every("tenant/a/first"))) or every("tenant/a/first")
al = [r for r in conns if r["event"] == "allow"]
c("where to, once", [pick(r, "verdict", "kind", "name", "address", "port") for r in firsts],
  [("allowed", "dns", "allowed.example", None, None), ("refused", "dns", "denied.example", None, None),
   ("allowed", "tls", "allowed.example", None, 443), ("refused", "tls", "denied.example", None, 443),
   ("allowed", "http", "allowed.example", None, 80), ("refused", "http", "denied.example", None, 80),
   ("refused", "http", None, GOOD, 80), ("refused", "http", 'x\\u{202e}\\u{2066}y"z.example', None, 80),
   ("refused", None, None, GOOD, 8443)])
c("allowed", [pick(r, "kind", "name", "orig", "to") for r in al],
  [("tls", "allowed.example", GOOD + ":443", GOOD + ":443"), ("http", "allowed.example", GOOD + ":80", GOOD + ":80")])
ends = {r["conn"]: r for r in conns if r["event"] == "end"}
c("ends have a destination", [pick(ends.get(r["conn"], {}), "kind", "name", "orig", "to") == pick(r, "kind", "name", "orig", "to") for r in al], [True, True])
c("their ends", [(ends.get(r["conn"], {}).get("up") or 0) > 0 and ends[r["conn"]]["seq"] > r["seq"] for r in al], [True, True])
c("denied", [pick(r, "kind", "name", "reason") for r in conns if r["event"] == "deny"],
  [("tls", "denied.example", "denied.example is not in allow_domains"), ("http", "denied.example", "denied.example is not in allow_domains"),
   ("http", None, "not a host name"), ("http", None, "bad Host"), ("http", 'x\\u{202e}\\u{2066}y"z.example', "not a host name"),
   (None, None, "port 8443 is not allowed")])
q = [r for r in every("tenant/a/dns") if r["event"] == "query"]
c("dns", [pick(r, "name", "rcode", "forwarded", "answers") for r in q], [("allowed.example", 0, True, [GOOD]), ("denied.example", 3, False, [])])
c("others", [r["event"] for r in every("tenant/b/conn") + every("tenant/b/dns")], ["start", "start"])
hits = subprocess.run(["grep", "-rlaF", SECRET, DIR], capture_output=True, text=True).stdout
c("secrets on disk", hits, "")
files = b"".join(open(f, "rb").read() for f in glob.glob(DIR + "/**/*.jsonl", recursive=True))
c("secrets in the log", SECRET in open(LOG).read(), False)
c("on disk only printable ASCII", {b for b in files if not 32 <= b < 127}, {10})
out = cli("records", "tenant/a/conn")
c("cli", (out[0], len(out[1].splitlines()), out[2]), (0, len(conns), ""))
c("cli ASCII", all(32 <= ord(x) < 127 or x == "\n" for x in out[1]), True)
c("cli last", cli("records", "tenant/a/conn", "--last", "2")[1].splitlines(), out[1].splitlines()[-2:])
doc = json.loads(cli("records", "tenant/a/conn", "--json")[1])
c("cli json", (doc["records"], doc["next"]), (conns, None))
c.done("%d records of connections with name, address, verdict and bytes; the HTTP path, query, cookie and body, and a Host that carries one, are nowhere on the disk; control and direction characters are escaped; b's streams have only their start" % len(conns))

# --- what was done to the tenants
c = Checks("records.manage")
apply("a", "allow_domains: [marker-7f3a.example]\nunknown-7f3a: 1\n")
apply("a", SEEN, token="0" * 32)
stop("b")
create("b")
delete("b")
api("PUT", "/v1/tenants/..%0a", wire("b"))
api("DELETE", "/v1/tenants/a", b"{\"marker-7f3a\": 1}")
ops = until(lambda: (lambda v: v if len(v) >= 12 else None)(every("gateway/manage"))) or every("gateway/manage")
c("ops", [pick(r, "event", "tenant", "ok", "code") for r in ops[1:]],
  [("create", "a", True, 201), ("create", "b", True, 201), ("rules", "a", True, 200), ("rules", "b", True, 200),
   ("rules", "a", False, 422), ("rules", "a", False, 409), ("stop", "b", True, 200), ("create", "b", True, 201), ("delete", "b", True, 200),
   ("create", None, False, 400), ("delete", "a", False, 400)])
c("rules", pick(ops[3], "instance", "revision", "project", "trusted"), (inst, 1, "shop", False))
c("why", [r["error"] for r in ops if not r.get("ok", True)],
  ["config refused", "tenant a: the token is not its present one; nothing applied", "refused", "body refused"])
c("documents on disk", subprocess.run("grep -rlaE 'marker-7f3a|unknown-7f3a' " + DIR, shell=True, capture_output=True, text=True).stdout, "")
c("b stays readable", (streams()["tenant/b/dns"]["live"], [r["event"] for r in every("tenant/b/dns")]), (False, ["start", "start"]))
c.done("created, rules applied and refused, stopped, deleted: each with code, instance and revision; of a refused document only that it was refused")

# --- what the guard dropped
c = Checks("records.guard")
bad = ["ip", "netns", "exec", "zone-a", "python3", HERE + "/wire-attack.py", "send", "eth0", "icmp", "--src-mac", "02:00:5e:10:02:02",
       "--dst-mac", "02:00:5e:10:01:01", "--src-ip", "10.100.1.2", "--dst-ip", GW["a"], "--count", "3"]
subprocess.run(bad, capture_output=True)
total = lambda: sum(r.get("packets", {}).get("mac_bad", 0) for r in every("tenant/a/guard") if r["event"] == "drops")
c("within the time between two looks", until(lambda: total() >= 3 and total(), 15), 3)
subprocess.run(bad, capture_output=True)
quiet = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c",
                          "import socket,time;s=socket.create_connection(('%s',443));print('open',flush=True);time.sleep(30)" % GOOD], stdout=subprocess.PIPE)
quiet.stdout.readline()
time.sleep(0.2)
stop("a")
quiet.kill()
c("a connection that had not said a name", until(lambda: every("tenant/a/conn")[-1]["reason"].startswith("cut off")), True)
c("and when stopped", until(lambda: total() >= 6 and total(), 2), 6)
create("a")
apply("a", SEEN)
c.done("3 frames with another MAC: recorded at the next look at the counters; 3 more right before a stop: recorded by the stop, as is a connection open without a word")

# --- pages
c = Checks("records.pages")
for i in range(12):
    dns("a", "n%d.example" % i)
until(lambda: every("tenant/a/dns")[-1].get("name") == "n11.example")
n = streams()["tenant/a/dns"]["newest"]
a = page("tenant/a/dns", limit=n)[1]
c("exactly one", (len(a["records"]), a["next"]), (n, None))
b = page("tenant/a/dns", limit=n - 1)[1]
c("more", (len(b["records"]), b["next"]), (n - 1, n - 1))
l = page("tenant/a/dns", after=b["next"], limit=n - 1)[1]
c("the last", ([r["seq"] for r in l["records"]], l["next"]), ([n], None))
c("at the end", pick(page("tenant/a/dns", after=n)[1], "records", "next"), ([], None))
c("beyond it", page("tenant/a/dns", after=n + 1), lambda p: p[0] == 409 and "beyond the newest record, %d" % n in p[1]["error"])
c("cli over pages", [int(x.split()[0]) for x in cli("records", "tenant/a/dns")[1].splitlines()], list(range(1, n + 1)))
c.done("%d records: one page of exactly %d has no `next`; of %d has one, and the page after it has the last record" % (n, n, n - 1))

# --- the CLI stays with the tenant it began with, whoever has the name by then
c = Checks("records.cli-source")
FAKE = OUT + "/fake.sock"
paths = []


def fake():
    for i in range(2):
        k, _ = srv.accept()
        head = b""
        while b"\r\n\r\n" not in head:  # the CLI sends it in pieces
            piece = k.recv(4096)
            if not piece:  # it ended in the middle: the row fails on `asked`
                return
            head += piece
        paths.append(head.split()[1].decode())
        b = json.dumps({"source": "tenant/a.1", "stream": "dns", "newest": 2, "damaged": 0, "records": [{"seq": i + 1, "at_unix_ms": 0, "event": "x"}],
                        "next": 1 if i == 0 else None}).encode()
        k.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(b) + b)
        k.close()


srv = socket.socket(socket.AF_UNIX)
if os.path.exists(FAKE):
    os.remove(FAKE)
srv.bind(FAKE)
srv.listen()
srv.settimeout(10)
f = threading.Thread(target=fake, daemon=True)
f.start()
got = cli("records", "tenant/a/dns", "--socket", FAKE)
f.join(15)
srv.close()
c("asked", paths, ["/v1/records/tenant/a/dns?after=0&limit=1000", "/v1/records/tenant/a.1/dns?after=1&limit=1000"])
c("shown", (got[0], [l.split()[0] for l in got[1].splitlines()]), (0, ["1", "2"]))
c.done("asked for tenant/a, it reads the second page from the source the first one named")

# --- killed in the middle of a line. a's dns gets four segments of old lines: more than a page
# for the CLI, and what the flood below pushes out
c = Checks("records.restart")
a_source, b_source = source("a"), source("b")
gw.kill()
gw.wait()
A = DIR + "/" + a_source
seg = sorted(glob.glob(A + "/conn/*"))[-1]
conn_n = len(open(seg).read().splitlines())
with open(seg, "a") as f:
    f.write('{"seq":%d,"at_unix_ms":17986' % (conn_n + 1))
for first in range(n + 1, n + 1201, 300):
    with open(A + "/dns/%012d.jsonl" % first, "w") as f:
        for i in range(first, first + 300):
            f.write('{"seq":%d,"at_unix_ms":1,"event":"old","t":"%s"}\n' % (i, "o" * 730))
old_n = n + 1200
gw = start()
s = streams()
c("not there until created", pick(s["tenant/a/conn"], "live", "deleted", "newest"), (False, False, conn_n))
c("cli says which", [l.split(", ")[1:] for l in cli("records")[1].splitlines() if "/conn " in l], [["no tenant"], ["tenant deleted"]])
c("create", (create("a")[0], create("b")[0], apply("a", SEEN)[0], apply("b", SEEN)[0]), (201, 201, 200, 200))
tls("a", "allowed.example")
until(lambda: every("tenant/a/conn")[-1]["event"] == "end")
v = every("tenant/a/conn")
c("numbers", [r["seq"] for r in v], list(range(1, len(v) + 1)))
c("after the restart", [r["event"] for r in v[conn_n:]], ["start", "allow", "end"])
c("damaged", page("tenant/a/conn", limit=1000)[1]["damaged"], 0)
c("a goes on", source("a"), a_source)
c("b, deleted before, begins anew", (source("b") != b_source, [r["event"] for r in every("tenant/b/dns")]), (True, ["start"]))
c("the earlier b", [r["event"] for r in every(b_source + "/dns")], ["start"] * 2)
c("where a went, not again", len(seen("a", "allowed")), 3)
got = [int(x.split()[0]) for x in cli("records", "tenant/a/dns")[1].splitlines()]
c("cli, two pages", got, lambda g: g == list(range(1, len(g) + 1)) and len(g) > 1200)
c.done("after kill -9 with half a line at the end of a's conn: %d records, numbered without a gap, none damaged; b, deleted before, has streams of its own when it is created again, and those of the earlier b are still there" % len(v))

# --- readers that do not take their answers
c = Checks("records.busy")
rs = []
for _ in range(4):
    x = socket.socket(socket.AF_UNIX)
    x.connect(SOCK)
    x.sendall(b"GET /v1/records/tenant/a/dns?limit=1000 HTTP/1.1\r\n\r\n")
    rs.append(x)
time.sleep(0.3)
c("a fifth", api("GET", "/v1/records"), (503, {"error": "too many readers of records at once"}))
t1 = time.time()
c("an apply", apply("a", SEEN)[0], 200)
c("at once", time.time() - t1, lambda x: x < 1)
for x in rs:
    x.close()
c("room again", until(lambda: api("GET", "/v1/records")[0] == 200), True)
c.done("four callers that do not read their page: a fifth gets 503, an apply goes through at once")
# --- a flood: only its own stream, and it says so
c = Checks("records.flood")
before = {k: v for k, v in streams().items()}
others = {k: every(k) for k in before if k not in ("tenant/a/dns", "tenant/a/first", "tenant/b/dns", "tenant/b/first", "gateway/manage")}
t0 = time.time()
fl = threading.Thread(target=flood, args=("a", 6000))
fl.start()
slow, asked = 0, 0
while fl.is_alive():
    t1 = time.time()
    c("b meanwhile", dns("b", "allowed.example"), YES)
    slow, asked = max(slow, time.time() - t1), asked + 1
fl.join()
c("b's time", slow, lambda x: x < 1)
said = lambda v: sum(r.get("stayed", 0) + r.get("passed", 0) for r in v if r["event"] == "lost")
until(lambda: said(tail("tenant/a/dns")) == streams()["tenant/a/dns"]["lost"])
s = streams()
v = tail("tenant/a/dns")
lost = said(v)
c("counted", s["tenant/a/dns"]["lost"], lambda x: x > 1000)
c("said in the stream", lost, s["tenant/a/dns"]["lost"])
floods = sum("flood-7f3a" in r.get("name", "") for r in v)
c("together", floods + lost, lambda x: 5000 < x <= 6000)
c("limit", s["tenant/a/dns"]["bytes"], lambda x: x <= s["tenant/a/dns"]["limit"] == 1 << 20)
c("its old lines went", s["tenant/a/dns"]["oldest"], lambda x: n < x <= old_n)
c("a's other streams and b's", {k: every(k)[:len(o)] for k, o in others.items()}, others)
c("nothing lost elsewhere", [k for k, x in s.items() if x["lost"] and k not in ("tenant/a/dns", "tenant/a/first")], [])
bs = lambda: sum(r.get("name") == "allowed.example" for r in every("tenant/b/dns"))
until(lambda: bs() == asked)
c("b's questions", bs(), asked)
c("status", (status()["state"], status()["records"]["lost"]), ("running", s["tenant/a/dns"]["lost"] + s["tenant/a/first"]["lost"]))
tls("a", "denied.example")
c("a's conn goes on", until(lambda: every("tenant/a/conn")[-1].get("name") == "denied.example"), True)
c.done("6000 questions in %.1f s: %d recorded, %d counted as lost in the stream itself; b's %d questions answered (longest %.2f s) and all recorded; a's old lines went to make room, no other stream lost anything" % (time.time() - t0, floods, lost, asked, slow))

# --- what left the gateway is recorded, whatever became of it
c = Checks("records.left")
apply("a", "allow_domains: [allowed.example, '*.wild.example', range.example]")
fl = threading.Thread(target=flood, args=("a", 6000))
fl.start()
time.sleep(0.4)
flood("a", 39, "secret%d.wild.example", 0.1)
fl.join()
saw = lambda n: open(OUT + "/servers.log").read().count("dns name=" + n)
sec = lambda: [r for r in tail("tenant/a/dns") if r.get("name", "").startswith("secret")]
until(lambda: len(sec()) >= 39)
c("asked upstream, and recorded", (saw("secret"), len(sec())), (39, 39))
c("as", {pick(r, "rcode", "forwarded") for r in sec()}, {(3, True)})
until(lambda: said(tail("tenant/a/dns")) == streams()["tenant/a/dns"]["lost"])
c("lost of what passed", sum(r.get("passed", 0) for r in tail("tenant/a/dns") if r["event"] == "lost"), 0)
n0 = every("tenant/a/conn")[-1]["seq"]
tls("a", "range.example")
tls("a", "gone.wild.example")
got = until(lambda: (lambda v: v if len(v) >= 2 else None)(page("tenant/a/conn", after=n0)[1]["records"]), 15) or []
got.sort(key=lambda r: r["name"])
c("connections", [pick(r, "event", "kind", "name", "to") for r in got],
  [("fail", "tls", "gone.wild.example", None), ("fail", "tls", "range.example", "203.0.113.10:443")])
c("why", [r["reason"] for r in got], lambda w: "does not resolve" in w[0] and w[1].startswith("connect 203.0.113.10:443: "))
q = threading.Thread(target=dns, args=("a", "slow.example"))
apply("a", "allow_domains: [slow.example]")
before = saw("slow.example")
q.start()
until(lambda: saw("slow.example") > before)
stop("a")
c("a question under way when it is stopped", until(lambda: [pick(r, "rcode", "forwarded", "reason") for r in every("tenant/a/dns")[-3:] if r.get("name") == "slow.example"]),
  [(None, True, "cut off: the tenant was stopped")])
q.join()
create("a")
apply("a", "allow_domains: [allowed.example, '*.wild.example', range.example]")
c.done("39 questions for made-up names under a wildcard, answered NXDOMAIN, among 6000 refused ones: all 39 recorded; a connection that is never answered and one whose name has no address are recorded with their name, as is a question that waits for the upstream when the tenant is stopped")

# --- where a tenant went, once each: refusals do not use it up, and what is over says which rule
c = Checks("records.first")
dns("a", "y.wild.example")
s = streams()["tenant/a/first"]
asked = lambda v: [r for r in seen("a", v) if r["kind"] == "dns"]
c("refused, up to the limit", (len(asked("refused")), s["lost"]), lambda x: x[0] == 1024 and x[1] >= 6000 - 1024)
c("allowed after that", until(lambda: seen("a", "allowed")[-1]["name"] == "y.wild.example"), True)
long = "w%05d." + ".".join(["b" * 60] * 3) + ".wild.example"
flood("a", 5000, long, 0.02)
over = lambda: [r for r in every("tenant/a/first") if r["event"] == "over" and r["of"] == "allowed dns"]
until(over)
re = asked("refused")
al = asked("allowed")
c("allowed, up to the limit", (len(al), al[0]["name"]), (2048, "allowed.example"))
tls("a", "x.wild.example")
c("a connection after that", until(lambda: [pick(r, "kind", "port") for r in seen("a", "allowed") if r["name"] == "x.wild.example"]), [("tls", 443)])
ru = [r for r in every("tenant/a/first") if r["event"] == "rule" and r["rule"] == "*.wild.example"]
sent = saw("w0")
c("the rule, how much and how many", pick(ru[-1], "rule", "questions", "sent", "unlisted_names"),
  lambda x: 2000 < x[1] <= sent + 60 and x[2] >= 200 * 2000 and x[3] > (sent - 2048) / 6)
c("few", len(ru), lambda x: x < 25)
size = streams()["tenant/a/first"]
c("its room", size["bytes"], lambda x: x <= size["limit"] == 4 << 20)
c("each once", len({pick(r, "verdict", "kind", "name", "address", "port") for r in al}), 2048)
gone = source("a")
delete("a")
create("a")
apply("a", SEEN)
dns("a", "allowed.example")
c("a new a", until(lambda: [r["name"] for r in seen("a", "allowed")] == ["allowed.example"]), True)
old_first = page(gone + "/first", limit=1)[1]
c("the earlier one", (old_first["records"][0]["name"], old_first["deleted"], old_first["newest"] >= size["newest"]), ("allowed.example", True, True))
c.done("after 12000 refused names %d are listed and allowed ones still are; of %d made-up names under *.wild.example 2048 lines are kept, then its sums: %d questions, %d bytes, about %d names not listed; a connection after them is listed; a deleted and created again begins its own, the earlier one stays"
       % (len(re), sent, ru[-1]["questions"], ru[-1]["sent"], ru[-1]["unlisted_names"]))

# --- the service stops with a connection open
c = Checks("records.stop")
A = DIR + "/" + source("a")
x = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c", """import socket,ssl,time
c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE
s=c.wrap_socket(socket.create_connection(("%s",443)),server_hostname="allowed.example"); s.recv(100)
s.sendall(b"x"*99999+b"\\n"); s.recv(1); print("open",flush=True); time.sleep(60)""" % GOOD], stdout=subprocess.PIPE)
x.stdout.readline()
# b's connection waits for a name nobody answers for, so the stop takes its second; meanwhile the
# rest of a request arrives that was begun before
apply("b", "allow_domains: [slow.example]")
before = saw("slow.example")
slow = threading.Thread(target=tls, args=("b", "slow.example"))
slow.start()
until(lambda: saw("slow.example") > before)
late = socket.socket(socket.AF_UNIX)
late.settimeout(5)
late.connect(SOCK)
put = json.dumps(wire("c")).encode()
late.sendall(b"PUT /v1/tenants/c HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(put) + put[:9])
time.sleep(0.2)
t1 = time.time()
gw.terminate()
time.sleep(0.3)
try:
    api("GET", "/v1/status")
    c("the API after that", "answers", "refused")
except OSError as e:
    c("the API after that", type(e).__name__, "ConnectionRefusedError")
late.sendall(put[9:])
c("a create after that", late.recv(4096).decode().splitlines()[0].split()[1], "503")
c("exit", gw.wait(), 0)
slow.join()
c("in time", time.time() - t1, lambda t: t < 4)
x.kill()
lines = lambda d: [json.loads(l) for f in sorted(glob.glob(d + "/*.jsonl")) for l in open(f).read().splitlines()]
v = lines(A + "/conn")[-2:]
c("the connection", [pick(r, "event", "name", "to") for r in v], [("allow", "allowed.example", GOOD + ":443"), ("end", "allowed.example", GOOD + ":443")])
c("its bytes and end", (v[-1].get("up"), v[-1].get("reason")), lambda r: (r[0] or 0) > 99999 and r[1] == "the tenant was stopped")
c("last record", pick(lines(DIR + "/gateway/manage")[-1], "event", "still_open"), ("service stopping", 0))
c.done("a TLS connection open when the service is stopped: its end is recorded with %d bytes sent; the last record is the stop of the service, with nothing left open; a tenant is not created any more" % (v[-1].get("up") or 0))

# --- the tenants' records cannot be listed when the service starts
c = Checks("records.unreadable")
os.rename(DIR + "/tenant", DIR + "/aside")
os.symlink("tenant", DIR + "/tenant")
log0 = len(open(LOG).read())
new = lambda t: until(lambda: t in open(LOG).read()[log0:])
gw = start()
c("status", (lambda r: (r["state"], DIR + "/tenant: " in str(r["records"]["error"])))(status()), ("degraded", True))
c("the log", new("records failing: "), True)
c("a", (create("a")[0], apply("a", SEEN)[0], dns("a", "allowed.example")), (201, 200, YES))
time.sleep(1.5)
os.symlink("aside", DIR + "/link")
os.rename(DIR + "/link", DIR + "/tenant")
c("found", until(lambda: status()["state"] == "running"), True)
c("the log again", new("records work again; lost meanwhile: 0"), True)
c("a's new source", (source("a") != A[len(DIR) + 1:], until(lambda: [r["event"] for r in every("tenant/a/dns")] == ["start", "query"])), (True, True))
c("the earlier ones", ([r["seq"] for r in every(A[len(DIR) + 1:] + "/conn")] == [r["seq"] for r in lines(A + "/conn")], len(every(gone + "/first")) >= 2048), (True, True))
c.done("reported in the status and the log at once; what a did meanwhile is written when the disk is back, to a source of its own; the earlier records are there and no number is used twice")
gw.terminate()
gw.wait()

# --- a name is free after a deletion, also of what an earlier run left; and creates that fail
c = Checks("records.names")
gw = start()
was = source("a")
c("left by the earlier run", pick(streams()["tenant/a/conn"], "live", "deleted"), (False, False))
c("deleted", api("DELETE", "/v1/tenants/a", {"instance": None})[0], 200)
c("is so", streams()["tenant/a/conn"]["deleted"], True)
c("a again", (create("a")[0], source("a") != was, page(was + "/conn")[1]["deleted"]), (201, True, True))
WIRE = wire("c")
veth = lambda: subprocess.run(["ip", "link", "add", "wc9", "address", WIRE["mac"], "type", "veth", "peer", "name", "wc9z"], check=True)
create("c")
was_c = source("c")
until(lambda: streams()["tenant/c/conn"]["newest"])
gw.terminate()
gw.wait()
# as after a reboot: no namespace, and the interface is new
subprocess.run(["ip", "netns", "del", "gwt-c"], check=True)
until(lambda: subprocess.run(["ip", "link", "show", "wc9"], capture_output=True).returncode != 0)
veth()
gw = start()
c("c, of which there are only records", api("DELETE", "/v1/tenants/c", {"instance": None})[0], 404)
c("c again", (create("c")[0], source("c") != was_c, page(was_c + "/conn")[1]["deleted"]), (201, True, True))
there = {s["source"] for s in api("GET", "/v1/records")[1]["streams"]}
bad = dict(WIRE, mac="02:00:5e:10:09:01", address="10.100.9.1/24", peer={"mac": "02:00:5e:10:09:02", "address": "10.100.9.2"})
c("creates that fail", {api("PUT", "/v1/tenants/zz", bad)[0] for _ in range(200)}, {500})
time.sleep(1.2)
c("leave nothing", {s["source"] for s in api("GET", "/v1/records")[1]["streams"]}, there)
c("where the earlier a went", page(was + "/first")[1]["records"][0]["name"], "allowed.example")
c.done("after a restart a tenant is deleted, with its namespace (200) and without one (404): the next of that name has streams of its own; 200 creates that fail leave no source and push none out")
gw.terminate()
gw.wait()

# --- the service stops while `ip` hangs in a create
c = Checks("records.stop-hung")
IP, HUNG = shutil.which("ip"), OUT + "/hung-ip"
with open(HUNG, "w") as f:
    f.write("#!/bin/sh\nexec sleep 20\n")
os.chmod(HUNG, 0o755)
gw = start()
subprocess.run(["mount", "--bind", HUNG, IP], check=True)
x = socket.socket(socket.AF_UNIX)
x.connect(SOCK)
put = json.dumps(bad).encode()
x.sendall(b"PUT /v1/tenants/zz HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(put) + put)
c("it hangs", until(lambda: "zz" in tenants()), True)
time.sleep(0.3)
t1 = time.time()
gw.terminate()
c("exit", gw.wait(), 0)
took = time.time() - t1
c("in time", took, lambda t: t < 4)
subprocess.run(["umount", IP], check=True)
x.close()
c("last record", lines(DIR + "/gateway/manage")[-1]["event"], "service stopping")
c.done("a create in which `ip` hangs for 20 s: the service stops in %.1f s, and its stop is recorded" % took)

# --- a full disk
c = Checks("records.disk-full")
SMALL = "/mnt/small"
log0 = len(open(LOG).read())
os.makedirs(SMALL, exist_ok=True)
subprocess.run(["mount", "-t", "tmpfs", "-o", "size=512k,mode=700", "tmpfs", SMALL], check=True)
config("managed", "records: {dir: %s/records}\n" % SMALL)
gw = start()
c("before", (create("a")[0], apply("a", SEEN)[0], status()["records"]["state"]), (201, 200, "ok"))
until(lambda: streams()["tenant/a/conn"]["newest"])
with open(SMALL + "/fill", "wb", buffering=0) as f:
    try:
        while True:
            f.write(b"x" * 4096)
    except OSError:
        pass
flood("a", 100)  # what is left of the last block
bad = until(lambda: status() if status()["records"]["state"] == "failing" else None) or status()
c("status", (bad["state"], bad["records"]["error"]), lambda s: s[0] == "degraded" and "No space left" in str(s[1]))
line = cli("status")[1]
c("cli status", line, lambda l: l.startswith("degraded ") and "records failing (" in l)
c("allowed passes", (dns("a", "allowed.example"), tls("a", "allowed.example")), lambda g: g[0] == YES and passes(g[1]))
c("denied does not", (dns("a", "denied.example"), tls("a", "denied.example")), lambda g: g[0] == NX and refused(g[1]))
c("the log", until(lambda: "records failing: " in open(LOG).read()[log0:]), True)
t1 = time.time()
c("tenants", (create("b")[0], apply("b", SEEN)[0], dns("b", "allowed.example"), stop("b")[0], delete("b")[0]), (201, 200, YES, 200, 200))
c("at once", time.time() - t1, lambda x: x < 3)
flood("a", 3000)
c("counted", status()["records"]["lost"], lambda x: x > 1000)
os.remove(SMALL + "/fill")
good = until(lambda: status() if status()["records"]["state"] == "ok" else None) or status()
c("room again", (good["state"], good["records"]["error"]), ("running", None))
until(lambda: said(every("tenant/a/dns")) == streams()["tenant/a/dns"]["lost"])
c("the log again", until(lambda: "records work again; lost meanwhile: " in open(LOG).read()[log0:]), True)
v = every("tenant/a/dns")
c("whole lines", ([r["seq"] for r in v], page("tenant/a/dns", limit=1000)[1]["damaged"]), (list(range(1, len(v) + 1)), 0))
c("said", said(v), streams()["tenant/a/dns"]["lost"])
ev = [pick(r, "event", "tenant") for r in every("gateway/manage")]
c("what was done meanwhile", ev[-4:], [("create", "b"), ("rules", "b"), ("stop", "b"), ("delete", "b")])
c.done("the disk of the records full: status '%s'; allowed names pass, others do not, a tenant is created, given rules, stopped and deleted; with room again the waiting records are written, the missing ones counted (%d)" % (line.strip()[:120], good["records"]["lost"]))
gw.terminate()
gw.wait()
subprocess.run(["umount", SMALL])
done()
