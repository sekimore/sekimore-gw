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


def streams():
    return {"%s/%s" % (s["source"], s["stream"]): s for s in api("GET", "/v1/records")[1]["streams"]}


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
    n=b"n%06d.flood-7f3a.example"%i
    q=b"".join(bytes([len(x)])+x for x in n.split(b"."))+b"\\0"
    s.sendto(struct.pack(">6H",i&65535,256,1,0,0,0)+q+b"\\0\\1\\0\\1",(sys.argv[1],53))
    if i%20==0: time.sleep(0.004)
"""


def flood(z, n):
    subprocess.run(["ip", "netns", "exec", "zone-" + z, "python3", "-c", FLOOD, GW[z], str(n)], check=True)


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
al = [r for r in conns if r["event"] == "allow"]
c("allowed", [pick(r, "kind", "name", "orig", "to") for r in al],
  [("tls", "allowed.example", GOOD + ":443", GOOD + ":443"), ("http", "allowed.example", GOOD + ":80", GOOD + ":80")])
ends = {r["conn"]: r for r in conns if r["event"] == "end"}
c("their ends", [(ends.get(r["conn"], {}).get("up") or 0) > 0 and ends[r["conn"]]["seq"] > r["seq"] for r in al], [True, True])
c("denied", [pick(r, "kind", "name", "reason") for r in conns if r["event"] == "deny"],
  [("tls", "denied.example", "denied.example is not in allow_domains"), ("http", "denied.example", "denied.example is not in allow_domains"),
   ("http", None, "not a host name"), ("http", None, "bad Host"), ("http", 'x\\u{202e}\\u{2066}y"z.example', "not a host name"),
   (None, None, "port 8443 is not allowed")])
q = [r for r in every("tenant/a/dns") if r["event"] == "query"]
c("dns", [pick(r, "name", "rcode", "answers") for r in q], [("allowed.example", 0, [GOOD]), ("denied.example", 3, [])])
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
apply("a", SEEN, if_revision=99)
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
  ["config refused", "tenant a has revision 1 in force, not 99; nothing applied", "refused", "body refused"])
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
c("past the end", page("tenant/a/dns", after=n + 5)[1]["records"], [])
c("cli over pages", [int(x.split()[0]) for x in cli("records", "tenant/a/dns")[1].splitlines()], list(range(1, n + 1)))
c.done("%d records: one page of exactly %d has no `next`; of %d has one, and the page after it has the last record" % (n, n, n - 1))

# --- killed in the middle of a line. a's dns gets four segments of old lines: more than a page
# for the CLI, and what the flood below pushes out
c = Checks("records.restart")
gw.kill()
gw.wait()
seg = sorted(glob.glob(DIR + "/tenant/a/conn/*"))[-1]
conn_n = len(open(seg).read().splitlines())
with open(seg, "a") as f:
    f.write('{"seq":%d,"at_unix_ms":17986' % (conn_n + 1))
for first in range(n + 1, n + 1201, 300):
    with open(DIR + "/tenant/a/dns/%012d.jsonl" % first, "w") as f:
        for i in range(first, first + 300):
            f.write('{"seq":%d,"at_unix_ms":1,"event":"old","t":"%s"}\n' % (i, "o" * 730))
old_n = n + 1200
gw = start()
s = streams()
c("deleted until created", (s["tenant/a/conn"]["live"], s["tenant/a/conn"]["newest"]), (False, conn_n))
c("create", (create("a")[0], create("b")[0], apply("a", SEEN)[0], apply("b", SEEN)[0]), (201, 201, 200, 200))
tls("a", "allowed.example")
until(lambda: every("tenant/a/conn")[-1]["event"] == "end")
v = every("tenant/a/conn")
c("numbers", [r["seq"] for r in v], list(range(1, len(v) + 1)))
c("after the restart", [r["event"] for r in v[conn_n:]], ["start", "allow", "end"])
c("damaged", page("tenant/a/conn", limit=1000)[1]["damaged"], 0)
c("b goes on", [r["event"] for r in every("tenant/b/dns")], ["start"] * 3)
got = [int(x.split()[0]) for x in cli("records", "tenant/a/dns")[1].splitlines()]
c("cli, two pages", got, lambda g: g == list(range(1, len(g) + 1)) and len(g) > 1200)
c.done("after kill -9 with half a line at the end of a's conn: %d records, numbered without a gap, none damaged; the streams of the deleted b go on when b is created again" % len(v))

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
others = {k: every(k) for k in before if k not in ("tenant/a/dns", "tenant/b/dns", "gateway/manage")}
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
said = lambda v: sum(r.get("refused", 0) for r in v if r["event"] == "lost")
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
c("nothing lost elsewhere", [k for k, x in s.items() if x["lost"] and k != "tenant/a/dns"], [])
bs = lambda: sum(r.get("name") == "allowed.example" for r in every("tenant/b/dns"))
until(lambda: bs() == asked)
c("b's questions", bs(), asked)
c("status", (status()["state"], status()["records"]["lost"]), ("running", s["tenant/a/dns"]["lost"]))
tls("a", "denied.example")
c("a's conn goes on", until(lambda: every("tenant/a/conn")[-1].get("name") == "denied.example"), True)
c.done("6000 questions in %.1f s: %d recorded, %d counted as lost in the stream itself; b's %d questions answered (longest %.2f s) and all recorded; a's old lines went to make room, no other stream lost anything" % (time.time() - t0, floods, lost, asked, slow))

gw.terminate()
c = Checks("records.stop")
c("exit", gw.wait(), 0)
last = open(sorted(glob.glob(DIR + "/gateway/manage/*"))[-1]).read().splitlines()[-1]
c("last record", json.loads(last)["event"], "service stopping")
c.done("the stop of the service is its last record")

# --- a full disk
c = Checks("records.disk-full")
SMALL = "/mnt/small"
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
t1 = time.time()
c("tenants", (create("b")[0], apply("b", SEEN)[0], dns("b", "allowed.example"), stop("b")[0], delete("b")[0]), (201, 200, YES, 200, 200))
c("at once", time.time() - t1, lambda x: x < 3)
flood("a", 3000)
c("counted", status()["records"]["lost"], lambda x: x > 1000)
os.remove(SMALL + "/fill")
good = until(lambda: status() if status()["records"]["state"] == "ok" else None) or status()
c("room again", (good["state"], good["records"]["error"]), ("running", None))
until(lambda: said(every("tenant/a/dns")) == streams()["tenant/a/dns"]["lost"])
v = every("tenant/a/dns")
c("whole lines", ([r["seq"] for r in v], page("tenant/a/dns", limit=1000)[1]["damaged"]), (list(range(1, len(v) + 1)), 0))
c("said", sum(r.get("refused", 0) for r in v if r["event"] == "lost"), streams()["tenant/a/dns"]["lost"])
ev = [pick(r, "event", "tenant") for r in every("gateway/manage")]
c("what was done meanwhile", ev[-4:], [("create", "b"), ("rules", "b"), ("stop", "b"), ("delete", "b")])
c.done("the disk of the records full: status '%s'; allowed names pass, others do not, a tenant is created, given rules, stopped and deleted; with room again the waiting records are written, the missing ones counted (%d)" % (line.strip()[:120], good["records"]["lost"]))
gw.terminate()
gw.wait()
subprocess.run(["umount", SMALL])
done()
