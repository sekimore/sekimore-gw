#!/usr/bin/env python3
"""The rows of hosts at private addresses (`allow_private`): a name and a range together, as rules
that come through the API. run.sh has put 10.20.0.0/15 and 100.100.0.0/16 behind the fake upstream
and one of the service's own networks at 192.168.127.0/24.

  private.py OUT_DIR GW_LOG
"""

import socket
import subprocess
import time

from harness import (Checks, GOOD, LOG, NX, OUT, api, apply, check, config, create, dns, done, probe, refused,
                     start, tenants, tls)

IN, GITIN, OUTSIDE = "10.20.0.10", "10.20.0.30", "10.21.0.10"
CORP = "allow_private: [{host: corp.example, range: 10.20.0.0/16}]\n"


def yes(*ips):
    return "ok rcode=0 answers=" + ",".join(ips)


def corp(s):
    return s.startswith("ok server corp ")


def http(z, name, ip):
    return probe(z, "http", ip, "80", "--host", name)


def records(stream, name):
    all_ = api("GET", "/v1/records/tenant/%s?limit=500" % stream)[1]["records"]
    return [r for r in all_ if r.get("name") == name]


# a TLS connection to corp.example that says whether it still passes when it is told to go on
OPEN = """import socket,ssl,sys
x=ssl.create_default_context(); x.check_hostname=False; x.verify_mode=0
t=x.wrap_socket(socket.create_connection(("%s",443),3),server_hostname="corp.example"); t.settimeout(5); t.recv(200)
print("ready",flush=True); sys.stdin.readline()
try: t.sendall(b"ping\\n"); print(len(t.recv(400))>0)
except OSError: print(False)
""" % IN

config("managed")
gw = start()
for z in "ab":
    create(z)
direct = subprocess.run(["python3", __file__.replace("private.py", "probe.py"), "tls", OUTSIDE, "443", "--sni", "x"],
                        capture_output=True, text=True).stdout.strip()

c = Checks("private.opens")
c("apply", (apply("a", CORP)[0], apply("b", "allow_domains: [corp.example, allowed.example]\n")[0]), (200, 200))
got = dns("a", "corp.example"), tls("a", "corp.example", IN), http("a", "corp.example", IN)
c("the zone with the rule", got, lambda g: g[0] == yes(IN) and corp(g[1]) and corp(g[2]))
got = dns("b", "corp.example"), tls("b", "corp.example", IN), http("b", "corp.example", IN), dns("b", "allowed.example")
c("the zone with the name in allow_domains", got,
  lambda g: g[0] == NX and refused(g[1]) and refused(g[2]) and g[3] == yes(GOOD))
c("port 22", probe("a", "tcp", IN, "22"), refused)
c("another name there", tls("a", "allowed.example", IN), refused)
c("a name below", dns("a", "x.corp.example"), NX)
c.done("corp.example in 10.20.0.0/16: sandbox gets %s, TLS and HTTP pass; the other zone has the name in allow_domains only: NXDOMAIN, TLS and HTTP refused; port 22, another name at that address and a name below are refused" % IN)

c = Checks("private.range")
many = "".join("- {host: %s, range: 10.20.0.0/16}\n" % n for n in ("away.example", "mix.example", "allowed.example"))
c("apply", apply("a", "allow_private:\n" + many)[0], 200)
c("control: it answers there", direct, lambda g: g.startswith("ok server away"))
c("outside", (dns("a", "away.example"), tls("a", "away.example", OUTSIDE), tls("a", "away.example", IN)),
  lambda g: g[0] == NX and refused(g[1]) and refused(g[2]))
c("a mix", (dns("a", "mix.example"), tls("a", "mix.example", IN)), lambda g: g[0] == yes(IN) and corp(g[1]))
c("at a public address", (dns("a", "allowed.example"), tls("a", "allowed.example")), lambda g: g[0] == NX and refused(g[1]))
c.done("a name at %s, outside its range: NXDOMAIN and refused; of a name at %s, %s and %s only the one inside is given and used; one that is at a public address is not opened by a private range" % (OUTSIDE, OUTSIDE, IN, GOOD))

# the first answer is inside, every later one outside; both are good for a second
c = Checks("private.moves")
c("apply", apply("a", "allow_private: [{host: moving.example, range: 10.20.0.0/16}]\n")[0], 200)
first = dns("a", "moving.example")
c("answered", first, yes(IN))
time.sleep(2.2)
got = tls("a", "moving.example", IN), tls("a", "moving.example", OUTSIDE)
c("connected", got, lambda g: refused(g[0]) and refused(g[1]))
c("why", sum("moving.example does not resolve to an address that may be reached" in l for l in open(LOG)), 1)
c.done("answered with %s, then its name moves to %s: a connection to the first address is refused, as the gateway asks for the name again" % (IN, OUTSIDE))

c = Checks("private.never")
never = [("linklocal.example", "169.254.169.254", None), ("lo.example", "127.0.0.1", None), ("multi.example", "224.0.0.9", None),
         ("zone.example", "10.100.2.2", "10.100.0.0/16"), ("gateway.example", "10.100.1.1", "10.100.0.0/16"),
         ("host.example", "192.168.127.254", "192.168.127.0/24"), ("meta.example", "100.100.100.200", "100.100.0.0/16")]
for name, ip, range_ in never:
    rule = "allow_private: [{host: %s, range: %s}]\n" % (name, range_ or ip)
    code, answer = apply("a", rule)
    if range_ is None:
        c("%s as a range" % ip, (code, "not in a private range" in str(answer)), (422, True))
        continue
    c("%s: apply" % name, code, 200)
    c(name, (dns("a", name), tls("a", name, ip)), lambda g: g[0] == NX and refused(g[1]))
c("near the metadata address", (apply("a", "allow_private: [{host: near.example, range: 100.100.0.0/16}]\n")[0],
                                dns("a", "near.example")), (200, yes("100.100.100.201")))
c.done("refused as a range: link-local, loopback, multicast; inside an approved range and still refused: the other zone, the gateway's own address there, what the machine has for the gateway (192.168.127.254), a metadata address in 100.64.0.0/10; its neighbour is answered")

# the machine gets an address in an approved range while the service runs, with a web server on it
c = Checks("private.own-later")
apply("a", "allow_private: [{host: own.example, range: 10.20.0.0/16}, {host: corp.example, range: 10.20.0.0/16}]\n")
own = "10.20.5.1"
c("before: only the name's answer", dns("a", "own.example"), yes(own))
web = subprocess.Popen(["python3", "-c", """import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"server own\\n")
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()"""])
for _ in range(50):
    try:
        socket.create_connection(("127.0.0.1", 80), 1).close()
        break
    except OSError:
        time.sleep(0.1)
subprocess.run(["ip", "link", "add", "late0", "type", "dummy"], check=True)
subprocess.run(["ip", "link", "set", "late0", "up"], check=True)
subprocess.run(["ip", "addr", "add", own + "/24", "dev", "late0"], check=True)
# at once: not after the next look at the addresses
c("HTTP", http("a", "own.example", own), refused)
c("DNS", dns("a", "own.example"), NX)
here = subprocess.run(["python3", __file__.replace("private.py", "probe.py"), "http", own, "80", "--host", "x"], capture_output=True, text=True).stdout
c("control: it answers on the machine", here, lambda g: g.startswith("ok server own"))
c("another host in the range", http("a", "corp.example", IN), corp)
# an open connection to an address that becomes the machine's own
p = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c", OPEN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
c("opened", p.stdout.readline().strip(), "ready")
ended = lambda: sum("to=%s:443" % IN in l and "no longer allowed" in l for l in open(LOG))
before = ended()
subprocess.run(["ip", "addr", "add", "10.20.0.9/29", "dev", "late0"], check=True)
time.sleep(3)
c("closed by the gateway", ended() - before, 1)
c("an open connection", p.communicate("\n", timeout=20)[0].strip(), "False")
apply("a", "allow_private: [{host: own.example, range: 10.20.5.0/25}, {host: corp.example, range: 10.20.0.0/16}]\n")
c("status", tenants()["a"]["allow_private_closed"], ["own.example in 10.20.5.0/25"])
subprocess.run(["ip", "link", "del", "late0"], check=True)
time.sleep(3)
c("gone again", (dns("a", "own.example"), tenants()["a"]["allow_private_closed"]), (yes(own), []))
web.kill()
c.done("the machine gets %s in an approved range, without a reload: the name that points there is NXDOMAIN and refused at once, though a web server is there; an open connection to a network the machine comes into ends; an entry that opens nothing is named in the status; when the address goes, the range is open as before" % own)

c = Checks("private.port")
c("apply", apply("a", "allow_domains: [corp.example]\nallow_private:\n- {host: corp.example, range: 10.20.0.0/16, ports: [443]}\n- {host: other.example, range: 10.20.0.0/16, ports: [80]}\n")[0], 200)
got = tls("a", "corp.example", IN), http("a", "corp.example", IN)
c("443 and 80", got, lambda g: corp(g[0]) and refused(g[1]))
c.done("a name open at 443 in its range, and at both ports at public addresses: at 80 its private address is refused, also where another name opens that port there")

c = Checks("private.ssh")
c("apply", apply("a", "allow_private: [{host: corp-git.example, range: 10.20.0.0/16, ports: [22]}]\n")[0], 200)
before = probe("a", "tcp", GITIN, "22")
got = dns("a", "corp-git.example"), probe("a", "tcp", GITIN, "22"), tls("a", "corp-git.example", IN), http("a", "corp-git.example", IN)
c("before and after the name was asked for", (before, *got),
  lambda g: refused(g[0]) and g[1] == yes(GITIN) and g[2] == "ok SSH-2.0-corp" and refused(g[3]) and refused(g[4]))
c("the web alone does not open it", (apply("a", CORP.replace("corp.", "corp-git."))[0], dns("a", "corp-git.example"), probe("a", "tcp", GITIN, "22")),
  lambda g: g[0] == 200 and g[1] == yes(GITIN) and refused(g[2]))
c("allow_tcp alone does not", (apply("a", "allow_tcp: ['corp-git.example:22']\n")[0], dns("a", "corp-git.example"), probe("a", "tcp", GITIN, "22")),
  lambda g: g[0] == 200 and g[1] == NX and refused(g[2]))
c.done("ports: [22]: SSH passes once the zone was given the address for the name, not before; TLS and HTTP are refused; without 22 among the ports, and with allow_tcp alone, SSH is refused")

c = Checks("private.withdrawn")
apply("a", CORP)
for rules, want in ((CORP + "allow_domains: [allowed.example]\n", "True"),
                    ("allow_domains: [corp.example]\n", "False"),
                    (CORP.replace("10.20.0.0/16", "10.20.0.0/29"), "False")):
    apply("a", CORP)
    p = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c", OPEN], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    c("opened", p.stdout.readline().strip(), "ready")
    c("rules", apply("a", rules)[0], 200)
    c("open connection under %r" % rules, p.communicate("\n", timeout=20)[0].strip(), want)
c.done("an open connection goes on when other rules come, and is closed when the entry goes though the name stays in allow_domains, and when the range no longer has its address")

c = Checks("private.shown")
apply("a", CORP + "allow_domains: [allowed.example]\n")
dns("a", "corp.example"), tls("a", "corp.example", IN), dns("a", "allowed.example"), tls("a", "allowed.example")
time.sleep(0.5)
c("status", tenants()["a"]["allow_private"], ["corp.example in 10.20.0.0/16"])
q, n = records("a/dns", "corp.example")[-1], records("a/conn", "corp.example")
c("question", (q.get("private"), q["answers"]), (True, [IN]))
c("connection", [(r["event"], r.get("to"), r.get("private")) for r in n][-2:], [("allow", IN + ":443", True), ("end", IN + ":443", True)])
c("a public one", [r for s in ("a/dns", "a/conn") for r in records(s, "allowed.example") if "private" in r], [])
r = check(CORP, "{}")[1]
c("check", r["changes"]["added"], [{"key": "allow_private", "entry": "corp.example in 10.20.0.0/16", "effect": "opens", "weight": "harm"}])
r = check(CORP, "{}", settings="ceiling: {deny_private: true}")[1]
c("ceiling, check", (r["changes"]["opens"], r["over_ceiling"][0]["by"]), (False, ["deny_private"]))
c("ceiling, apply", (apply("a", CORP, "ceiling: {deny_private: true}")[0], dns("a", "corp.example"), tls("a", "corp.example", IN)),
  lambda g: g[0] == 200 and g[1] == NX and refused(g[2]))
c.done("the status names host and range; the records of the question and the connection say private, those of a public name do not; a check calls the entry one that can do harm; with deny_private in the ceiling it opens nothing")

gw.terminate()
gw.wait()
done()
