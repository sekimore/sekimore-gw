#!/usr/bin/env python3
"""The rows of hosts at private addresses (`allow_private`): a name and a range together, as rules
that come through the API. run.sh has put 10.20.0.0/15 and 100.100.0.0/16 behind the fake upstream
and one of the service's own networks at 192.168.127.0/24.

  private.py OUT_DIR GW_LOG
"""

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
code = """import socket,ssl,sys
x=ssl.create_default_context(); x.check_hostname=False; x.verify_mode=0
t=x.wrap_socket(socket.create_connection(("%s",443),3),server_hostname="corp.example"); t.settimeout(5); t.recv(200)
print("ready",flush=True); sys.stdin.readline()
try: t.sendall(b"ping\\n"); print(len(t.recv(400))>0)
except OSError: print(False)
""" % IN
for rules, want in ((CORP + "allow_domains: [allowed.example]\n", "True"),
                    ("allow_domains: [corp.example]\n", "False"),
                    (CORP.replace("10.20.0.0/16", "10.20.0.0/29"), "False")):
    apply("a", CORP)
    p = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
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
c("connection", [(r["event"], r["to"], r.get("private")) for r in n][-2:], [("allow", IN + ":443", True), ("end", IN + ":443", True)])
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
