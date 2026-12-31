#!/usr/bin/env python3
"""The rows of the upstream proxy: a real squid in the namespace "wan", at a private address that is
there only while "the VPN" is up. Run by run.sh after relay.py. Standard library only.

  proxy.py OUT_DIR GW_LOG

squid listens on 10.77.0.2 and, wanting nothing, on 10.20.0.50:80, which is behind a route. On the first 3128 wants a user and a password (Basic), 3129 as well and over TLS, 3127
wants nothing. It has names of its own that no DNS server knows. Its access log says what went
through it.
"""

import os
import re
import shutil
import subprocess
import tempfile

from harness import *

D = tempfile.mkdtemp()
os.chmod(D, 0o755)
PROXY, USER, PASSWORD = "10.77.0.2", "gateway", 'Pr0xy "p&ss%w\\rd'
URL = "http://proxy.example:3128"
FAR, CORP, CORP_GIT = "10.20.0.50", "10.20.0.10", "10.20.0.30"
CONFIG = "allow_domains: [allowed.example, only-proxy.example, inner.example, nowhere.example, split.example, n0.late.example, n1.late.example, n2.late.example, n3.late.example, private.example, db.internal, read.example]"


def sh(*a, **kw):
    return subprocess.run(a, capture_output=True, text=True, timeout=60, **kw)


def wan(*a):
    return ["ip", "netns", "exec", "wan", *a]


def vpn(up):
    sh("ip", "addr", "add" if up else "del", "10.77.0.1/24", "dev", "wan0", check=True)


def through():
    """What squid was asked for: user, method, target and what it said. Not the connections without
    a request: those are closed when there is no password to show."""
    try:
        return [x for x in map(str.split, open(D + "/access.log")) if x[1] != "-"]
    except FileNotFoundError:
        return []


class Since:
    """What squid was asked for from here on."""

    def __init__(self):
        self.n = len(through())

    def __call__(self):
        time.sleep(0.3)
        return through()[self.n:]


class Host(threading.Thread):
    """The program on the host: it answers the questions for the password."""

    def __init__(self):
        super().__init__(daemon=True)
        self.asked, self.password = [], PASSWORD
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(SOCK)
        self.s.sendall(b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.f = self.s.makefile("rb")
        while b"listening" not in self.f.readline():
            pass
        self.start()

    def run(self):
        for line in self.f:
            q = json.loads(line)
            if q["event"] == "proxy_password":
                self.asked.append((q["proxy"], q["user"]))
                a = {"missing": True, "hint": "run x"} if self.password is None else {"value_base64": b64(self.password)}
                api("POST", "/v1/events/%s/answer" % q["id"], {"proxy": q["proxy"], **a})


def way(url, user=None, ca=None):
    p = url and {"url": url, **({"user": user} if user else {}), **({"ca_pem": ca} if ca else {})}
    return api("PUT", "/v1/upstream-proxy", {"proxy": p})


def trouble():
    return (api("GET", "/v1/upstream-proxy")[1].get("error") or {}).get("why", "")


def http(name, z="a", ip=GOOD):
    return probe(z, "http", ip, "80", "--host", name)


def curl(name, *a):
    p = sh("ip", "netns", "exec", "zone-a", "curl", "-sSik", "--max-time", "20", "--resolve", "%s:443:%s" % (name, GOOD), *a, "https://%s/x" % name)
    return p.stdout + p.stderr


def passed():
    """The last connection that passed, as it is recorded."""
    time.sleep(0.3)
    out, after = None, 0
    while after is not None:
        p = api("GET", "/v1/records/tenant/a/conn?limit=1000&after=%d" % after)[1]
        out, after = ([r for r in p["records"] if r["event"] == "allow"] or [out])[-1], p["next"]
    return out


# --- squid
EC = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
sh(*EC, "-subj", "/CN=test proxy", "-addext", "keyUsage=critical,keyCertSign", "-keyout", D + "/root.key", "-out", D + "/root.pem", check=True)


def signed_by_root(name, to):
    sh(*EC, "-subj", "/CN=server", "-addext", "subjectAltName=DNS:" + name, "-addext", "basicConstraints=critical,CA:FALSE",
       "-CA", D + "/root.pem", "-CAkey", D + "/root.key", "-keyout", to + ".key", "-out", to + ".pem", check=True)


signed_by_root("proxy.example", D + "/cert")
CA = open(D + "/root.pem").read()
with open(D + "/passwd", "w") as f:
    f.write("%s:%s\n" % (USER, sh("openssl", "passwd", "-apr1", PASSWORD, check=True).stdout.strip()))
with open(D + "/hosts", "w") as f:
    f.write("%s only-proxy.example\n%s inner.example\n%s db.internal\n%s split.example\n" % (GOOD, PROXY, GOOD, CORP))
with open(D + "/squid.conf", "w") as f:
    f.write("""
http_port %(p)s:3127 name=open
http_port %(p)s:3128
http_port %(f)s:80 name=far
https_port %(p)s:3129 tls-cert=%(d)s/cert.pem tls-key=%(d)s/cert.key
auth_param basic program /usr/lib/squid/basic_ncsa_auth %(d)s/passwd
acl open myportname open far
acl known proxy_auth REQUIRED
acl good_ports port 443
acl CONNECT method CONNECT
http_access deny CONNECT !good_ports
http_access allow open
http_access allow known
http_access deny all
cache deny all
hosts_file %(d)s/hosts
dns_nameservers 198.51.100.53
logformat short %%un %%rm %%ru %%Ss/%%03>Hs
access_log stdio:%(d)s/access.log short
logfile_rotate 0
buffered_logs off
cache_log %(d)s/cache.log
pid_filename %(d)s/squid.pid
coredump_dir %(d)s
max_filedescriptors 1024
shutdown_lifetime 1 second
""" % {"p": PROXY, "f": FAR, "d": D})
shutil.chown(D, "proxy", "proxy")
os.chmod(D + "/cert.key", 0o644)
sh("ip", "-n", "wan", "addr", "add", PROXY + "/24", "dev", "eth0", check=True)
sh("ip", "-n", "wan", "addr", "add", FAR + "/32", "dev", "eth0", check=True)
squid = subprocess.Popen(wan("squid", "-N", "-f", D + "/squid.conf"), stdout=open(D + "/squid.out", "w"), stderr=subprocess.STDOUT)
vpn(True)
for _ in range(400):
    try:
        socket.create_connection((PROXY, 3129), 1).close()
        break
    except OSError:
        time.sleep(0.1)
else:
    row("proxy.squid", False, "squid did not start: " + (open(D + "/squid.out").read() + sh("tail", "-n", "3", D + "/cache.log").stdout)[-250:])
    done()

log0 = os.path.getsize(LOG)
config("managed", "upstream_proxy: {from_api: true}\n")
gw = start()
host = Host()
create("a")
PRIVATE = CONFIG + "\nallow_private: [{host: corp.example, range: 10.20.0.0/16}, {host: corp-git.example, range: 10.20.0.0/16, ports: [22]}]\n"
apply("a", PRIVATE)


def corp(s):
    return s.startswith("ok server corp ")



# --- proxy.not-said
c = Checks("proxy.not-said")
c("DNS", dns("a", "allowed.example"), lambda s: "rcode=2" in s)
c("TLS", tls("a", "allowed.example"), refused)
c("a host opened by allow_private", (dns("a", "corp.example"), tls("a", "corp.example", CORP), http("corp.example", ip=CORP)),
  lambda x: "rcode=2" in x[0] and refused(x[1]) and refused(x[2]))
c("why", trouble(), lambda s: "the host has not said yet" in s)
c("the CLI", sh("sekimore-gw", "status").stdout, lambda s: "no way out (the host has not said yet" in s)
c("there is none", way(None), (200, {"state": "none", "changed": True}))
c("DNS then", dns("a", "allowed.example"), YES)
c("TLS then", tls("a", "allowed.example"), passes)
c("the private host then", tls("a", "corp.example", CORP), corp)
apply("a", CONFIG)
c.done("before the host says whether there is a proxy nothing goes out, not to a host opened by allow_private either, and status says why; once it says that there is none, the way is straight")

# --- proxy.auth
c = Checks("proxy.auth")
held = Hold("a", "allowed.example")
s = Since()
c("set", way(URL, USER)[1], lambda v: (v["state"], v["url"], v["user"], v["addresses_checked"], v["error"]) == ("proxy", URL, USER, False, None))
c("a connection from before", held.end(), lambda x: x != ECHO)
c("said again", way(URL, USER)[1]["changed"], False)
many = parallel([lambda: tls("a", "allowed.example")] * 6)
c("TLS", many, lambda m: all(map(passes, m)))
c("HTTP", http("allowed.example"), "ok server good host=allowed.example")
c("what squid saw", s(), [[USER, "CONNECT", "allowed.example:443", "TCP_TUNNEL/200"]] * 6 + [[USER, "GET", "http://allowed.example/", "TCP_MISS/200"]])
c("asked for the password", host.asked, [(URL, USER)])
c("not in the rules", tls("a", "denied.example"), refused)
c("not asked of squid", [x for x in s() if "denied" in x[2]], [])
c("records", passed(), lambda r: (r["to"], r["via"], r["address"]) == ("allowed.example:80", "upstream proxy", "looked up again by the proxy"))
c.done("a proxy at a private address with a user and a password: TLS by CONNECT and HTTP go through it, as squid's log says, with the password asked for once; the open connection from before ended")

# --- proxy.names
c = Checks("proxy.names")
s = Since()
c("only the proxy knows it", dns("a", "only-proxy.example"), "ok rcode=0 answers=192.0.2.1")
c("TLS to that", tls("a", "only-proxy.example", "192.0.2.1"), passes)
c("the record", passed(), lambda r: (r["to"], r.get("address")) == ("only-proxy.example:443", "not checked"))
c("known here and private", (dns("a", "private.example"), tls("a", "private.example")), lambda x: x[0] == NX and refused(x[1]))
c("a name of a network inside", (dns("a", "db.internal"), tls("a", "db.internal")), lambda x: x[0] == NX and refused(x[1]))
c("nobody knows it", curl("nowhere.example"), lambda x: "HTTP/" not in x)
c("squid was asked for", [x[2] for x in s()], ["only-proxy.example:443", "nowhere.example:443"])
# the limit: what the proxy makes of a name it alone knows is its own
http("inner.example", ip="192.0.2.1")
c("the limit", s()[-1][2], "http://inner.example/")
# and so it is for a name that the gateway checked: here it is public, squid has it at a private address
c("the same limit", (dns("a", "split.example"), http("split.example")), lambda x: x[0] == YES and corp(x[1]))
c("which the record does not hide", passed(), lambda r: (r["to"], r.get("address")) == ("split.example:80", "looked up again by the proxy"))
c.done("a name that only squid can look up works, and its record says that the address was not checked; one that is at a private address here, and x.internal, are refused and squid is not asked. LIMIT: squid looks each name up itself, and one that it has at a private address reaches that, whatever the gateway found; the record says that it is looked up again")

# --- proxy.answers: nothing of the proxy in what a zone gets
c = Checks("proxy.answers")
said = probe("a", "raw", GOOD, "80", "--data", "GET / HTTP/1.1\\r\\nHost: allowed.example\\r\\nProxy-Authorization: Basic eDp5\\r\\n\\r\\n")
c("an answer", said, lambda x: "server good" in x and not re.search("(?i)via|squid|x-cache|proxy", x))
said = probe("a", "raw", GOOD, "80", "--data", "GET / HTTP/1.1\\r\\nHost: nowhere.example\\r\\n\\r\\n")
c("a page of squid's", said, lambda x: "sekimore-gw: nowhere.example" in x and "refused on the way out (503)" in x and not re.search("(?i)via|squid|x-cache|proxy", x))
s = Since()
c("TRACE", probe("a", "raw", GOOD, "80", "--data", "TRACE / HTTP/1.1\\r\\nHost: allowed.example\\r\\n\\r\\n"), lambda x: "HTTP/" not in x)
c("TRACE at squid", s(), [])
c.done("answers come without Via, X-Cache and the like, a page of squid's own is replaced, TRACE is refused, and the zone's own Proxy-Authorization goes nowhere")

# --- proxy.servers-407: a server can say 407 as well
c = Checks("proxy.servers-407")
ask = ("a", "raw", GOOD, "80", "--data", "GET /407 HTTP/1.1\\r\\nHost: allowed.example\\r\\n\\r\\n")
for user in (USER, None):
    way(None)
    way(*((URL, USER) if user else ("http://proxy.example:3127",)))
    n, s = len(host.asked), Since()
    # the first of all, when the password was not taken yet, and later ones
    for i in range(3):
        c("the answer", probe(*ask), lambda x: "refused on the way out (407)" in x)
    c("it is the server's, squid says", [x for x in s() if x[1] == "GET"], [[USER if user else "-", "GET", "http://allowed.example/407", "TCP_MISS/407"]] * 3)
    c("squid refused nothing", [x for x in s() if "DENIED" in x[3]], [])
    c("the others", (passes(tls("a", "allowed.example")), http("allowed.example")), (True, "ok server good host=allowed.example"))
    c("no trouble", trouble(), "")
    c("asked for the password", len(host.asked) - n, 1 if user else 0)
# port 443 of it drops everything, so squid says nothing to a CONNECT, and the password is not taken yet
sh(*wan("nft", "add table ip silent; add chain ip silent in { type filter hook input priority 0; }; add rule ip silent in tcp dport 443 drop"), check=True)
way(None)
way(URL, USER)
s = Since()
silent = sh("ip", "netns", "exec", "zone-a", "curl", "-sS", "--max-time", "25", "--resolve", "allowed.example:80:" + GOOD, "http://allowed.example/407")
c("the answer of the silent one", silent.stdout + silent.stderr, lambda x: "refused on the way out (407)" in x)
sh(*wan("nft", "delete table ip silent"), check=True)
c("the others after it", (passes(tls("a", "allowed.example")), trouble()), (True, ""))
c("squid passed the 407 on", [x[3] for x in s() if x[1] == "GET"], ["TCP_MISS/407"])
way(URL, USER)
c.done("a server behind squid that answers 407 costs only its own request, also when its port 443 does not answer and the password was not taken yet: the password stays, others get through, and status has no trouble; the same without a user")

# --- proxy.changed: the way changes while a connection is being made
c = Checks("proxy.changed")


def late(what, to):
    """`what` for a name whose address takes a second, with the way changed meanwhile."""
    got = []
    t = threading.Thread(target=lambda: got.append(what()))
    t.start()
    time.sleep(0.4)
    c("changed", way(*to)[1]["changed"], True)
    t.join()
    return got[0]


# each its own name: an address that is known takes no second
for a, b, what in (("n0", "n1", http), ("n2", "n3", lambda name: tls("a", name))):
    way(None)
    n, s = open(OUT + "/servers.log").read().count("http host=n"), Since()
    c("from straight to a proxy", late(lambda: what(a + ".late.example"), (URL, USER)), refused)
    c("nothing went straight", open(OUT + "/servers.log").read().count("http host=n"), n)
    c("from one proxy to another", late(lambda: what(b + ".late.example"), ("http://proxy.example:3127",)), refused)
    c("squid got neither", [x for x in s() if "late" in x[2]], [])
way(URL, USER)
c("the next one", http("n1.late.example"), "ok server good host=n1.late.example")
c.done("a connection that was being made when the way changed sends nothing the old way, neither straight nor through the proxy before; the next one takes the new way")

# --- proxy.vpn
c = Checks("proxy.vpn")
vpn(False)
n0 = open(OUT + "/servers.log").read().count("http host=allowed.example")
t = time.time()
c("TLS", tls("a", "allowed.example"), refused)
c("HTTP", http("allowed.example"), refused)
time.sleep(max(0, 11 - (time.time() - t)))
c("why", trouble(), lambda x: "no connection to the upstream proxy" in x and "VPN" in x)
c("the CLI", sh("sekimore-gw", "status").stdout, lambda x: "no way out (no connection to the upstream proxy" in x)
r = api("POST", "/v1/upstream-proxy/check")
c("a check", (r[0], r[1]["ok"], "VPN" in (r[1]["error"] or "")), (200, False, True))
c("nothing went around it", open(OUT + "/servers.log").read().count("http host=allowed.example"), n0)
vpn(True)
c("TLS after it is up", tls("a", "allowed.example"), passes)
c("no trouble any more", trouble(), "")
c("a check then", api("POST", "/v1/upstream-proxy/check"), (200, {"ok": True, "error": None}))
c.done("without the VPN nothing gets out, and status says that there is no connection to the proxy and that the VPN may not be up; once it is up the next connection works, with nothing to do")

# --- proxy.private: hosts opened by name and range (allow_private) go straight there
c = Checks("proxy.private")
apply("a", PRIVATE)
s = Since()
c("DNS", dns("a", "corp.example"), "ok rcode=0 answers=" + CORP)
c("TLS", tls("a", "corp.example", CORP), corp)
c("the record", passed(), lambda r: (r["to"], r.get("private"), "via" in r, "address" in r) == (CORP + ":443", True, False, False))
c("HTTP", http("corp.example", ip=CORP), corp)
dns("a", "corp-git.example")
c("SSH", probe("a", "tcp", CORP_GIT, "22"), "ok SSH-2.0-corp")
c("squid saw none of it", s(), [])
c("a public host still goes through it", (passes(tls("a", "allowed.example")), [x[2] for x in s()]), (True, ["allowed.example:443"]))
vpn(False)
c("without the proxy", (corp(tls("a", "corp.example", CORP)), refused(tls("a", "allowed.example"))), (True, True))
vpn(True)
# known to squid only: once with an entry for a range, once with allow_domains alone
s = Since()
held = Hold("a", "only-proxy.example")
c("open through squid", held.opened, lambda x: x.startswith("open"))
apply("a", PRIVATE.replace("[{", "[{host: only-proxy.example, range: 10.20.0.0/16}, {"))
c("the gateway alone looks it up", (dns("a", "only-proxy.example"), tls("a", "only-proxy.example", "192.0.2.1")), lambda x: x[0] == NX and refused(x[1]))
# squid writes a tunnel down at its end
c("squid was asked at most for the first", [x[2] for x in s() if "only-proxy" in x[2]], lambda x: len(x) < 2)
apply("a", PRIVATE.replace("only-proxy.example, ", "").replace("[{", "[{host: only-proxy.example, range: 10.20.0.0/16}, {"))
c("the open one, without allow_domains", held.end(), lambda x: x != ECHO)
c("squid had one in all", [x[2] for x in s() if "only-proxy" in x[2]], ["only-proxy.example:443"])
c.done("with a proxy a host opened by allow_private gets TLS, HTTP and SSH straight from the gateway, also while the proxy is away; squid sees none of it. A name with such an entry that only squid knows is refused and squid not asked; a connection through squid ends when the name is left with a private range alone")

# --- proxy.own-address: the proxy itself, as a zone would like to have it
c = Checks("proxy.own-address")
BOTH = "allow_domains: [allowed.example, proxy.example, far-proxy.example]\n"
apply("a", BOTH)
s = Since()
c("by allow_domains", (dns("a", "proxy.example"), tls("a", "proxy.example", PROXY), http("proxy.example", ip=PROXY)), lambda x: x[0] == NX and refused(x[1]) and refused(x[2]))
c("squid was not asked", s(), [])
way("http://far-proxy.example:80")
c("the other one carries", (passes(tls("a", "allowed.example")), [x[2] for x in s()]), (True, ["allowed.example:443"]))
c("by allow_domains", (dns("a", "far-proxy.example"), http("far-proxy.example", ip=FAR)), lambda x: x[0] == NX and refused(x[1]))
apply("a", BOTH + "allow_private: [{host: corp.example, range: 10.20.0.0/16}]\n")
c("its address in the range of another name", (http("far-proxy.example", ip=FAR), http("corp.example", ip=FAR)), lambda x: refused(x[0]) and corp(x[1]))
c("squid got nothing of that", s()[1:], [])
apply("a", BOTH + "allow_private: [{host: far-proxy.example, range: 10.20.0.50, ports: [80]}]\n")
c("a rule that names it", (dns("a", "far-proxy.example"), http("far-proxy.example", ip=FAR)), lambda x: x[0] == "ok rcode=0 answers=" + FAR and not refused(x[1]))
apply("a", BOTH + "allow_private: [{host: proxy.example, range: 10.77.0.0/24}]\n")
c("a rule for one in a network of the gateway", (dns("a", "proxy.example"), tls("a", "proxy.example", PROXY)), lambda x: x[0] == NX and refused(x[1]))
way(URL, USER)
apply("a", CONFIG)
c.done("allow_domains does not open the address of the proxy, nor does a range it is in when that is for another name; an entry of allow_private with its name does, but not where the gateway is itself in that network")

# --- proxy.password
c = Checks("proxy.password")
host.password = None
way(None)
way(URL, USER)
c("none", tls("a", "allowed.example"), refused)
c("why", trouble(), lambda x: "not set on the host: run x" in x)
host.password = "not the one!"
api("POST", "/v1/upstream-proxy/forget")
s = Since()
c("a wrong one", parallel([lambda: tls("a", "allowed.example")] * 8), lambda m: all(map(refused, m)))
c("squid got it", s(), [[USER, "CONNECT", "allowed.example:443", "TCP_DENIED/407"]])
c("why then", trouble(), lambda x: "refused the user name or the password" in x)
host.password = PASSWORD
c("the same one is not asked for again", (refused(tls("a", "allowed.example")), len(s())), (True, 1))
c("told of another one", api("POST", "/v1/upstream-proxy/forget")[1]["error"], None)
c("TLS", tls("a", "allowed.example"), passes)
way("http://proxy.example:3128")
c("without a user", tls("a", "allowed.example"), refused)
c("why without", trouble(), lambda x: "wants a user name and a password, and none is set" in x)
way("http://proxy.example:3127")
c("one that wants none", tls("a", "allowed.example"), passes)
c.done("no password, a wrong one and no user: refused, each with its reason; of eight connections with a wrong password one showed it, so no account is locked; after the host says that there is another one it works at once")

# --- proxy.tls
c = Checks("proxy.tls")
way("https://proxy.example:3129", USER, CA)
s = Since()
c("TLS", tls("a", "allowed.example"), passes)
c("HTTP", http("allowed.example"), "ok server good host=allowed.example")
c("what squid saw", [x[:2] for x in s()], [[USER, "CONNECT"], [USER, "GET"]])
way("https://proxy.example:3129", USER)
c("without its CA", tls("a", "allowed.example"), refused)
c("why", trouble(), lambda x: "no CA known here signed its certificate" in x)
way("https://proxy.example:3128", USER, CA)
c("http by https", tls("a", "allowed.example"), refused)
c("why that", trouble(), lambda x: "begin with http://" in x)
way("http://proxy.example:3129", USER)
c("https by http", tls("a", "allowed.example"), refused)
c("why this", trouble(), lambda x: "upstream proxy http://proxy.example:3129" in x or "no HTTP proxy" in x)
c("on this computer", way("http://127.0.0.1:3128"), lambda r: r[0] == 422 and "loopback" in r[1]["error"])
r = way("http://gateway:hunter2@proxy.example:3128")
c("a password in the URL", (r[0], "hunter2" in json.dumps(r[1])), (422, False))
c.done("a proxy at https:// with its CA works; without the CA, http taken for https and the other way round, one on 127.0.0.1 and a password in the URL: a reason for each")

# --- proxy.login: the sign-in
c = Checks("proxy.login")
way(URL, USER)
from_login = tempfile.mkdtemp()
signed_by_root("read.example", from_login + "/server")
shutil.copy(D + "/root.pem", "/usr/local/share/ca-certificates/netns-test-proxy.crt")
sh("update-ca-certificates", check=True)
web = subprocess.Popen(wan("python3", HERE + "/login.py", "--serve", from_login), stdout=subprocess.PIPE)
web.stdout.readline()
json.dump([{"error": "access_denied"}], open(from_login + "/polls", "w"))
gw.send_signal(signal.SIGHUP)  # the CAs of the system are read again
time.sleep(1)
c("a reload keeps what the host said", api("GET", "/v1/upstream-proxy")[1]["url"], URL)
s = Since()
x = socket.socket(socket.AF_UNIX)
x.settimeout(30)
x.connect(SOCK)
body = json.dumps({"name": "github", "host": "read.example", "client_id": "test-id", "scopes": ["repo"]}).encode()
x.sendall(b"POST /v1/logins HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
got = b""
while b'"event":"device"' not in got and b"failed" not in got:
    got += x.recv(4096)
c("a sign-in", got, lambda b: b"ABCD-1234" in b)
x.close()
c("what squid saw", s()[:1], [[USER, "CONNECT", "read.example:443", "TCP_TUNNEL/200"]])
c.done("the sign-in to a forge goes through it as well; a reload keeps what the host said")

# --- proxy.file: mode standalone
c = Checks("proxy.file")
gw.send_signal(signal.SIGTERM)
gw.wait(15)
os.mkdir(D + "/cred")
with open(D + "/cred/upstream-proxy-password", "w") as f:
    f.write(PASSWORD + "\n")
w = wire("a")
TENANT = "tenants:\n  - {name: a, mac: '%s', address: %s, peer: {mac: '%s', address: %s}, allow_domains: [allowed.example, read.example], domain_handlers: {read.example: {handler: read-only}}, allow_tcp: ['git.example:22']}\n" % (
    w["mac"], w["address"], w["peer"]["mac"], w["peer"]["address"])
ONE = "upstream_proxy: {url: '%s', user: %s}\n" % (URL, USER)
config("standalone", ONE + TENANT)
os.environ["CREDENTIALS_DIRECTORY"] = D + "/cred"
gw = start()
s = Since()
c("TLS", tls("a", "allowed.example"), passes)
c("squid", s(), [[USER, "CONNECT", "allowed.example:443", "TCP_TUNNEL/200"]])
dns("a", "git.example")
c("SSH where squid lets only 443", probe("a", "tcp", GIT, "22"), refused)
time.sleep(0.5)
c("why", open(LOG).read()[log0:], lambda x: "did not connect to git.example:22: 403 Forbidden (many proxies connect to port 443 only)" in x)
s = Since()
c("a judged request", curl("read.example"), lambda x: " 401 " in x)
c("squid then", s(), [[USER, "CONNECT", "read.example:443", "TCP_TUNNEL/200"]])
vpn(False)
said = curl("read.example")
c("told without the proxy", said, lambda x: "HTTP/1.1 502" in x and "the gateway has no way out now" in x and "10.77" not in x and "proxy" not in x)
vpn(True)
c("not by the API", way(None)[0], 409)
config("standalone", TENANT)
gw.send_signal(signal.SIGHUP)
time.sleep(1)
s = Since()
c("taken out by a reload", (passes(tls("a", "allowed.example")), s()), (True, []))
c("SSH then", probe("a", "tcp", GIT, "22"), "ok SSH-2.0-git")
c.done("mode standalone: the proxy is in the file and the password a credential of the service; SSH to a proxy that connects only to 443 is refused with that as the reason; the requests of a handler go through it, and without the proxy the zone is told only that there is no way out; a reload without the proxy goes straight again")

# --- proxy.secret
c = Checks("proxy.secret")
time.sleep(1)
gw.send_signal(signal.SIGTERM)
gw.wait(15)
forms = [PASSWORD, json.dumps(PASSWORD)[1:-1], b64(PASSWORD), b64(USER + ":" + PASSWORD), "not the one!", b64("not the one!"), b64(USER + ":not the one!")]
found = sh("grep", "-rlF", *[x for f in forms for x in ("-e", f)], "/var/lib/sekimore-gw", "/run/sekimore-gw", CONF).stdout.split()
c("on disk", found, [])
log = open(LOG).read()[log0:]
c("in the log", [f for f in forms if f in log], [])
c("the log is there", "upstream proxy" in log, True)
c.done("neither the password nor the header with it is in the records, the log or the configuration")
web.kill()
squid.terminate()
squid.wait(40)
vpn(False)
done()
