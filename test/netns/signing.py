#!/usr/bin/env python3
"""The rows of signing (`git_signing`): the real git in the zones, signing with a key that is in a
real ssh-agent outside of them, a throwaway one. In place of the program on the host a relay here
hands what comes over the service's socket to that agent, without a filter of its own. Run by run.sh
after records.py. Standard library and openssh-client only.

  signing.py OUT_DIR GW_LOG
"""

import hashlib
import stat
import struct
import tempfile

from harness import *

D = tempfile.mkdtemp(prefix="signing-")
os.chmod(D, 0o755)
HOST = "/run/sekimore-gw/signing.sock"
ON = "git_signing: true"
AGENT = {**os.environ, "SSH_AUTH_SOCK": D + "/agent"}


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, timeout=120, **k)


def frame(s):
    """One message with its length, or None at the end."""
    b = b""
    while len(b) < 4 or len(b) < 4 + struct.unpack(">I", b[:4])[0]:
        r = s.recv(65536)
        if not r:
            return None
        b += r
    return b


class Host:
    """The host's stream to the agent."""

    def __init__(self, delay=0.0):
        self.delay, self.asked = delay, 0
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(HOST)
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def run(self):
        a = socket.socket(socket.AF_UNIX)
        a.connect(D + "/agent")
        try:
            while (m := frame(self.s)) is not None:
                self.asked += 1
                time.sleep(self.delay)
                a.sendall(m)
                self.s.sendall(frame(a))
        except OSError:
            pass
        self.s.close()

    def end(self):
        try:
            self.s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.t.join()


# In a zone: a unix socket for ssh-keygen, joined with the port of the gateway, and a command with it
JOIN = """import os,socket,subprocess,sys,threading
path,gw=sys.argv[1:3]
l=socket.socket(socket.AF_UNIX); l.bind(path); l.listen(16)
def copy(a,b):
    try:
        while (d:=a.recv(65536)): b.sendall(d)
    except OSError: pass
    for s in (a,b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def serve():
    while True:
        c,_=l.accept()
        try: u=socket.create_connection((gw,15002),5)
        except OSError: c.close(); continue
        for x in ((c,u),(u,c)): threading.Thread(target=copy,args=x,daemon=True).start()
threading.Thread(target=serve,daemon=True).start()
r=subprocess.run(sys.argv[3:],env={**os.environ,"SSH_AUTH_SOCK":path}).returncode
os.remove(path); sys.exit(r)
"""
joins = 0


def zone(z, *cmd):
    global joins
    joins += 1
    return sh("ip", "netns", "exec", "zone-" + z, "python3", "-c", JOIN, "%s/j%d" % (D, joins), GW[z], *cmd)


def git(z, *a):
    return zone(z, "git", "-C", "%s/repo-%s" % (D, z), *a)


def commit(z, what="x"):
    p = git(z, "commit", "-q", "-S", "--allow-empty", "-m", what)
    return p.returncode, p.stderr


def good(z, rev="HEAD"):
    p = sh("git", "-C", "%s/repo-%s" % (D, z), "log", "-1", "--format=%G? %GK", rev)
    return p.stdout.strip()


def port(z):
    """How the port answers a zone."""
    return probe(z, "ports", GW[z], "15002", "--timeout", "1").strip()


def events(z, event="signature"):
    time.sleep(0.5)
    v = api("GET", "/v1/records/tenant/%s/conn?limit=1000" % z)[1]["records"]
    return [r for r in v if r["event"] == event]


def wait(f, want, secs=5):
    end = time.time() + secs
    while f() != want and time.time() < end:
        time.sleep(0.1)
    return f()


# --- the person's agent with two keys, and a repository for each zone
for k in ("mine", "other"):
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", "%s/%s" % (D, k), check=True)
agent = subprocess.Popen(["ssh-agent", "-D", "-a", D + "/agent"], stdout=subprocess.DEVNULL)
for _ in range(100):
    if os.path.exists(D + "/agent"):
        break
    time.sleep(0.05)
sh("ssh-add", "-q", D + "/mine", D + "/other", env=AGENT, check=True)
PUB = open(D + "/mine.pub").read().strip()
FP = sh("ssh-keygen", "-lf", D + "/mine.pub").stdout.split()[1]
KEYED = 'git_signing: {key: "%s"}' % FP
open(D + "/allowed", "w").write("t@t.example " + PUB + "\n")
for z in "ab":
    r = "%s/repo-%s" % (D, z)
    sh("git", "init", "-q", r, check=True)
    for k, v in (("user.name", "t"), ("user.email", "t@t.example"), ("gpg.format", "ssh"), ("user.signingkey", "key::" + PUB),
                 ("gpg.ssh.allowedSignersFile", D + "/allowed")):
        sh("git", "-C", r, "config", k, v, check=True)
KEY = open(D + "/mine").read()
for k in ("mine", "other"):  # the keys are in the agent only
    os.remove(D + "/" + k)
config("managed")
gw = start()
for z in "ab":
    create(z)

# --- signing.off
c = Checks("signing.off")
s = os.stat(HOST)
c("the host's socket", (stat.S_ISSOCK(s.st_mode), stat.S_IMODE(s.st_mode), s.st_uid), (True, 0o600, 0))
c("status without a stream", api("GET", "/v1/status")[1]["signing"], {"agent": False})
host = Host()
c("status with one", wait(lambda: api("GET", "/v1/status")[1]["signing"], {"agent": True}), {"agent": True})
for what, r in (("no word of it", apply("a", "{}", KEYED)), ("no key of the person", apply("a", ON)), ("the trusted zone", apply("a", ON, KEYED, trusted=True))):
    c(what, (r[0], tenants()["a"]["git_signing"], port("a")), (200, None, "15002 closed"))
c("commit", commit("a")[0], lambda n: n != 0)
c("rules another key signed", put("a", signed("a", rules(ON, KEYED, **now("a")), key=Signer(os.urandom(32))))[0], 403)
c("still off", port("a"), "15002 closed")
ck = check(ON, "{}", KEYED)[1]
c("the check shows it", (ck["changes"]["opens"], [(x["key"], x["entry"], x["effect"]) for x in ck["changes"]["added"]], ck["held_back"]), (True, [("git_signing", "true", "opens")], []))
ck = check(ON, "{}")[1]
c("and what is missing", (ck["changes"]["opens"], [x["by"] for x in ck["held_back"]]), (False, [["no git_signing.key in the settings"]]))
c("the agent was asked for nothing", host.asked, 0)
c.done("no port without `git_signing` in the approved request and a key in the settings, nor in the trusted zone, nor by rules nobody signed; the check says so")

# --- signing.git
c = Checks("signing.git")
c("rules", (apply("a", ON, KEYED)[0], tenants()["a"]["git_signing"]), (200, FP))
c("the port", (wait(lambda: port("a"), "15002 open"), port("b")), ("15002 open", "15002 closed"))
LISTED = ("import socket,sys\ns=socket.create_connection((sys.argv[1],15002),5); s.settimeout(5)\n"
          "try: s.sendall(b'\\0\\0\\0\\1\\x0b'); print(len(s.recv(9)))\nexcept OSError: print(0)")
for z, n in (("a", 9), ("b", 0)):  # a connection of b to that address ends in b's own egress
    c("a's port, asked by " + z, sh("ip", "netns", "exec", "zone-" + z, "python3", "-c", LISTED, GW["a"]).stdout.strip(), str(n))
c("commit", commit("a", "one"), (0, ""))
c("git takes it for good", good("a"), "G " + FP)
p = git("a", "tag", "-s", "-m", "x", "v1")
c("tag", (p.returncode, p.stderr), (0, ""))
c("the tag is good", sh("git", "-C", D + "/repo-a", "tag", "-v", "v1").stderr, lambda e: "Good" in e)
ev = events("a")
c("records", [(r["signed"], r["key"], r["hash"], len(r["digest"])) for r in ev if r["signed"]], [(True, FP, "sha512", 128)] * 2)
raw_commit = sh("git", "-C", D + "/repo-a", "cat-file", "commit", "HEAD").stdout
head, _, rest = raw_commit.partition("gpgsig ")
body = head + "\n" + rest.partition("-----END SSH SIGNATURE-----\n")[2].lstrip(" \n")
c("the hash is that of the commit", ev[0]["digest"] if ev else None, hashlib.sha512(body.encode()).hexdigest())
c.done("a commit and a tag signed by git in the zone with a key it does not have; git finds them good; each is in the records with the hash of what was signed")

# --- signing.bundle: a new repository with no setting of signatures, no SSH_AUTH_SOCK, only the bundle's files
c = Checks("signing.bundle")
b = api("GET", "/v1/tenants/a/bundle")[1]
os.makedirs(b["folder"])
for f in b["files"]:
    to = b["folder"] + "/" + f["path"]
    open(to, "wb").write(base64.b64decode(f["content_base64"]))
    os.chmod(to, int(f["mode"], 8))
sh("git", "init", "-q", D + "/plain", check=True)


def plain(*a):
    return in_a("git", "-C", D + "/plain", "-c", "user.name=t", "-c", "user.email=t@t.example", *a)


def in_a(*a):
    env = {"PATH": os.environ["PATH"], "HOME": D, "GIT_CONFIG_SYSTEM": b["folder"] + "/gitconfig", **{e["name"]: e["value"] for e in b["env"]}}
    p = sh("ip", "netns", "exec", "zone-a", *a, env=env)
    return p.returncode, p.stderr


def verified(*a):
    return sh("git", "-C", D + "/plain", "-c", "gpg.ssh.allowedSignersFile=" + D + "/allowed", *a).stderr


c("commit", plain("commit", "-q", "--allow-empty", "-m", "x"), (0, ""))
c("it is good", verified("verify-commit", "HEAD"), lambda e: "Good" in e and FP in e)
c("tag", plain("tag", "-m", "x", "v1"), (0, ""))
c("the tag is good", verified("verify-tag", "v1"), lambda e: "Good" in e and FP in e)
sh("ssh-add", "-q", "-d", D + "/mine.pub", env=AGENT, check=True)
c("without the key in the agent", plain("commit", "-q", "--allow-empty", "-m", "y"), lambda r: r[0] != 0 and "ssh-add has not added it" in r[1])
sh("ssh-add", "-q", "-", env=AGENT, input=KEY, check=True)
c("with it again", plain("commit", "-q", "--allow-empty", "-m", "y"), (0, ""))
c("log shows whose key it is", in_a("git", "-C", D + "/plain", "log", "-1", "--show-signature")[0], 0)
open(D + "/.gitconfig", "w").write("[user]\nsigningKey = 0123456789ABCDEF\n[gpg]\nformat = openpgp\n[gpg \"ssh\"]\nprogram = /opt/1Password/op-ssh-sign\n")
c("with a person's own settings", plain("commit", "-q", "--allow-empty", "-m", "own"), (0, ""))
c("it is good, too", verified("verify-commit", "HEAD"), lambda e: "Good" in e and FP in e)
os.remove(D + "/.gitconfig")
many = """for i in $(seq 24); do git init -q DIR/many$i; done 2>/dev/null
for i in $(seq 24); do git -C DIR/many$i -c user.name=t -c user.email=t@t.example commit -q --allow-empty -m x & done; wait
for i in $(seq 24); do git -C DIR/many$i log -1 --format=%GK; done | grep -c SHA256 >&2""".replace("DIR", D)
c("24 at once", in_a("sh", "-c", many), (0, "24\n"))
c.done("in a zone with the bundle's files git signs without any setting, also 24 at once and with settings of a person that name what only the host has; when the agent has lost the key the person reads that")

# --- signing.only-git
c = Checks("signing.only-git")
n = host.asked
open(D + "/file", "w").write("x")
open(D + "/pub", "w").write(PUB + "\n")
for what, cmd in (("for another purpose", ["ssh-keygen", "-Y", "sign", "-n", "file", "-f", D + "/pub", D + "/file"]),
                  ("with the other key", ["ssh-keygen", "-Y", "sign", "-n", "git", "-f", D + "/other.pub", D + "/file"])):
    p = zone("a", *cmd)
    c(what, (p.returncode != 0, os.path.exists(D + "/file.sig")), (True, False))
p = zone("a", "ssh-add", "-L")
c("the keys it sees", p.stdout.strip(), lambda s: s.split()[:2] == PUB.split()[:2] and "\n" not in s)
sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", D + "/new", check=True)
for what, cmd in (("adding a key", ["ssh-add", D + "/new"]), ("removing all", ["ssh-add", "-D"])):
    c(what, zone("a", *cmd).returncode != 0, True)
c("the agent has what it had", len(sh("ssh-add", "-L", env=AGENT).stdout.splitlines()), 2)
c("only lists reached the agent", host.asked - n, lambda x: x <= 4)
c("why", {r["reason"] for r in events("a") if not r["signed"]}, lambda s: len(s) >= 2)
c("still works", commit("a", "two"), (0, ""))
c.done("a signature for another purpose or with the person's other key, adding or removing keys: refused in the gateway and recorded; the zone sees one key of two")

# --- signing.no-host
c = Checks("signing.no-host")
host.end()
t = time.time()
c("commit without the host", commit("a")[0], lambda n: n != 0)
c("at once", time.time() - t, lambda s: s < 5)
c("why", events("a")[-1]["reason"], "the host has opened no stream to the agent")
host = Host()
c("with it again", (commit("a", "three"), good("a")), ((0, ""), "G " + FP))
newer = Host()
time.sleep(0.2)
c("a second stream takes over", (commit("a", "four"), newer.asked > 0), ((0, ""), True))
host = newer
c.done("while the host has no stream a commit fails at once with the reason in the records; with a new stream it works, no restart of anything")

# --- signing.fair: a zone that asks without end, and an agent that takes 200 ms for each
c = Checks("signing.fair")
host.end()
apply("b", ON, KEYED)
wait(lambda: port("b"), "15002 open")
c("b before", commit("b")[0], lambda n: n != 0)
host = Host(delay=0.2)
time.sleep(0.2)
LIST = """import socket,sys,threading,time
def run():
    while True:
        try:
            s=socket.create_connection((sys.argv[1],15002),5); s.settimeout(60)
            while True:
                s.sendall(b"\\0\\0\\0\\1\\x0b")
                if not s.recv(65536): break
        except OSError: time.sleep(.01)
for _ in range(40): threading.Thread(target=run,daemon=True).start()
time.sleep(120)
"""
loud = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c", LIST, GW["a"]])
time.sleep(1)
took = []
for i in range(5):
    t = time.time()
    c("commit in b", commit("b", str(i)), (0, ""))
    took.append(time.time() - t)
alone = 2 * 0.2
c("how long", max(took), lambda s: s < 2.5)
loud.kill()
loud.wait()
c.done("while zone a keeps 40 connections full of requests, a commit in b takes %.1f s at most (%.1f s with the agent to itself: it takes 0.2 s for each of two requests)" % (max(took), alone))

# --- signing.rules: turning it off
c = Checks("signing.rules")
host.end()
host = Host(delay=1.5)
kept = subprocess.Popen(["ip", "netns", "exec", "zone-a", "python3", "-c",
                         "import socket,sys\ns=socket.create_connection((sys.argv[1],15002),5); print('open',flush=True); s.settimeout(20)\n"
                         "try: print('closed' if s.recv(1)==b'' else 'data')\nexcept socket.timeout: print('still open')\nexcept OSError: print('closed')",
                         GW["a"]], stdout=subprocess.PIPE, text=True)
kept.stdout.readline()
under = {}
t = threading.Thread(target=lambda: under.update(r=commit("a", "late")))
t.start()
time.sleep(2)
was = sh("git", "-C", D + "/repo-a", "rev-parse", "HEAD").stdout
c("off", (apply("a", "{}", KEYED)[0], tenants()["a"]["git_signing"]), (200, None))
c("the reason in the zone, with the old bundle", plain("commit", "-q", "--allow-empty", "-m", "z"), lambda r: r[0] != 0 and "get the zone's bundle again" in r[1])
c("the open connection", kept.communicate()[0].strip(), "closed")
t.join()
c("a commit under way", (under["r"][0] != 0, sh("git", "-C", D + "/repo-a", "rev-parse", "HEAD").stdout == was), (True, True))
c("the port", wait(lambda: port("a"), "15002 closed"), "15002 closed")
c("b goes on", commit("b", "after"), (0, ""))
c("on again", (apply("a", ON, KEYED)[0], wait(lambda: port("a"), "15002 open"), commit("a", "again")), (200, "15002 open", (0, "")))
c("stopped", (stop("a")[0], port("a")), (200, "15002 filtered"))
c("deleted and made anew: off", (delete("a")[0], create("a")[0], port("a")), (200, 201, "15002 closed"))
c.done("rules without it close the port, the open connections and a request that waits for the agent, and leave the other tenant alone")

# --- signing.standalone, and a restart
c = Checks("signing.standalone")
gw.terminate()
gw.wait()
host.end()
w = wire("a")
config("standalone", "tenants:\n  - {name: a, mac: '%s', address: %s, peer: {mac: '%s', address: %s}, git_signing: '%s'}\n" % (
    w["mac"], w["address"], w["peer"]["mac"], w["peer"]["address"], FP))
gw = start()
c("the port", wait(lambda: port("a"), "15002 open"), "15002 open")
host = Host()
c("commit", (commit("a", "standalone"), good("a")), ((0, ""), "G " + FP))
c.done("`git_signing` in gateway.yml; after a restart the host opens a new stream")

host.end()
gw.terminate()
gw.wait()
agent.kill()
agent.wait()
done()
