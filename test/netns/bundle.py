#!/usr/bin/env python3
"""The rows of the bundle (`GET /v1/tenants/{t}/bundle`): the files of a tenant are put into its
zone as the README says, and the real git, curl and Python use them there. Each zone has a root
file system of its own, so that one zone's certificates are not another's nor the gateway's. The
server is that of terminate.py. Run by run.sh after terminate.py. Standard library only.

  bundle.py OUT_DIR GW_LOG
"""

import base64
import os
import re
import shutil
import subprocess
import tempfile
import time

from harness import *

D = tempfile.mkdtemp()
os.chmod(D, 0o755)
FOLDER = "/opt/sekimore/gateway"
NAMES = ["allowed.example", "read.example", "plain.example"]


def sh(*a, **kw):
    kw.setdefault("timeout", 60)
    return subprocess.run(a, capture_output=True, text=True, **kw)


# --- a public CA, which every zone and the gateway's host trust, and the server's certificate
key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
sh("openssl", "req", "-x509", *key, "-subj", "/CN=public root", "-addext", "keyUsage=critical,keyCertSign",
   "-keyout", D + "/root.key", "-out", D + "/root.pem", check=True)
for cert in ("server", "bad"):
    sh("openssl", "req", "-x509", *key, "-subj", "/CN=server", "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in NAMES),
       "-addext", "basicConstraints=critical,CA:FALSE", "-CA", D + "/root.pem", "-CAkey", D + "/root.key",
       "-keyout", "%s/%s.key" % (D, cert), "-out", "%s/%s.pem" % (D, cert), check=True)
shutil.copy(D + "/root.pem", "/usr/local/share/ca-certificates/netns-test.crt")
sh("update-ca-certificates", "--fresh", check=True)

work, repo = D + "/work", D + "/repos/o/r.git"
G = ["git", "-c", "user.name=t", "-c", "user.email=t@t.example", "-c", "init.defaultBranch=main"]
sh(*G, "init", "-q", "--bare", repo, check=True)
sh(*G, "init", "-q", work, check=True)
sh(*G, "-C", work, "commit", "-q", "--allow-empty", "-m", "one", check=True)
sh("git", "-C", work, "push", "-q", repo, "HEAD:main", check=True)

# --- the zones' file systems
ROOT = {}  # of each zone, the present one
os.mkdir(D + "/zones")
sh("mount", "-t", "tmpfs", "zones", D + "/zones", check=True)


def new_zone(z):
    """A container as its image has it, with nothing of the gateway in it."""
    top = "%s/zones/%s-%d" % (D, z, time.time_ns())
    ROOT[z] = top + "/root"
    for d in ("upper", "work", "root"):
        os.makedirs(top + "/" + d)
    sh("mount", "-t", "overlay", "overlay", "-o", "lowerdir=/,upperdir=%s/upper,workdir=%s/work" % (top, top), ROOT[z], check=True)
    sh("mount", "--rbind", "/dev", ROOT[z] + "/dev", check=True)
    open(ROOT[z] + "/etc/resolv.conf", "w").write("nameserver %s\n" % GW[z])


def zone(z, *a):
    return sh("ip", "netns", "exec", "zone-" + z, "chroot", ROOT[z], *a,
              env={"PATH": os.environ["PATH"], "HOME": "/root", "GIT_TERMINAL_PROMPT": "0", "GIT_SSH_COMMAND": "false"})


def bundle(z):
    return api("GET", "/v1/tenants/%s/bundle" % z)[1]


def put_files(z, b):
    """What the starter of the container does with the files, without reading them."""
    shutil.rmtree(ROOT[z] + FOLDER, ignore_errors=True)
    for f in b["files"]:
        to = "%s%s/%s" % (ROOT[z], b["folder"], f["path"])
        os.makedirs(os.path.dirname(to), exist_ok=True)
        open(to, "wb").write(base64.b64decode(f["content_base64"]))
        os.chmod(to, int(f["mode"], 8))


# as in the README
STORE = """set -e
ln -sf /opt/sekimore/gateway/ca.crt /usr/local/share/ca-certificates/sekimore-gw.crt
update-ca-certificates --fresh"""
GIT_INCLUDE = """git config --system --get-all include.path | grep -qxF /opt/sekimore/gateway/gitconfig ||
git config --system --add include.path /opt/sekimore/gateway/gitconfig"""


def install(z, b):
    put_files(z, b)
    for step in (STORE, GIT_INCLUDE):
        p = zone(z, "sh", "-c", step)
        if p.returncode:
            raise SystemExit("zone %s: %s: %s" % (z, step, p.stderr))


PY = ("import sys, urllib.request\n"
      "try: print(urllib.request.urlopen(sys.argv[1], timeout=20).status)\n"
      "except Exception as e: print(e)\n")
clones = 0


def clone(z, url):
    """What git says, '' if it cloned."""
    global clones
    clones += 1
    p = zone(z, "git", "clone", "-q", url, "/root/c%d" % clones)
    return p.stderr.strip() if p.returncode or p.stderr else ""


def curl(z, url):
    p = zone(z, "curl", "-sS", "--max-time", "20", "-o", "/dev/null", "-w", "%{http_code}", url)
    return p.stdout if p.returncode == 0 else p.stderr.strip()


def reach(z, name):
    """curl, Python and git to a name: 'ok' or what is wrong."""
    py = zone(z, "python3", "-c", PY, "https://%s/x" % name).stdout.strip()
    c, g = curl(z, "https://%s/x" % name), clone(z, "https://%s/git/o/r.git" % name)
    return ["ok" if c == "200" else c, "ok" if py == "200" else py, g or "ok"]


def openssl(z):
    """What a program says that uses OpenSSL's own folder of certificates."""
    p = zone(z, "sh", "-c", "openssl s_client -connect read.example:443 -servername read.example </dev/null")
    return [l.strip() for l in p.stdout.splitlines() if "Verify return code" in l][:1]


def untrusted(g):
    return all("certificate" in x.lower() for x in g)


def subjects(z):
    """The certificates in the zone's store."""
    pem = open(ROOT[z] + "/etc/ssl/certs/ca-certificates.crt").read()
    p = sh("openssl", "crl2pkcs7", "-nocrl", "-certfile", "/dev/stdin", input=pem)
    return [l for l in sh("openssl", "pkcs7", "-print_certs", "-noout", input=p.stdout).stdout.splitlines() if l.startswith("subject")]


def tenant(z, more=""):
    w = wire(z)
    return ("  - {name: %s, mac: '%s', address: %s, peer: {mac: '%s', address: %s}, allow_domains: [%s], domain_handlers: {read.example: {handler: read-only}}%s}\n" % (
        z, w["mac"], w["address"], w["peer"]["mac"], w["peer"]["address"], ", ".join(NAMES), more))


def begin():
    p = start()
    for _ in range(100):
        if all(dns(z, "read.example").startswith("ok rcode=0") for z in "ab"):
            return p
        time.sleep(0.05)
    raise SystemExit("no DNS from the tenants")


web = subprocess.Popen(["ip", "netns", "exec", "wan", "python3", HERE + "/terminate.py", "--serve", D], stdout=subprocess.PIPE)
web.stdout.readline()
config("standalone", "tenants:\n" + tenant("a") + tenant("b", ", allow_tcp: ['read.example:22']"))
gw = begin()
for z in "ab":
    new_zone(z)
OK = ["ok"] * 3

# --- bundle.content
c = Checks("bundle.content")
ba, bb = bundle("a"), bundle("b")
files = {f["path"]: base64.b64decode(f["content_base64"]) for f in ba["files"]}
program, licenses = files.pop("sekimore", b""), files.pop("sekimore.licenses.txt", b"")
files = {k: v.decode() for k, v in files.items()}
c("keys", {k: v for k, v in ba.items() if k not in ("files", "program")}, {"format": 1, "name": "a", "instance": None, "folder": FOLDER,
  "env": [{"name": n, "value": v} for n, v in (("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "include.path"), ("GIT_CONFIG_VALUE_0", FOLDER + "/gitconfig-signing"))]})
c("files", {f["path"]: f["mode"] for f in ba["files"]}, {"ca.crt": "0444", "gitconfig": "0444", "gitconfig-signing": "0444", "allowed_signers": "0444", "services.json": "0444", "sekimore": "0555", "sekimore.licenses.txt": "0444"})
c("the program", ba["program"], {"path": "sekimore", "arch": sh("dpkg", "--print-architecture").stdout.strip(), "version": sh("sekimore-gw", "--version").stdout.split()[-1]})
parts = re.split(r"\n===== (.*) =====\n", licenses.decode())
c("its licences", {k: len(v) > 2000 for k, v in zip(parts[1::2], parts[2::2])},
  {k: True for k in ("This program", "Apache License 2.0", "GNU Lesser General Public License 2.1", "GNU C Library", "Rust crates", "Rust standard library")})
c("nothing of who built it", [p for p in (b"/home/", b"/root/.cargo", b"/.cargo/") if p in program or p in open(os.path.realpath("/usr/bin/sekimore-gw"), "rb").read()], [])
c("the gateway", json.loads(files["services.json"]), {"format": 1, "gateway": GW["a"], "services": []})
c("the CA", files["ca.crt"], sh("sekimore-gw", "ca", "a").stdout)
c("no private key", "PRIVATE" in json.dumps(files), False)
c("each tenant its own", ba["files"][0] != bb["files"][0], True)
c("no such tenant, method", (api("GET", "/v1/tenants/x/bundle")[0], api("PUT", "/v1/tenants/a/bundle", {})[0]), (404, 405))
p = sh("sekimore-gw", "bundle", "a", D + "/out")
c("the CLI", (p.returncode, p.stdout, p.stderr, {n: open(D + "/out/" + n, "rb").read() for n in os.listdir(D + "/out")}),
  (0, "", "", {**{k: v.encode() for k, v in files.items()}, "sekimore": program, "sekimore.licenses.txt": licenses}))
p = sh("sekimore-gw", "bundle", "a", D + "/out")
c("not over what is there", (p.returncode, p.stderr.count("\n")), (1, 1))
c("the CLI, --json", json.loads(sh("sekimore-gw", "bundle", "a", "--json").stdout), ba)
c.done("the files and the variables, the same for each tenant; the program for this processor with its version and licences; the certificate of `sekimore-gw ca`, no private key; the CLI writes the same files")

# --- bundle.clients
c = Checks("bundle.clients")
c("before: not trusted", reach("a", "read.example"), untrusted)
before = subjects("a")
put_files("a", ba)
zone("a", "sh", "-c", GIT_INCLUDE)
g = reach("a", "read.example")
c("with git's settings only", (untrusted(g[:2]), g[2]), (True, "ok"))
install("a", ba)
c("a name with a handler", reach("a", "read.example"), OK)
for url in ("git@read.example:git/o/r.git", "ssh://git@read.example/git/o/r.git", "ssh://git@read.example:22/git/o/r.git"):
    c(url, clone("a", url), "")
after = subjects("a")
c("one more in the store, none less", (len(after) - len(before), [s for s in before if s not in after]), (1, []))
c("names without a handler, by the public roots", reach("a", "plain.example"), OK)
c("an SSH address of another host stays SSH", "read from remote" in clone("a", "git@plain.example:git/o/r.git"), True)
# the CLI's folder as it is, written under a umask that lets nobody else read
shutil.rmtree(ROOT["a"] + FOLDER)
c("the CLI under umask 077", sh("sh", "-c", 'umask 077; exec sekimore-gw bundle a "$0"', ROOT["a"] + FOLDER).returncode, 0)
USER = ("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "env", "HOME=/tmp")
c("an ordinary user: curl", zone("a", *USER, "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://read.example/x").stdout, "200")
p = zone("a", *USER, "git", "clone", "-q", "git@read.example:git/o/r.git", "/tmp/user")
c("an ordinary user: git", (p.returncode, p.stderr), (0, ""))
p = zone("a", *USER, FOLDER + "/sekimore", "--version")
c("an ordinary user: the zone's command", (p.returncode, p.stdout.split(" ")[0], p.stderr), (0, "sekimore", ""))
p = zone("a", FOLDER + "/sekimore", "whoami")
c("no service for the zone", (p.returncode, p.stdout, "services.json" in p.stderr), (1, "", True))
c.done("curl, Python and git trust the gateway for read.example, also as an ordinary user, git also by its SSH addresses; the store has one certificate more; plain.example is checked by the public roots")

# --- bundle.ssh: where the rules open SSH to the host, git's SSH addresses are left alone
c = Checks("bundle.ssh")
install("b", bb)
c("HTTPS", reach("b", "read.example"), OK)
c("the SSH address", "read from remote" in clone("b", "git@read.example:git/o/r.git"), True)
c.done("with read.example:22 in allow_tcp an SSH address stays SSH; HTTPS works as well")

# --- bundle.other-tenant
c = Checks("bundle.other-tenant")
new_zone("a")
install("a", bb)
c("b's files in a", reach("a", "read.example"), untrusted)
c("names without a handler", reach("a", "plain.example"), OK)
c.done("b's bundle in zone a: curl, Python and git refuse the gateway's certificate")

# --- bundle.renewed: a new start of the service has a new CA
c = Checks("bundle.renewed")
install("a", ba)
c("before", reach("a", "read.example"), OK)
gw.kill()
gw.wait()
gw = begin()
c("the old one after a restart", reach("a", "read.example"), untrusted)
c("names without a handler", reach("a", "plain.example"), OK)
install("a", bundle("a"))
c("the new one", reach("a", "read.example"), OK)
c("the new one, by OpenSSL's folder", openssl("a"), ["Verify return code: 0 (ok)"])
now_there = subjects("a")
c("the old one is gone from the store", (len(now_there), len([s for s in now_there if "sekimore-gw" in s])), (len(after), 1))
c("git's file has it once", zone("a", "git", "config", "--system", "--get-all", "include.path").stdout, FOLDER + "/gitconfig\n")
c.done("after a restart the old bundle is refused and only for the names with a handler; the new one, put in the same way into the running zone, replaces it")
gw.kill()
gw.wait()

# --- bundle.managed: which making of the tenant it is of
c = Checks("bundle.managed")
config("managed")
gw = start()
for t in api("GET", "/v1/tenants")[1]["leftovers"]:
    delete(t["name"])
one = create("a")[1]["instance"]
b1 = bundle("a")
c("instance", b1["instance"], one)
c("no rules: no name", base64.b64decode(b1["files"][1]["content_base64"]).count(b"\n"), 1)
stop("a")
c("stopped", api("GET", "/v1/tenants/a/bundle")[0], 409)
two = create("a")[1]["instance"]
b2 = bundle("a")
c("started again", (b2["instance"] == two != one, b2["files"][0] != b1["files"][0]), (True, True))
c.done("the bundle names the instance; a stopped tenant has none (409); started again it has another instance and another CA")

gw.kill()
gw.wait()
web.kill()
done()
