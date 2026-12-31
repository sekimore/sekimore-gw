#!/usr/bin/env python3
"""The rows of a forge (`forges`, mode: managed): the zone's real git and the command `sekimore` of
the package against a fake forge (forge.py), through the service with a token asked from the host.
Run by run.sh after signing.py. Standard library only.

  relay.py OUT_DIR GW_LOG
"""

import base64
import glob
import os
import shutil
import subprocess
import tempfile

from harness import *
from web import SERVER

D = tempfile.mkdtemp()
os.chmod(D, 0o755)
FOLDER = "/opt/sekimore/gateway"
GITS, API, LOGS = "forge.example", "api.forge.example", "x.logs.example"
TOKEN = "gho_0123456789abcdefABCDEF0123456789abcd"
seen = []  # all that the zone was shown


def sh(*a, **kw):
    return subprocess.run(a, capture_output=True, text=True, timeout=120, **kw)


def zone(*a, cwd=D):
    env = {"PATH": os.environ["PATH"], "HOME": D + "/home", "GIT_CONFIG_SYSTEM": FOLDER + "/gitconfig", "GIT_TERMINAL_PROMPT": "0",
           "GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "A", "GIT_COMMITTER_EMAIL": "a@example.com"}
    p = sh("ip", "netns", "exec", "zone-a", *a, cwd=cwd, env=env)
    seen.append(p.stdout + p.stderr)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def git(*a):
    return zone("git", *a, cwd=D + "/work")


def gh(*a, repo="org/app"):
    return zone(FOLDER + "/sekimore", "github", *a, "--repo", repo)


def curl(url, *a):
    code, out, err = zone("curl", "-sS", "--max-time", "30", "--cacert", FOLDER + "/ca.crt", "-w", "\n%{http_code}", url, *a)
    body, _, status = out.rpartition("\n")
    return status if code == 0 else err, body


def reached():
    try:
        return [json.loads(l) for l in open(D + "/forge.log")]
    except FileNotFoundError:
        return []


def tip(branch):
    return sh("git", "-C", D + "/repos/org/app.git", "rev-parse", "-q", "--verify", "refs/heads/" + branch).stdout.strip()


class Host:
    """Listens on the stream of events and gives the token for each question."""

    def __init__(self):
        self.asked = []
        self.no = None  # what it says instead of the token
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(SOCK)
        self.s.sendall(b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.f = self.s.makefile("rb")
        while self.f.readline() != b"\r\n":
            pass
        self.f.readline()
        threading.Thread(target=self.run, daemon=True).start()

    def close(self):
        self.s.shutdown(socket.SHUT_RDWR)
        time.sleep(0.5)

    def run(self):
        for line in self.f:
            e = json.loads(line)
            if e["event"] == "secret":
                self.asked.append((e["tenant"], e["name"]))
                api("POST", "/v1/events/%s/answer" % e["id"], {"tenant": e["tenant"], "name": e["name"], **(self.no or {"value_base64": b64(TOKEN)})})


HOSTS = "allow_domains: [%s, %s]\n" % (GITS, API)
SECRET = "secrets: {github: {to: [%s, %s], as: forge, zone: both}}\n" % (GITS, API)
FORGE = """forges:
- host: %s
  api: %s
  log_hosts: [.logs.example]
  permissions: {allow: [pr:read, pr:create, pr:merge, issue:read, issue:comment, ci:read, project:read]}
  repos: [{name: org/app, mode: read-write, push: ['me/*'], bases: [main]}, {name: org/endless}]
  boards: [{name: orgs/org/projects/3}]
""" % (GITS, API)

# --- certificates and the repository
key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2"]
sh("openssl", "req", "-x509", *key, "-subj", "/CN=test forge", "-addext", "keyUsage=critical,keyCertSign", "-keyout", D + "/root.key", "-out", D + "/root.pem", check=True)
for cert in ("server", "bad"):
    sh("openssl", "req", "-x509", *key, "-subj", "/CN=server", "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in (GITS, API, LOGS)),
       "-addext", "basicConstraints=critical,CA:FALSE", "-CA", D + "/root.pem", "-CAkey", D + "/root.key",
       "-keyout", "%s/%s.key" % (D, cert), "-out", "%s/%s.pem" % (D, cert), check=True)
shutil.copy(D + "/root.pem", "/usr/local/share/ca-certificates/netns-test-forge.crt")
sh("update-ca-certificates", check=True)
os.makedirs("/etc/netns/zone-a", exist_ok=True)
open("/etc/netns/zone-a/resolv.conf", "w").write("nameserver %s\n" % GW["a"])
os.mkdir(D + "/home")
G = ["git", "-c", "user.name=t", "-c", "user.email=t@t.example", "-c", "init.defaultBranch=main"]
sh(*G, "init", "-q", "--bare", D + "/repos/org/app.git", check=True)
sh(*G, "init", "-q", D + "/seed", check=True)
for n, branch in enumerate(("main", "topic", "late")):
    open(D + "/seed/a", "w").write("%d\n" % n)
    sh(*G, "-C", D + "/seed", "add", "a", check=True)
    sh(*G, "-C", D + "/seed", "commit", "-q", "-m", branch, check=True)
    sh(*G, "-C", D + "/seed", "push", "-q", D + "/repos/org/app.git", "HEAD:refs/heads/" + branch, check=True)
web = subprocess.Popen(["ip", "netns", "exec", "wan", "python3", "-B", HERE + "/forge.py", D, GITS], stdout=subprocess.PIPE)
web.stdout.readline()
config("managed")
gw = start()
create("a")

# --- forge.rules
c = Checks("forge.rules")
r = check(HOSTS + FORGE + SECRET, approved=HOSTS)[1]
shown = [(x["entry"], x["effect"]) for x in r["changes"]["added"]] if r.get("changes") else r
c("shown", [e for e in shown if "credential goes to" in e[0] or "judged by" in e[0]],
  [("%s api %s: the credential goes to %s and %s" % (GITS, API, GITS, API), "opens"), ("%s judged by these rules" % GITS, "closes")])
r = check(HOSTS + FORGE + SECRET, approved=HOSTS, forges_together=True)[1]["changes"]
said, names = r["forges"]["lines"], r["forges"]["names"]
c("what can do harm is told apart", [(x["what"], x["value"]) for x in said if x["weight"] == "harm" and x["subject"] == "forge"], [("api", API)])
c("put together they are the same ones", sorted((" ".join([x["host"], n, x["text"]] if n else [x["host"], x["text"]]), x["effect"]) for x in said for n in ([names[i] for i in x["of"]] or [None])),
  sorted(e for e in shown if e[0].startswith(GITS + " ")))
c("and not among the others", [x["entry"] for x in r["added"] if x["key"] == "forges"], [])
c("a token for a forge that is not in forges", apply("a", HOSTS + SECRET)[0], 422)
c("a token added in another way", apply("a", HOSTS + FORGE + SECRET.replace("as: forge", "as: bearer"))[0], 422)
c("the API of github.com elsewhere", apply("a", "allow_domains: [github.com, %s]\nforges: [{host: github.com, api: %s}]\n" % (API, API))[0], 422)
c("applied", apply("a", HOSTS + FORGE + SECRET)[0], 200)
c("the row", tenants()["a"]["domain_handlers"], {GITS: "forge", API: "forge"})
b = api("GET", "/v1/tenants/a/bundle")[1]
shutil.rmtree(FOLDER, ignore_errors=True)
os.makedirs(FOLDER)
for f in b["files"]:
    open(FOLDER + "/" + f["path"], "wb").write(base64.b64decode(f["content_base64"]))
    os.chmod(FOLDER + "/" + f["path"], int(f["mode"], 8))
c("the service", json.load(open(FOLDER + "/services.json")), {"format": 1, "gateway": GW["a"], "services": [{"name": "github", "url": "https://%s/sekimore/v1/github" % API}]})
c.done("a person is shown where the credential goes and that the hosts are judged; a token for a host that no forge has, or added in another way, is refused; both hosts have the forge's handler; the files say where the command finds the service")

# --- forge.git
c = Checks("forge.git")
p = zone("git", "clone", "-q", "https://%s/org/app.git" % GITS, D + "/work")
c("without the host", (p[0] != 0, "does not answer when it is asked for the credential for " + GITS in p[2]), (True, True))
c("nothing sent", reached(), [])
host = Host()
api("POST", "/v1/secrets/github/forget")  # nobody was there a moment ago: ask again at once
c("clone", zone("git", "clone", "-q", "git@%s:org/app.git" % GITS, D + "/work"), (0, "", ""))
git("switch", "-q", "-c", "me/x")
open(D + "/work/b", "w").write("b\n" * 100)
git("add", "b")
git("commit", "-q", "-m", "b")
c("push", git("push", "-q", "origin", "me/x")[0], 0)
c("it is there", tip("me/x"), git("rev-parse", "HEAD")[1])
main, n = tip("main"), len([l for l in reached() if "git-receive-pack" in l["path"] and l["method"] == "POST"])
p = git("push", "origin", "HEAD:main")
c("push to main", (p[0], "[remote rejected]" in p[2], tip("main") == main), (1, True, True))
c("no pack of it was sent", len([l for l in reached() if "git-receive-pack" in l["path"] and l["method"] == "POST"]), n)
c("fetch", git("fetch", "-q", "origin")[0], 0)
n = len(reached())
p = zone("git", "clone", "-q", "https://%s/org/other.git" % GITS, D + "/other")
c("another repository", (p[0] != 0, len(reached()) - n), (True, 0))
c("asked once", host.asked, [("a", "github")])
c("each with the credential", [l for l in reached() if not l["auth"]], [])
c.done("clone by the ssh address, fetch, and push of an allowed branch; without the token nothing is sent; a push to main is refused in git's own words and no pack goes out; a repository that is not in the rules is not asked for")

# --- forge.api: what is done every day, with the command of the package
c = Checks("forge.api")
for what, args, want in [
        ("pr list", ["pr", "list"], "#1 [open] The first change (me, main ← topic)"),
        ("pr status", ["pr", "status", "--number", "1"], "PR #1 [open] checks: failure (1 total)"),
        ("pr create", ["pr", "create", "--head", "me/x", "--base", "main", "--title", "new"], "/pull/8"),
        ("ci jobs", ["ci", "jobs", "--number", "1"], "ci / test [failure] job_id=90"),
        ("ci log", ["ci", "log", "--number", "1", "--window", "1"], "line 500"),
        ("issue list", ["issue", "list", "--limit", "2"], "#7 [open] Issue 7"),
        ("issue comment", ["issue", "comment", "--number", "3", "--body", "hello"], "ok"),
]:
    p = gh(*args)
    c(what, p[0] == 0 and want in p[1] or p, True)
p = zone(FOLDER + "/sekimore", "github", "project", "summary")
c("board", p[0] == 0 and "5 items" in p[1] or p, True)
c("the log without the credential", {l["auth"] for l in reached() if l["host"] == LOGS}, {False})
c("the rest with it", {l["auth"] for l in reached() if l["host"] != LOGS}, {True})
c("known to the fake", [l for l in reached() if l.get("unknown")], [])
c.done("pull requests, checks, jobs and a log, issues, a comment and the board; the log is fetched from its own host without the credential")

# --- forge.judged: nothing goes out without a verdict
c = Checks("forge.judged")
n = len(reached())
p = gh("issue", "create", "--title", "x")
c("not permitted", p[0] != 0 and "issue:create" in p[2] or p, True)
for what, a in [
        ("another repository", ["https://%s/repos/org/other" % API]), ("the person", ["https://%s/user" % API]), ("raw GraphQL", ["https://%s/graphql" % API, "-d", "{}"]),
        ("a file by git's host", ["https://%s/org/app/raw/main/a" % GITS]), ("the API by git's host", ["https://%s/repos/org/app/pulls" % GITS]),
        ("dots in the path", ["https://%s/repos/org/app/../other/pulls" % API, "--path-as-is"]), ("escaped dots", ["https://%s/repos/org/app/%%2e%%2e/other/pulls" % API, "--path-as-is"]),
        ("another method", ["https://%s/repos/org/app/pulls/1" % API, "-X", "DELETE"]), ("the method in a header", ["https://%s/repos/org/app/pulls/1" % API, "-X", "PUT", "-H", "X-HTTP-Method-Override: DELETE"]),
        ("another Host", ["https://%s/repos/org/app/pulls" % API, "-H", "Host: " + GITS])]:
    s = curl(*a)[0]
    c(what, s, lambda s: s in ("400", "403", "404", "405", "421"))
c("without TLS", curl("http://%s/repos/org/app/pulls" % API)[0], lambda s: s != "200")
c("sent for all these", len(reached()) - n, 0)
page, tried = 0, []
while page is not None:
    r = api("GET", "/v1/records/tenant/a/conn?limit=1000&after=%d" % page)[1]
    page, tried = r["next"], tried + [r.get("data", r) for r in r["records"] if r["event"] == "request refused"]
tried = [(r["reason"], r.get("operation"), r.get("subject")) for r in tried]
for t in [("not_permitted", "issue.create", "org/app"), ("repo_not_in_rules", "git-fetch", "org/other"), ("no_operation", None, "org/app"), ("no_operation", None, None)]:
    c("recorded: %s %s %s" % t, t in tried or tried, True)
# half of a forge is closed whole, and so is all of it when the rules have it no more
c("one host cut", apply("a", HOSTS + FORGE + SECRET, "ceiling: {deny_domains: [%s]}" % API)[0], 200)
c("the other is closed", [dns("a", h).startswith(NX) for h in (GITS, API)], [True, True])
c("no secret in the rules", apply("a", HOSTS + FORGE)[0], 200)
p = gh("pr", "list")
c("is told as that", p[0] != 0 and "signing in does not help" in p[2] or p, True)
c("applied again", apply("a", HOSTS + FORGE + SECRET)[0], 200)
c("works again", curl("https://%s/repos/org/app/pulls" % API)[0], "200")
c.done("a call the rules do not permit, other repositories, raw GraphQL, paths with dots, other methods and hosts, no TLS: refused, and the forge sees nothing of it; with one host cut by the ceiling the other is closed as well")

# --- forge.unsigned: what git and the command say when there is no credential
c = Checks("forge.unsigned")
LOGIN = "on the host, run sekimore-vm login github"
SAYS_NO = "gives no credential for %s. Tell the person what it says: " % GITS
SILENT = "does not answer when it is asked for the credential for %s. This does not mean that nobody is signed in" % GITS


def both_say(what, text, *not_):
    """Asked anew: what a clone and a list of the pull requests print."""
    api("POST", "/v1/secrets/github/forget")
    n = len(reached())
    for how, p in (("git", zone("git", "clone", "-q", "https://%s/org/app.git" % GITS, D + "/no")), ("the command", gh("pr", "list"))):
        c("%s: %s" % (what, how), p[0] != 0 and text in p[2] and not [x for x in not_ + ("\x1b", "\u202e") if x in p[2]] or p, True)
    return len(reached()) - n


host.close()
c("sent", both_say("the host stopped", SILENT, "sign in", "login"), 0)
host = Host()
for what, hint, text in [("never signed in, or logged out", LOGIN, SAYS_NO + LOGIN), ("no hint", None, "has to sign in to %s first, on the host" % GITS),
                         ("a hint with escapes", "run\x1b[31m\r\nthis \u202enow" + "x" * 300, SAYS_NO + "run [31m this nowx"),
                         ("cannot be read there", "the host cannot read it", SAYS_NO + "the host cannot read it")]:
    host.no = {"missing": True, **({"hint": hint} if hint else {})}
    c("sent", both_say(what, text), 0)
host.no = None
open(D + "/revoked", "w").close()
both_say("revoked", "does not accept the person's credential any more. The person has to sign in again: " + LOGIN)
os.unlink(D + "/revoked")
api("POST", "/v1/secrets/github/forget")
c("and works again", gh("pr", "list")[0], 0)
c.done("a clone and `sekimore github pr list`: the host does not answer, and nobody is told to sign in; the host's hint in one line, without escapes; no hint; the forge takes the credential no more: the command to type")

# --- forge.open: two zones that begin all the fetches they can and read none of them
c = Checks("forge.open")
CLIENT = """
import socket, ssl, sys, time
tls = ssl._create_unverified_context()
r = b"POST /org/endless.git/git-upload-pack HTTP/1.1\\r\\nHost: %s\\r\\nContent-Length: 4\\r\\n\\r\\n0000"
all = []
for i in range(500):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.settimeout(60)
    s.connect((%r, 443))
    s = tls.wrap_socket(s, server_hostname=%r)
    s.sendall(r)
    all.append(s)
print("begun", flush=True)
sys.stdin.readline()
print([s.recv(12)[9:].decode() for s in all].count("200"), flush=True)
""" % (GITS, SERVER, GITS)


def memory():
    """MiB of the service: now, and the most there was."""
    s = dict(l.split(":", 1) for l in open("/proc/%d/status" % gw.pid))
    return [int(s[k].split()[0]) >> 10 for k in ("VmRSS", "VmHWM")]


create("b")
c("applied for b", apply("b", HOSTS + FORGE + SECRET)[0], 200)
before = memory()[0]
for time_ in ("first", "again"):
    both = [subprocess.Popen(["ip", "netns", "exec", "zone-" + z, "python3", "-c", CLIENT], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for z in "ab"]
    c("begun, " + time_, [p.stdout.readline() for p in both], ["begun\n"] * 2)
    time.sleep(5)
    if time_ == "first":
        c("the API meanwhile", curl("https://%s/repos/org/app/pulls" % API)[0], "200")
        p = zone("git", "clone", "-q", "https://%s/org/app.git" % GITS, D + "/more")
        c("one more", p[0] != 0 and "64 fetches and pushes of this zone are open already" in p[2] or p, True)
    time.sleep(20)
    c("answered, " + time_, [p.communicate("\n")[0] for p in both], ["64\n"] * 2)
now, most = memory()
c("the most there was", most, lambda n: n < 512)
end = time.time() + 30
while (p := zone("git", "clone", "-q", "https://%s/org/app.git" % GITS, D + "/more"))[0] and time.time() < end:
    time.sleep(1)
c("when they are gone", p, (0, "", ""))
c.done("two zones with 500 fetches each that they do not read, twice: 64 of each are carried out, a clone more is told so by git, the API answers meanwhile, and a clone works when they are gone; memory of the service %d MiB before, %d MiB at most, %d MiB after" % (before, most, now))

# --- forge.token
c = Checks("forge.token")
c("in what the zone saw", [x for x in seen if TOKEN in x or TOKEN[4:] in x], [])
c("in the log and the records", [p for p in [LOG] + glob.glob("/var/lib/sekimore-gw/records/**", recursive=True) if os.path.isfile(p) and TOKEN.encode() in open(p, "rb").read()], [])
page, records = 0, []
while page is not None:
    r = api("GET", "/v1/records/tenant/a/conn?limit=1000&after=%d" % page)[1]
    page, records = r["next"], records + r["records"]
sent = [r.get("data", r) for r in records if r["event"] == "send" and r.get("data", r).get("host") in (GITS, API)]
c("recorded", (len(sent) > 10, {r.get("secret") for r in sent}), (True, {"github"}))
c.done("the token is in nothing the zone was shown, not in the log and not in the records, which name it")
gw.kill()
gw.wait()
web.kill()
done()
