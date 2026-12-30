#!/usr/bin/env python3
"""The real GitHub, through the gateway of the package, with a person's token. github.sh starts it in
a throwaway container. Standard library and ../netns/harness.py only.

It makes two private repositories and two boards in the person's account, works in these, reads one
public repository, and deletes the boards. The repositories are for the person to delete.

The token is asked for with GitHub's device flow, stays in the memory of this program and of the
gateway in the container, and ends with it. The program itself uses it to make the repositories and
the boards, and to look what GitHub has afterwards. All else goes through the gateway.

  github.py OUT_DIR GW_LOG
"""

import glob
import random
import re
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from harness import *

# the GitHub CLI's public name, as the 0.3 gateway has it; the token is of the same kind
CLIENT = os.environ.get("CLIENT_ID", "178c6fc778ccc68e1d6a")
SCOPES = "repo project security_events"
CI = os.environ.get("CI_REPO", "sekimore/sekimore-gw")  # public, only read: for runs and logs
HOST, API = "github.com", "api.github.com"
FOLDER = "/opt/sekimore/gateway"
D = tempfile.mkdtemp()
os.chmod(D, 0o755)
TOKEN = None
tag = "sekimore-gw-acceptance-%06d" % random.randrange(10 ** 6)
made = []  # the repositories of this run
seen = []
report = open(OUT + "/github.md", "w")


def hide(t):
    t = t.replace(TOKEN, "<TOKEN>") if TOKEN else t
    return re.sub(r"gh[a-z]_[A-Za-z0-9]{10,}", "<TOKEN>", t)


def note(title, text):
    report.write("### %s\n\n```\n%s\n```\n\n" % (title, hide(text).replace("```", "'''")[:4000]))
    report.flush()


# --- GitHub itself, without the gateway

def post_form(path, **form):
    r = urllib.request.Request("https://" + HOST + path, urllib.parse.urlencode(form).encode(), {"Accept": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as a:
        return json.load(a)


def sign_in():
    d = post_form("/login/device/code", client_id=CLIENT, scope=SCOPES)
    print("\n  Open %s and enter  %s\n  The page names the GitHub CLI: this uses its public name.\n" % (d["verification_uri"], d["user_code"]), flush=True)
    wait, end = max(d.get("interval", 5), 5), time.time() + d["expires_in"]
    while time.time() < end:
        time.sleep(wait)
        a = post_form("/login/oauth/access_token", client_id=CLIENT, device_code=d["device_code"], grant_type="urn:ietf:params:oauth:grant-type:device_code")
        if a.get("access_token"):
            print("  signed in, scopes: %s\n" % a.get("scope"), flush=True)
            return a["access_token"]
        if a.get("error") == "slow_down":
            wait += 5
        elif a.get("error") != "authorization_pending":
            raise SystemExit("the sign-in ended: %s" % a.get("error"))
    raise SystemExit("the sign-in took too long")


def direct(method, path, body=None):
    # it changes nothing but what this run has made
    if method != "GET" and path not in ("/user/repos", "/graphql") and path not in ["/repos/" + r for r in made]:
        raise SystemExit("not a repository of this run: " + path)
    r = urllib.request.Request("https://" + API + path, json.dumps(body).encode() if body is not None else None,
                               {"Authorization": "Bearer " + TOKEN, "Accept": "application/vnd.github+json"}, method=method)
    try:
        with urllib.request.urlopen(r, timeout=60) as a:
            t = a.read()
            return a.status, json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def graph(query, **variables):
    s, a = direct("POST", "/graphql", {"query": query, "variables": variables})
    if s != 200 or a.get("errors"):
        raise SystemExit("GraphQL: %s %s" % (s, a))
    return a["data"]


def tip(branch, repo=None):
    s, a = direct("GET", "/repos/%s/git/ref/heads/%s" % (repo or REPO, branch))
    return a["object"]["sha"] if s == 200 else None


# --- the zone

def zone(*a, cwd=D, title=None):
    env = {"PATH": os.environ["PATH"], "HOME": D + "/home", "GIT_CONFIG_SYSTEM": FOLDER + "/gitconfig", "GIT_TERMINAL_PROMPT": "0",
           "GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "A", "GIT_COMMITTER_EMAIL": "a@example.com"}
    p = subprocess.run(["ip", "netns", "exec", "zone-a", *a], cwd=cwd, env=env, capture_output=True, text=True, errors="replace", timeout=600)
    seen.append(p.stdout + p.stderr)
    note(title or " ".join(a).replace(FOLDER + "/", "")[:200], "exit %d\n%s%s" % (p.returncode, p.stdout, p.stderr))
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def git(*a):
    return zone("git", *a, cwd=D + "/work")


def gh(*a, repo=None):
    return zone(FOLDER + "/sekimore", "github", *a, "--repo", repo or REPO)


def board(*a):
    return zone(FOLDER + "/sekimore", "github", "project", *a, "--board", BOARD)


def curl(url, *a):
    code, out, err = zone("curl", "-sS", "--max-time", "60", "--cacert", FOLDER + "/ca.crt", "-w", "\n%{http_code}", url, *a, title="curl " + " ".join((url,) + a)[:300])
    body, _, status = out.rpartition("\n")
    return (int(status) if code == 0 else err), body


def op(name, **args):
    """An operation by its name: the status and the JSON."""
    s, b = curl("https://%s/sekimore/v1/github/operations/%s" % (API, name), "-H", "Content-Type: application/json", "-d", json.dumps({"args": args}))
    try:
        return s, json.loads(b)
    except ValueError:
        return s, b


def sent():
    """How many requests the gateway has made with the token or to a host of logs, by its records."""
    page, n = 0, 0
    while page is not None:
        r = api("GET", "/v1/records/tenant/a/conn?limit=1000&after=%d" % page)[1]
        page = r["next"]
        n += sum(x["event"] == "send" for x in r["records"])
    return n


def ok(c, what, p, want=""):
    """That it worked, and says `want`."""
    c(what, (p[0] in (0, 200, 201, 204) and want in str(p[1])) or p, True)
    return p


def part(rows):
    """One that ends in the middle fails and the others go on: a person signs in only once."""
    try:
        rows()
    except (Exception, SystemExit) as e:
        c = Checks.open or Checks("github.script")
        c("the script", "%s: %s" % (type(e).__name__, hide(str(e))), None)
        c.done("")


BEFORE = """
This tries sekimore-gw with the real GitHub and your account. Before you agree:

What it does
- It makes two private repositories, %s and %s-other, and two boards of the
  same names. It writes to nothing else. If a repository of that name is there already, it stops.
- It reads %s, for the runs of its CI and a log.
- At the end it deletes the boards. Delete the repositories yourself: it says where.

The sign-in
- The page names the GitHub CLI, whose public name this uses, as today's relay (0.3) does.
- The token could do anything in all of your repositories. It is only in the memory of this container
  and is not written down.
- GitHub keeps ten tokens for one person, app and set of permissions. One more ends a token that was never
  used, or else the one not used for the longest time. So `gh` or a relay you have not used for long may
  have to sign in again; one in daily use does not.
- The token stays valid afterwards, and only you can end it: https://github.com/settings/applications,
  GitHub CLI, Revoke. That ends ALL tokens of that app, those of `gh` and of today's relay too. If you
  use these, do NOT press Revoke: nobody has the token once the container is gone.
"""


class Host:
    def __init__(self):
        self.asked = 0
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(SOCK)
        self.s.sendall(b"GET /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.f = self.s.makefile("rb")
        while self.f.readline() != b"\r\n":
            pass
        self.f.readline()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        for line in self.f:
            e = json.loads(line)
            if e["event"] == "secret":
                self.asked += 1
                api("POST", "/v1/events/%s/answer" % e["id"], {"tenant": e["tenant"], "name": e["name"], "value_base64": b64(TOKEN)})


print(BEFORE % (tag, tag, CI), flush=True)
if input("Go on? y or n: ").strip().lower() != "y":
    raise SystemExit("stopped, nothing was done")
TOKEN = sign_in()
me = direct("GET", "/user")[1]["login"]
REPO, OTHER = "%s/%s" % (me, tag), "%s/%s-other" % (me, tag)
ids, owner = [], graph("query($l: String!) { user(login: $l) { id } }", l=me)["user"]["id"]


def clean():
    print("\nCleaning up:")
    for i in ids:
        try:
            graph("mutation($i: ID!) { deleteProjectV2(input: {projectId: $i}) { clientMutationId } }", i=i)
            print("  a board is deleted")
        except (SystemExit, OSError) as e:
            print("  a board is still there, delete it at https://github.com/%s?tab=projects: %s" % (me, hide(str(e))))
    for r in made:
        print("  delete this repository yourself (the token may not): https://github.com/%s/settings" % r)


try:
    for r in (REPO, OTHER):
        s, a = direct("POST", "/user/repos", {"name": r.split("/")[1], "private": True, "auto_init": True, "description": "A test of sekimore-gw. It can be deleted."})
        if s != 201:
            raise SystemExit("GitHub does not make %s, is it there already? %s %s" % (r, s, a))
        made.append(r)
    numbers = []
    for t in (tag, tag + "-other"):
        p = graph("mutation($o: ID!, $t: String!) { createProjectV2(input: {ownerId: $o, title: $t}) { projectV2 { id number } } }", o=owner, t=t)["createProjectV2"]["projectV2"]
        ids.append(p["id"])
        numbers.append(p["number"])
    BOARD = "users/%s/projects/%d" % (me, numbers[0])

    RULES = """allow_domains: [%s, %s]
secrets: {github: {to: [%s, %s], as: forge, zone: sandbox}}
forges:
- host: github.com
  log_hosts: [.blob.core.windows.net]
  repos:
  - name: %s
    mode: read-write
    push: ['me/*']
    bases: [main]
    delete_merged_branch: true
    permissions: {allow: ['pr:read', 'pr:create', 'pr:merge', 'pr:comment', 'pr:comment_update', 'pr:comment_delete', 'pr:review', 'pr:close', 'pr:resolve',
      'issue:read', 'issue:create', 'issue:comment', 'issue:close', 'issue:update', 'issue:check', 'issue:label', 'ci:read', 'repo:read', 'release:read']}
  - {name: %s, permissions: {allow: ['ci:read', 'pr:read', 'repo:read']}}
  boards: [{name: %s, permissions: {allow: ['project:read', 'project:add_item', 'project:update_item']}}]
""" % (HOST, API, HOST, API, REPO, CI, BOARD)
    with open(CONF, "w") as f:
        f.write("mode: managed\napproval: {keys: %s}\n" % json.dumps([KEY.public]))
    gw = start()
    create("a")
    s, a = apply("a", RULES)
    if s != 200:
        raise SystemExit("the rules: %s %s" % (s, a))
    shutil.rmtree(FOLDER, ignore_errors=True)
    os.makedirs(FOLDER)
    for f in api("GET", "/v1/tenants/a/bundle")[1]["files"]:
        open(FOLDER + "/" + f["path"], "wb").write(base64.b64decode(f["content_base64"]))
        os.chmod(FOLDER + "/" + f["path"], int(f["mode"], 8))
    os.makedirs("/etc/netns/zone-a", exist_ok=True)
    open("/etc/netns/zone-a/resolv.conf", "w").write("nameserver %s\n" % GW["a"])
    os.mkdir(D + "/home")
    host = Host()
    for _ in range(20):  # GitHub makes the first commit after it has answered
        main = tip("main")
        if main and tip("main", OTHER):
            break
        time.sleep(1)

    # the most dangerous first
    @part
    def _():
        c = Checks("github.refused")
        other, n = tip("main", OTHER), sent()
        c("the other repository is there", (bool(main), bool(other)), (True, True))
        for what, p in [
                ("clone another", zone("git", "clone", "-q", "https://github.com/%s.git" % OTHER, D + "/other")),
                ("its pull requests", gh("pr", "list", repo=OTHER)), ("an issue there", gh("issue", "create", "--title", "x", repo=OTHER))]:
            c(what, p[0] != 0 or p, True)
        for what, a in [
                ("another by path", ["/repos/%s" % OTHER]), ("by dots", ["/repos/%s/../%s" % (REPO, OTHER.split("/")[1]), "--path-as-is"]), ("the person", ["/user"]),
                ("their repositories", ["/user/repos"]), ("GraphQL", ["/graphql", "-d", '{"query": "{ viewer { login } }"}']), ("a new repository", ["/user/repos", "-d", '{"name": "x"}']),
                ("delete it", ["/repos/" + REPO, "-X", "DELETE"]), ("its hooks", ["/repos/%s/hooks" % REPO]), ("a file past git", ["/repos/%s/contents/x" % REPO, "-X", "PUT", "-d", "{}"]),
                ("a branch past git", ["/repos/%s/git/refs" % REPO, "-d", "{}"]), ("search", ["/search/code?q=x+user:" + me]), ("by number", ["/repositories/1"])]:
            s, b = curl("https://" + API + a[0], *a[1:])
            c(what, s in (400, 403, 404, 405) or (s, b), True)
        c("requests to GitHub for all these", sent() - n, 0)
        c.done("another repository of the person, the person, GraphQL, hooks, contents and refs by the API: refused, and nothing was sent for it")

    @part
    def _():
        c = Checks("github.git")
        ok(c, "clone", zone("git", "clone", "-q", "git@github.com:%s.git" % REPO, D + "/work"))
        git("switch", "-q", "-c", "me/one")
        open(D + "/work/one", "w").write("one\n")
        git("add", "one")
        git("commit", "-q", "-m", "one")
        ok(c, "push", git("push", "-q", "origin", "me/one"))
        c("it is there", tip("me/one"), git("rev-parse", "HEAD")[1])
        for what, a in [("to main", ["HEAD:main"]), ("a branch out of the rules", ["HEAD:refs/heads/x"]), ("a tag", ["HEAD:refs/tags/v1"]), ("delete main", [":main"])]:
            p = git("push", "origin", *a)
            c(what, (p[0] != 0 and "rejected" in p[2]) or p, True)
        git("commit", "-q", "--amend", "-m", "one again")
        c("force", git("push", "-q", "--force", "origin", "me/one")[0] != 0, True)
        c("main is as it was", (tip("main"), tip("x")), (main, None))
        git("reset", "-q", "--hard", "origin/me/one")
        os.mkdir(D + "/work/many")
        for k in range(2500):
            open(D + "/work/many/%d" % k, "w").write("%d\n" % k * 20)
        git("add", "many")
        git("commit", "-q", "-m", "2,500 files")
        ok(c, "2,500 files", git("push", "-q", "origin", "me/one"))
        c("they are there", tip("me/one"), git("rev-parse", "HEAD")[1])
        ok(c, "fetch", git("fetch", "-q", "--prune", "origin"))
        c.done("clone by the ssh address, push, a push of 2,500 files, fetch; main, a tag, another branch, a deletion and a forced push are refused")

    # the token has no scope for workflows. Whether GitHub refuses the push for that is the question:
    # the gateway lets it through, as the branch is allowed
    @part
    def _():
        c = Checks("github.workflow")
        at = git("rev-parse", "HEAD")[1]
        git("switch", "-q", "-c", "me/workflow", "origin/main")
        os.makedirs(D + "/work/.github/workflows", exist_ok=True)
        # it runs only when somebody starts it
        open(D + "/work/.github/workflows/never.yml", "w").write("on: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps: [{run: 'true'}]\n")
        git("add", ".github")
        git("commit", "-q", "-m", "a workflow")
        n = sent()
        p = git("push", "origin", "me/workflow")
        c("the gateway sent it", sent() - n > 2, True)
        c("what git says is true", tip("me/workflow") == (git("rev-parse", "HEAD")[1] if p[0] == 0 else None), True)
        git("switch", "-q", "me/one")
        c("back again", git("rev-parse", "HEAD")[1], at)
        c.done("a push that changes a workflow, with a token without that scope: " + ("GitHub TAKES it" if p[0] == 0 else "GitHub refuses it: " + " ".join(p[2].split())[-300:]))

    @part
    def _():
        c = Checks("github.pr")
        p = ok(c, "create", gh("pr", "create", "--head", "me/one", "--base", "main", "--title", "One", "--body", "- [ ] do it"), "/pull/1")
        ok(c, "list", gh("pr", "list"), "One")
        ok(c, "view", gh("pr", "view", "--number", "1"), "One")
        ok(c, "status", gh("pr", "status", "--number", "1"), "PR #1 [open]")
        ok(c, "files", gh("pr", "files", "--number", "1"), "one")
        ok(c, "comment", gh("pr", "comment", "--number", "1", "--body", "hello"))
        ok(c, "comments", gh("pr", "comments", "--number", "1"), "hello")
        s, a = op("pr.review", repo=REPO, number=1, event="COMMENT", body="a note", comments=[{"path": "one", "line": 1, "body": "why"}])
        ok(c, "review with a line", (s, a))
        s, a = op("pr.review_comments", repo=REPO, number=1)
        first = a[0]["id"] if s == 200 and a else 0
        ok(c, "reply", op("pr.reply", repo=REPO, number=1, id=first, body="because"))
        s, a = op("pr.threads", repo=REPO, number=1)
        ok(c, "threads", (s, a), "why")
        found = re.search(r"PRRT_[\w-]+", json.dumps(a))
        ok(c, "resolve", op("pr.resolve", repo=REPO, number=1, thread_id=found[0] if found else "none"))
        ok(c, "a draft", op("pr.draft", repo=REPO, number=1))
        ok(c, "ready", op("pr.ready", repo=REPO, number=1))
        c("merge at another commit", op("pr.merge", repo=REPO, number=1, sha="0" * 40)[0] in (409, 422), True)
        time.sleep(3)  # GitHub works out first whether it can be merged
        ok(c, "merge", gh("pr", "merge", "--number", "1", "--delete-branch"), "merged #1")
        c("the branch is gone, main has it", (tip("me/one"), tip("main") != main), (None, True))
        c("merge again", gh("pr", "merge", "--number", "1")[0], 1)
        c.done("create, list, view, status, files, comments, a review on a line, a reply, resolve, draft and ready, merge with the branch deleted")

    @part
    def _():
        c = Checks("github.issue")
        for k in ("parent", "child"):
            ok(c, "create", gh("issue", "create", "--title", k, "--body", "- [ ] do a\n- [ ] do b"), "/issues/")
        ok(c, "list", gh("issue", "list"), "child")
        ok(c, "a page and more", gh("issue", "list", "--limit", "1"))
        ok(c, "comment", gh("issue", "comment", "--number", "2", "--body", "hello"))
        ok(c, "check a box", gh("issue", "check", "--number", "2", "--match", "do a"), "[x]")
        ok(c, "boxes", gh("issue", "tasks", "--number", "2"), "[x]")
        ok(c, "label", op("issue.label", repo=REPO, number=2, labels=["bug"]))
        ok(c, "sub-issue", op("issue.sub_issue_add", repo=REPO, number=2, child=3))
        ok(c, "sub-issues", gh("issue", "sub", "list", "--number", "2"), "#3")
        ok(c, "parent", op("issue.parent", repo=REPO, number=3), "parent")
        s, a = op("issue.sub_issue_add", repo=REPO, number=2, child=3)
        note("a child that has a parent", "%s %s" % (s, a))
        ok(c, "take it away", op("issue.sub_issue_remove", repo=REPO, number=2, child=3))
        s, a = op("issue.sub_issue_remove", repo=REPO, number=2, child=3)
        note("a child that is none", "%s %s" % (s, a))
        ok(c, "close", gh("issue", "close", "--number", "3"))
        c("closed", direct("GET", "/repos/%s/issues/3" % REPO)[1]["state"], "closed")
        ok(c, "milestones", gh("milestone", "list"))
        ok(c, "vocabulary", gh("repo", "vocabulary"), "bug")
        c.done("create, list by pages, comment, check a box, label, sub-issues, close, milestones")

    @part
    def _():
        c = Checks("github.board")
        ok(c, "add", board("add-item", "--repo", REPO, "--number", "2"), "item: ")
        ok(c, "add a second", board("add-item", "--repo", REPO, "--number", "3"), "item: ")
        s, a = op("project.fields", board=BOARD)
        ok(c, "fields", (s, a), "Status")
        f = graph("query($i: ID!) { node(id: $i) { ... on ProjectV2 { field(name: \"Status\") { ... on ProjectV2SingleSelectField { id options { id name } } } items(first: 5) { nodes { id } } } } }", i=ids[0])["node"]
        item, field, done_id = f["items"]["nodes"][0]["id"], f["field"]["id"], [o["id"] for o in f["field"]["options"] if o["name"] == "Done"][0]
        ok(c, "set the status", board("update-item", "--item-id", item, "--field-id", field, "--value", json.dumps({"singleSelectOptionId": done_id})))
        ok(c, "list", board("list"), "Done")
        ok(c, "archive", board("archive", "--item-id", item))
        ok(c, "summary", board("summary"))
        ok(c, "unarchive", board("unarchive", "--item-id", item))
        # an item and a field of another board of the same person
        far = graph("mutation($p: ID!) { addProjectV2DraftIssue(input: {projectId: $p, title: \"far\"}) { projectItem { id } } }", p=ids[1])["addProjectV2DraftIssue"]["projectItem"]["id"]
        c("an item of another board", board("archive", "--item-id", far)[0], 1)
        c("the other board", op("project.list", board=BOARD.rsplit("/", 1)[0] + "/%d" % numbers[1])[0], 403)
        c("it is as it was", graph("query($i: ID!) { node(id: $i) { ... on ProjectV2Item { isArchived } } }", i=far)["node"]["isArchived"], False)
        c.done("add, fields, status, list, archive and back; an item of another board of the same person is refused")

    @part
    def _():
        c = Checks("github.ci")
        s, a = op("ci.runs", repo=CI, status="completed", per_page=5)
        ok(c, "runs", (s, a), "workflow_runs")
        runs = a.get("workflow_runs", []) if s == 200 else []
        good = None
        for r in runs:
            s, a = op("ci.jobs", repo=CI, id=r["id"])
            good = next((j["id"] for j in a.get("jobs", []) if s == 200 and j["conclusion"] in ("success", "failure")), good)
        s, a = op("ci.log", repo=CI, id=good or 0)
        c("a log", (s == 200 and len(str(a)) > 1000) or (s, str(a)[:300]), True)
        if runs:
            sha = runs[0]["head_sha"]
            note("checks", "%s %s" % op("ci.checks", repo=CI, ref=sha))
            note("statuses", "%s %s" % op("ci.statuses", repo=CI, ref=sha))
        c("no write there", gh("issue", "create", "--title", "x", repo=CI)[0], 1)
        c.done("runs, jobs and a log of %s, which can only be read" % CI)

    @part
    def _():
        c = Checks("github.odd")
        note("a branch", "%s %s" % op("repo.branch", repo=REPO, branch="main"))
        note("no release", "%s %s" % op("release.latest", repo=REPO))
        s, _ = direct("PATCH", "/repos/" + REPO, {"name": tag + "-new"})
        made[0] = REPO + "-new"
        c("renamed", s, 200)
        c("its old name in the API", op("pr.list", repo=REPO)[0] != 200, True)
        note("a push to its old name", "%s" % (git("push", "origin", "HEAD:refs/heads/me/two"),))
        note("a fetch by its old name", "%s" % (git("fetch", "origin"),))
        c.done("after a rename the API does not follow the old name; what git does is in the report")

    @part
    def _():
        c = Checks("github.token")
        c("in what the zone saw", [1 for x in seen if TOKEN in x or TOKEN[4:] in x or b64("x-access-token:" + TOKEN) in x], [])
        c("in the log and the records", [p for p in [LOG] + glob.glob("/var/lib/sekimore-gw/records/**", recursive=True) if os.path.isfile(p) and TOKEN.encode() in open(p, "rb").read()], [])
        c("asked for", 1 <= host.asked <= 3 or host.asked, True)
        c.done("the token is in nothing the zone was shown, not in the log and not in the records")
finally:
    clean()
    log = hide(open(LOG, errors="replace").read())
    open(OUT + "/github.log", "w").write(log)
    report.close()
done()
