#!/usr/bin/env python3
"""A small fake forge for the netns test: git over HTTP on one name, the API on another, over TLS
with the certificate of the folder. It remembers what is made. Standard library only.

  forge.py DIR GIT_HOST [ADDRESS:PORT [plain]]        plain: without TLS

DIR has server.pem, server.key, bad.pem, bad.key and repos/org/app.git; every other Host than
GIT_HOST is the API's. A fetch from org/endless never ends. Each request is a line of DIR/forge.log:
  {"host", "method", "path", "auth": whether Authorization was there, and of the API the "body"}
A request of the API without it is answered with 401. So is every one while there is a file DIR/revoked. A path that is not known: 404, and "unknown": true
in the log. The replies are written from memory of GitHub's API, not recorded.

To start with there are pull request 1 (from the branch "topic"), the issues 2 to 7, a board
orgs/org/projects/3 with 5 items, users/me/projects/3 with none, the milestone "1.0", and one run of a workflow for each commit,
whose job failed; its log is at LOG_HOST. A comment with the text "break" is made and answered with
half a reply, one with "html" with no JSON, one with "502" with that status; the issue 666 is no JSON, and 429 is over the rate limit.
/search/issues looks at the repo: qualifiers, is:open and is:closed and the words of the query: the issues and the pull request of
org/app, and for repo:other/thing one more that is of no repository of the project. With the word "many" in it there are 1500
hits, of which it serves the first 1000, and no Link names a page past them, as GitHub does.
There are the Dependabot alerts 1 to 5, of which 2 is dismissed and 4 is fixed. They are listed by a cursor of their own
("after": "c" and the number of those before), as GitHub does it. While there is a file DIR/noscope every path of them is
answered with 403, as for a sign-in without the scope security_events.
"""

import json
import os
import re
import subprocess
import sys
import threading
import urllib.parse

from web import SERVER, Web, serve

DIR, GIT_HOST = sys.argv[1], sys.argv[2]
REPO, URL = "org/app", "https://forge.example/"
WHEN = "2026-12-30T00:00:00Z"
ME = {"login": "me", "type": "User"}
lock = threading.RLock()


def git(*a):
    p = subprocess.run(["git", "-C", "%s/repos/%s.git" % (DIR, REPO), *a], capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else None


def tip(branch):
    return git("rev-parse", "--verify", "-q", "refs/heads/" + branch)


def new(n, title, head=None, base="main", body="", labels=(), draft=False):
    kind = "pull" if head else "issues"
    i = {"number": n, "id": 1000 + n, "node_id": "I_%d" % n, "title": title, "body": body, "state": "open", "user": ME,
         "labels": [{"name": x} for x in labels], "assignees": [], "milestone": None, "comments": 0,
         "created_at": WHEN, "updated_at": WHEN, "html_url": "%s%s/%s/%d" % (URL, REPO, kind, n)}
    if head:
        i["pull_request"] = {"url": "x"}
        pulls[n] = {"head": head, "base": base, "draft": draft, "merged": False}
    issues[n] = i
    return i


LOG_HOST = "x.logs.example"
LOG = "".join("2026-12-30T00:00:00.0000000Z line %d\n" % k for k in range(1, 501))
issues, pulls, comments = {}, {}, {}
inline = [{"id": 40, "body": "why", "path": "a", "line": 1, "side": "RIGHT", "user": ME, "created_at": WHEN, "updated_at": WHEN, "html_url": URL,
           "pull_request_url": "https://api.example/repos/%s/pulls/1" % REPO}]
MILESTONE = {"number": 1, "title": "1.0", "state": "open", "due_on": None, "open_issues": 1, "closed_issues": 0, "html_url": URL}
new(1, "The first change", head="topic")
for k in range(2, 8):
    new(k, "Issue %d" % k, labels=["bug"])
board = [("PVTI_%d" % k, k) for k in range(2, 7)]
archived = set()
releases = []


def search(q):
    terms = q.get("q", "").replace("(", " ").replace(")", " ").split()
    repos = [t[5:] for t in terms if t.startswith("repo:")]
    words = [t for t in terms if ":" not in t]
    state = "closed" if "is:closed" in terms else "open" if "is:open" in terms else None
    found = []
    if "many" in words:
        found = [{**issues[2], "number": 1000 + k, "title": "Many %d" % k} for k in range(1, 1501)]
    elif REPO in repos:
        found = [i for n, i in sorted(issues.items(), reverse=True) if state in (None, i["state"]) and all(w.lower() in i["title"].lower() for w in words)]
    found = [{**i, "repository_url": "https://api.example/repos/" + REPO, "score": 1.0} for i in found]
    if "repo:other/thing" in terms:
        found.append({**issues[2], "number": 99, "title": "Elsewhere", "repository_url": "https://api.example/repos/other/thing", "score": 1.0})
    return {"total_count": len(found), "incomplete_results": False, "items": found}
def new_alert(n, state, package):
    a = {"number": n, "state": state, "url": "https://api.example/repos/%s/dependabot/alerts/%d" % (REPO, n),
         "html_url": "%ssecurity/dependabot/%d" % (URL, n), "created_at": WHEN, "updated_at": WHEN,
         "dependency": {"package": {"ecosystem": "cargo", "name": package}, "manifest_path": "Cargo.lock", "scope": "runtime", "relationship": "transitive"},
         "security_advisory": {"ghsa_id": "GHSA-aaaa-bbbb-%04d" % n, "cve_id": "CVE-2026-%05d" % n if n % 2 else None, "summary": "Problem in " + package,
                               "severity": ["low", "medium", "high", "critical", "high"][n - 1]},
         "security_vulnerability": {"package": {"ecosystem": "cargo", "name": package}, "vulnerable_version_range": "< 1.%d.0" % n,
                                    "first_patched_version": {"identifier": "1.%d.0" % n} if n != 5 else None},
         "dismissed_at": None, "dismissed_by": None, "dismissed_reason": None, "dismissed_comment": None, "fixed_at": None}
    if state == "dismissed":
        a.update({"dismissed_at": WHEN, "dismissed_by": ME, "dismissed_reason": "not_used", "dismissed_comment": "test only"})
    alerts[n] = a


alerts = {}
for k, (state, package) in enumerate([("open", "serde"), ("dismissed", "tokio"), ("open", "rustls"), ("fixed", "regex"), ("open", "time")], 1):
    new_alert(k, state, package)


def pull(n):
    p, i = pulls[n], issues[n]
    side = {k: {"ref": p[k], "sha": p.get("sha") if k == "head" and p["merged"] else tip(p[k]), "repo": {"full_name": REPO, "id": 1, "default_branch": "main"}} for k in ("head", "base")}
    return {**{k: v for k, v in i.items() if k != "pull_request"}, **side, "draft": p["draft"], "merged": p["merged"], "mergeable": True,
            "mergeable_state": "clean", "requested_reviewers": [], "requested_teams": [], "commits": 1, "additions": 1,
            "deletions": 0, "changed_files": 1, "node_id": "PR_%d" % n, "id": 2000 + n}


def merge(n, b):
    p = pulls[n]
    if p["merged"] or issues[n]["state"] != "open":
        return 405, {"message": "Pull Request is not mergeable"}
    sha = tip(p["head"])
    if b.get("sha") not in (None, sha):
        return 409, {"message": "Head branch was modified. Review and try the merge again."}
    git("update-ref", "refs/heads/" + p["base"], sha)  # the test's branches are ahead of their base
    p.update(merged=True, sha=sha)
    issues[n]["state"] = "closed"
    return 200, {"sha": sha, "merged": True, "message": "Pull Request successfully merged"}


def item(i, n):
    x = issues[n]
    state = {"prState" if n in pulls else "issueState": x["state"].upper()}
    return {"id": i, "type": "PULL_REQUEST" if n in pulls else "ISSUE", "isArchived": i in archived, "updatedAt": WHEN,
            "content": {"number": n, "title": x["title"], "repository": {"nameWithOwner": REPO}, **state, "updatedAt": WHEN,
                        "assignees": {"nodes": []}, "labels": {"nodes": x["labels"]}, "milestone": None},
            "fieldValues": {"nodes": [{"__typename": "ProjectV2ItemFieldSingleSelectValue", "name": "Todo", "field": {"name": "Status"}}]}}


BOARDS = {("organization", "org", 3): "PVT_3", ("user", "me", 3): "PVT_U3"}


def graphql(b):
    """The data, a text for an error, or None: not known."""
    q, v = b["query"], b.get("variables") or {}
    declared = dict(re.findall(r"\$(\w+):([\w!\[\]]+)", q[:q.index("{")]))
    for k, kind in declared.items():
        if kind.endswith("!") and v.get(k) is None:
            return "Variable $%s of type %s was provided invalid value" % (k, kind)
    if other := set(v) - set(declared):  # GitHub may take no notice of it
        return "not declared: %s" % sorted(other)
    if v.get("project", "PVT_3") not in BOARDS.values():
        return "Could not resolve to a node with the global id of '%s'" % v["project"]
    if "object(oid:" in q:
        kinds = [git("cat-file", "-t", o) for o in re.findall(r'oid:\s*"([0-9a-f]{40})"', q)]
        return {"repository": {"o%d" % k: {"__typename": t.capitalize()} if t else None for k, t in enumerate(kinds)}}
    if "projectV2(number" in q:
        id_ = BOARDS.get(("organization" if "organization(" in q else "user", v["login"], v["number"]))
        return {"owner": {"projectV2": id_ and {"id": id_}}}
    if "addProjectV2ItemById" in q:
        kind, _, n = v["content"].partition("_")
        if kind != "I" or int(n) not in issues:
            return "Could not resolve to a node with the global id of '%s'" % v["content"]
        n = int(n)
        if v["project"] != "PVT_3":
            return {"addProjectV2ItemById": {"item": {"id": "PVTI_U%d" % n}}}
        if n not in [x[1] for x in board]:
            board.append(("PVTI_%d" % n, n))
        return {"addProjectV2ItemById": {"item": {"id": "PVTI_%d" % n}}}
    if "updateProjectV2ItemFieldValue" in q:
        return {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": v["item"]}}}
    if "rchiveProjectV2Item" in q:
        (archived.discard if "unarchive" in q else archived.add)(v["item"])
        return {"%sarchiveProjectV2Item" % ("un" if "unarchive" in q else ""): {"item": {"id": v["item"]}}}
    if "reviewThreads" in q:
        nodes = [{"id": "PRRT_1", "isResolved": False, "isOutdated": False, "path": "a", "line": 1, "comments": {"totalCount": 1, "nodes": [{"databaseId": 40}]}}]
        return {"repository": {"pullRequest": {"number": v["number"], "reviewThreads": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": nodes}}}}
    if "item: node" in q:
        on = {"project": {"id": "PVT_3"}}
        return {"item": on if v["item"] in [x[0] for x in board] else None, **({"field": on} if "field" in v else {})}
    if "items(" in q:
        a = int(v.get("after") or 0)
        states = v.get("archived", ["NOT_ARCHIVED"])
        some = [x for x in board if ("ARCHIVED" if x[0] in archived else "NOT_ARCHIVED") in states]
        z = min(len(some), a + v["first"])
        page = {"hasNextPage": z < len(some), "endCursor": str(z)}
        return {"node": {"title": "Board", "items": {"totalCount": len(some), "pageInfo": page, "nodes": [item(*x) for x in some[a:z]]}}}
    if "fields(" in q:
        f = {"id": "F_status", "name": "Status", "dataType": "SINGLE_SELECT", "options": [{"id": "O_todo", "name": "Todo"}, {"id": "O_done", "name": "Done"}]}
        return {"node": {"title": "Board", "fields": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": [f]}}}
    return None


def rest(method, path, q, b):
    """The status and the reply. A list is cut into pages by the caller; None: not known."""
    if path == "/graphql":
        d = graphql(b)
        return d and (200, {"data": None, "errors": [{"message": d}]} if isinstance(d, str) else {"data": d})
    if path == "/user":
        return 200, ME
    if path == "/search/issues":
        return 200, search(q)
    top = "/repos/" + REPO
    if path == top:
        return 200, {"id": 1, "full_name": REPO, "default_branch": "main", "private": True, "archived": False}
    if not path.startswith(top + "/"):
        return None
    path = path[len(top):]

    def is_(m, form):
        return method == m and re.fullmatch(form, path)

    def one(m, all_):
        return all_.get(int(m[1]))

    missing = (404, {"message": "Not Found"})
    state = q.get("state", "open")
    of = [i for n, i in sorted(issues.items(), reverse=True) if state in ("all", i["state"])]
    if is_("GET", "/pulls"):
        head = q.get("head", "").rpartition(":")[2]
        return 200, [pull(i["number"]) for i in of if i["number"] in pulls and head in ("", pulls[i["number"]]["head"])]
    if is_("POST", "/pulls"):
        if not tip(b["head"].rpartition(":")[2]) or not tip(b["base"]):
            return 422, {"message": "Validation Failed", "errors": [{"field": "head", "code": "invalid"}]}
        n = max(issues) + 1
        new(n, b["title"], head=b["head"].rpartition(":")[2], base=b["base"], body=b.get("body", ""), draft=b.get("draft", False))
        return 201, pull(n)
    if m := is_("GET", r"/pulls/(\d+)"):
        return (200, pull(int(m[1]))) if one(m, pulls) else missing
    if m := is_("PUT", r"/pulls/(\d+)/merge"):
        return merge(int(m[1]), b) if one(m, pulls) else missing
    if m := is_("PATCH", r"/pulls/(\d+)"):
        if not one(m, pulls):
            return missing
        issues[int(m[1])].update({k: b[k] for k in ("title", "body", "state") if k in b})
        pulls[int(m[1])].update({k: b[k] for k in ("base",) if k in b})
        return 200, pull(int(m[1]))
    if m := is_("GET", r"/pulls/(\d+)/(reviews|comments|files)"):
        if not one(m, pulls):
            return missing
        file = {"filename": "a", "status": "modified", "additions": 1, "deletions": 1, "changes": 2, "patch": "@@ -1 +1 @@\n-0\n+1", "sha": "x"}
        return 200, {"reviews": [], "comments": inline if m[1] == "1" else [], "files": [file]}[m[2]]
    if m := is_("PATCH", r"/pulls/comments/(\d+)"):
        c = [c for c in inline if c["id"] == int(m[1])]
        return (200, {**c[0], **b}) if c else missing
    if m := is_("GET", r"/pulls/comments/(\d+)"):
        c = [c for c in inline if c["id"] == int(m[1])]
        return (200, c[0]) if c else missing
    if path in ("/issues/666", "/issues/429"):
        return (200, "<html>") if path.endswith("666") else (403, {"message": "You have exceeded a secondary rate limit.", "retry": 61})
    if m := is_("GET", r"/issues/(\d+)/sub_issues"):
        return 200, []
    if is_("GET", "/releases"):
        return 200, releases[::-1]
    if is_("POST", "/releases"):
        r = {"id": 700 + len(releases), "tag_name": b["tag_name"], "name": b.get("name"), "body": b.get("body", "written by the forge"),
             "draft": b.get("draft", False), "prerelease": b.get("prerelease", False), "html_url": URL + "releases/" + b["tag_name"]}
        releases.append(r)
        return 201, r
    if m := is_("GET", r"/releases/tags/(.+)"):
        r = [r for r in releases if r["tag_name"] == m[1] and not r["draft"]]
        return (200, r[0]) if r else missing
    if m := is_(method, r"/releases/(\d+)"):
        r = [r for r in releases if r["id"] == int(m[1])]
        if r and method == "PATCH":
            r[0].update({k: v for k, v in b.items() if k in ("name", "body", "draft", "prerelease")})
        return (200, r[0]) if r else missing
    if m := is_("GET", r"/git/ref/tags/(.+)"):
        sha = git("rev-parse", "--verify", "-q", "refs/tags/" + m[1])
        return (200, {"ref": "refs/tags/" + m[1], "object": {"type": "commit", "sha": sha}}) if sha else missing
    if is_("GET", "/labels"):
        return 200, [{"name": "bug"}, {"name": "x"}]
    if is_("GET", "/assignees"):
        return 200, [ME]
    if is_("GET", "/milestones"):
        return 200, [MILESTONE] if state in ("open", "all") else []
    if m := is_("GET", r"/commits/([^/]+)"):
        sha = git("rev-parse", "--verify", "-q", m[1] + "^{commit}")
        return (200, {"sha": sha}) if sha else (422, {"message": "No commit found for SHA: " + m[1]})
    if is_("GET", "/actions/runs"):
        run = {"id": 9, "name": "ci", "event": "push", "status": "completed", "conclusion": "failure", "head_sha": q.get("head_sha"), "created_at": WHEN, "html_url": URL}
        return 200, {"total_count": 1, "workflow_runs": [run]}
    if is_("GET", "/actions/runs/9/jobs"):
        return 200, {"total_count": 1, "jobs": [{"id": 90, "run_id": 9, "name": "test", "status": "completed", "conclusion": "failure", "html_url": URL}]}
    if is_("GET", "/actions/jobs/90/logs"):
        return 302, "https://%s/log?sig=secret" % LOG_HOST
    if is_("GET", "/issues"):
        return 200, of
    if is_("POST", "/issues"):
        return 201, new(max(issues) + 1, b["title"], body=b.get("body", ""), labels=b.get("labels", ()))
    if m := is_("GET", r"/issues/(\d+)"):
        return (200, one(m, issues)) if one(m, issues) else missing
    if m := is_("PATCH", r"/issues/(\d+)"):
        if not one(m, issues):
            return missing
        one(m, issues).update({k: v for k, v in b.items() if k in ("title", "body", "state")})
        return 200, one(m, issues)
    if m := is_("GET", r"/issues/(\d+)/comments"):
        return 200, [c for c in comments.values() if c["issue_url"].endswith("/" + m[1])]
    if m := is_("POST", r"/issues/(\d+)/comments"):
        if not one(m, issues):
            return missing
        c = {"id": 500 + len(comments), "body": b["body"], "user": ME, "created_at": WHEN, "updated_at": WHEN,
             "issue_url": "https://api.example/repos/%s/issues/%s" % (REPO, m[1]), "html_url": URL}
        comments[c["id"]] = c
        one(m, issues)["comments"] += 1
        return 201, c
    if m := is_("GET", r"/issues/comments/(\d+)"):
        return (200, one(m, comments)) if one(m, comments) else missing
    if m := is_("DELETE", r"/git/refs/heads/(.+)"):
        return (204, None) if git("update-ref", "-d", "refs/heads/" + m[1]) is not None else (422, {"message": "Reference does not exist"})
    if m := is_("GET", r"/branches/([^/]+)"):
        return (200, {"name": m[1], "commit": {"sha": tip(m[1])}, "protected": False}) if tip(m[1]) else missing
    if m := is_("GET", r"/compare/(.+)\.\.\.(.+)"):
        return 200, {"status": "diverged" if git("merge-base", "--is-ancestor", m[1], m[2]) is None else "ahead"}
    if re.match(r"/dependabot/alerts", path) and os.path.exists(DIR + "/noscope"):
        return 403, {"message": "Resource not accessible by personal access token", "documentation_url": "https://docs.github.com/rest/dependabot/alerts"}
    if is_("GET", "/dependabot/alerts"):
        return 200, [a for _, a in sorted(alerts.items(), reverse=True) if state in ("all", a["state"]) or "state" not in q]
    if m := is_("GET", r"/dependabot/alerts/(\d+)"):
        return (200, one(m, alerts)) if one(m, alerts) else missing
    if m := is_("PATCH", r"/dependabot/alerts/(\d+)"):
        a = one(m, alerts)
        if not a:
            return missing
        if b.get("state") == "dismissed" and b.get("dismissed_reason") not in ("fix_started", "inaccurate", "no_bandwidth", "not_used", "tolerable_risk"):
            return 422, {"message": "Invalid request.", "errors": ["dismissed_reason is not included in the list"]}
        if b.get("state") == "open":
            b = {"state": "open", "dismissed_at": None, "dismissed_by": None, "dismissed_reason": None, "dismissed_comment": None}
        else:
            b = {**b, "dismissed_at": WHEN, "dismissed_by": ME}
        a.update(b)
        return 200, a
    if is_("GET", r"/commits/[^/]+/check-runs"):
        run = {"id": 9, "name": "test", "status": "completed", "conclusion": "failure", "html_url": URL, "details_url": URL}
        return 200, {"total_count": 1, "check_runs": [run]}
    if is_("GET", r"/commits/[^/]+/status"):
        return 200, {"state": "pending", "total_count": 0, "statuses": []}
    return None


class Forge(Web):
    def do(self):
        path, _, query = self.path.partition("?")
        host = self.headers.get("Host", "").partition(":")[0]
        auth = "Authorization" in self.headers
        note = {"host": host, "method": self.command, "path": self.path, "auth": auth}
        if os.path.exists(DIR + "/revoked") and host != LOG_HOST:
            b"".join(self.pieces())
            self.log(note)
            return self.reply(401, {"message": "Bad credentials"})
        if host == GIT_HOST:
            self.log(note)
            if path.startswith("/org/endless"):
                b"".join(self.pieces())
                self.send_response(200)
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                try:
                    while True:
                        self.wfile.write(b"10000\r\n" + b"x" * 65536 + b"\r\n")
                except OSError:
                    self.close_connection = True
                    return
            return self.git(path, query)
        body = b"".join(self.pieces())
        if host == LOG_HOST:
            self.log(note)
            return self.answer(200, LOG.encode(), ("Content-Type", "text/plain"))
        if not auth:
            self.log(note)
            return self.reply(401, {"message": "Requires authentication"})
        q = dict(urllib.parse.parse_qsl(query))
        with lock:
            b = json.loads(body) if body else {}
            note["body"] = b
            r = rest(self.command, urllib.parse.unquote(path), q, b)
            self.log(note if r else {**note, "unknown": True})
            code, v = r or (404, {"message": "Not Found"})
            text = None if v is None else json.dumps(v)
        links = []
        if isinstance(v, list) and path.endswith("/dependabot/alerts"):
            # a cursor, not a page number
            at, per = int(q.get("after", "c0")[1:]), int(q.get("per_page", 30))
            if at + per < len(v):
                more = urllib.parse.urlencode({**{k: x for k, x in q.items() if k != "page"}, "after": "c%d" % (at + per)})
                links = [("Link", '<https://%s%s?%s>; rel="next"' % (host, path, more))]
            text = json.dumps(v[at:at + per])
        elif isinstance(v, list):
            page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
            if page * per < len(v):
                more = urllib.parse.urlencode({**q, "page": page + 1})
                links = [("Link", '<https://%s%s?%s>; rel="next"' % (host, path, more))]
            text = json.dumps(v[(page - 1) * per:page * per])
        if path == "/search/issues" and code == 200:
            page, per = int(q.get("page", 1)), int(q.get("per_page", 30))
            served = v["items"][:1000]
            if page * per < len(served):
                more = urllib.parse.urlencode({**q, "page": page + 1})
                links = [("Link", '<https://%s%s?%s>; rel="next"' % (host, path, more))]
            text = json.dumps({**v, "items": served[(page - 1) * per:page * per]})
        if code == 201 and b.get("body") == "break":
            self.send_response(code)
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text[:len(text) // 2].encode())
            self.close_connection = True
            return
        if code == 201 and b.get("body") in ("html", "502"):
            code, v = (201 if b["body"] == "html" else 502), "<html>"
        if code == 302:
            links, v, text = [("Location", v)], "", ""
        elif isinstance(v, dict) and "sha" in v and self.headers.get("Accept") == "application/vnd.github.sha":
            text = v["sha"]
        elif code == 403 and "retry" in v:
            links = [("Retry-After", str(v["retry"]))]
        self.reply(code, v if v == "<html>" else text, *links)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do

    def reply(self, code, text, *headers):
        text = "" if text is None else text if isinstance(text, str) else json.dumps(text)
        self.answer(code, text.encode(), ("Content-Type", "application/json; charset=utf-8"), *headers)

    def log(self, note):
        with lock, open(DIR + "/forge.log", "a") as f:
            f.write(json.dumps(note) + "\n")


if __name__ == "__main__":
    at, _, port = (sys.argv[3] if len(sys.argv) > 3 else SERVER + ":443").rpartition(":")
    serve(DIR, Forge, (at, int(port)), tls=sys.argv[4:] != ["plain"])
