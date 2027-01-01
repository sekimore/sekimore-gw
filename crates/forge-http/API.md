# What the gateway offers a client in the zone

The gateway terminates TLS for two hosts of a forge, and a client talks to them by their own names
(`github.com` and `api.github.com`; the approved rules may name others). It needs the tenant's CA
and nothing else: it sends no credential, and one that it sends is dropped. The gateway adds the
person's.

The first part, [Services](#services), is one form for everything the gateway or a plugin of it does
for a zone. The rest is about the forge.

Not in any release yet: names may still be added. A name that is here keeps its meaning.

## Services

This form was agreed between those who write the forge, the plugins and the client. A change of it is
a change for all three. It is the description of a sidecar of sekimore-gw 0.3 with some additions.

| Request | What it does |
|---|---|
| `GET /sekimore/v1/services` | The services there are |
| `GET /sekimore/v1/<service>/operations` | What one of them can do, and what is approved of it |
| `POST /sekimore/v1/<service>/operations/<name>` | One operation. `<name>` is the command's words joined by `.` |

The forge's service is called `github`. Take the address up to `/sekimore/v1/<service>` from
`services.json` in the bundle; do not build it from the host.

```json
{"protocol": 1, "services": [
  {"name": "github", "source": "gateway", "version": "0.5.0", "state": "ready"},
  {"name": "notes", "source": "plugin", "plugin": "notes", "version": "1.2", "state": "not_available", "why": "…"}]}
```

`services.json` has where each one is; `format` is 1:

```json
{"format": 1, "services": [{"name": "github", "url": "https://api.github.com/sekimore/v1/github"}]}
```

`GET /sekimore/v1/services` is answered at every host that has a service. `plugin` is who the rules say
the plugin is: a text to show, not to take apart. A service that is `not_available` answers everything
else with 503 and that kind; there is none yet.

### The description

```json
{"protocol": 1, "name": "github", "version": "0.5.0", "source": "gateway",
 "features": [], "requires": [], "resources": ["ci", "issue", "pr", "project", "release", "repo"],
 "about": "…", "guide": "…",
 "commands": [
   {"name": "pr ready", "about": "Mark a draft as ready for review", "permission": "pr:create",
    "requires": [], "reply": "json", "allowed": true,
    "args": [
      {"name": "repo", "kind": "string", "required": true, "help": "The repository in full: org/app", "aliases": []},
      {"name": "number", "kind": "int", "required": true, "help": "The number of the pull request", "aliases": []}]}],
 "rules": {}}
```

- **`source`**: `gateway` or `plugin`. The texts of a plugin are the plugin's: show them as such.
- **`requires`**, of the service and of a command: a client that does not know an entry offers neither,
  and says so. Restrictions are listed there, and so are `map`, `json` and `file`. Any other field that
  a client does not know, it ignores.
- **`permission`** is `<resource>:<action>`; each of `or_permissions` does as well. For a command with
  `target` it is the name a target grants it by, which may be a single word. `permission_note` says what
  the names do not.
- **`allowed`**: whether the approved rules permit it anywhere at all; if not, `why`. For the forge that is
  on at least one repository or board. The call itself decides, also by what `permission_note` says.
- **`reply`**: `json`, the body is the data; `text`; `message`, `{"message": …, "data": …}`.
- **`timeout_s`**, if it can take longer than 120 seconds. **`targets`** of a service, `[{"name", "grants"}]`,
  and `target`, `locate` and `file` of a command are as in 0.3; the forge has none.
- **`rules`** is what is approved for this zone, in a form of the service's own.

| `kind` | In JSON |
|---|---|
| `string` | a text; with `values`, one of these |
| `int` | an integer |
| `bool` | `true` or `false`; never required |
| `list` | a list of texts |
| `map` | an object: names with a text, a number or `true` / `false` each |
| `json` | a value whose form `help` says |

With `nullable`, null is a value and clears the field; for any other field it is as leaving it out. `required` says what the gateway cannot do
without; the forge may want more, and says so (422).

A command's name is 1 to 3 words and never the beginning of another's. A word has small letters,
digits, `_` and `-`, and begins with a letter. `about` and `help` are one line of at most 120 characters,
without `[`, `]` and control characters; `guide` has none of those but the end of a line and a tab.

Names that a plugin cannot have. Nothing checks this yet: it is for whoever reads the declaration of one.
No two services have the same resource.

| What | Reserved |
|---|---|
| A service | the first words of the client, now or later: `help`, `whoami`, `guide`, `setup`, `services`, `version`, `status`, `config`, `git`, `login`, `approve`, `secret`, `plugin`, `vm`, `desk`, `gw` |
| | those of the forge: `github`, `milestone`, `pr`, `issue`, `ci`, `project`, `release`, `repo`, `security`, `search` |
| | the name of another plugin that is installed |
| A resource | `ci`, `issue`, `pr`, `project`, `release`, `repo`, `search`, `security` |
| An argument | `help`, `repo`, `verbose`, `show-unavailable`; with `target` also `target`; with `file` also `out` and `force` |
| An alias | the same, and `target`, `json`, `out`, `force` |
| The first word of a command | `targets`, for a service with targets |

The forge's own commands have an argument `repo`; no service has one called `help`.

### A call

```json
{"args": {"repo": "org/app", "number": 7}}
```

A command with `target` has `"target": "<name>"` beside it. Anything else beside `args` is refused.
Errors are [below](#errors), for all services.

A client may send the versions it speaks, `Sekimore-Protocol: 1`, by commas. If the gateway speaks none
of them, that is 400, `protocol`: the files in the container are of another version of the gateway, and a
person has to start it anew. Without the header it is version 1.

Reserved for later: a digest of the approved declaration and a signature over the bytes of the body, in
headers of the answer. Who keeps a description keeps its bytes.

## git host

git's own HTTP protocol for fetch and push, and nothing else. A refused push is answered in git's
own form, so git prints `! [remote rejected]` with the reason. There is no 401, so git never asks
for a password.

## API host

| Request | What it does |
|---|---|
| `/sekimore/v1/…` | As above. The service is `github`, its operations are in the [table](#operations) |
| The forge's own REST paths, such as `GET /repos/org/app/pulls` | The same operations, for programs written for the forge. GraphQL does not pass |

The `rules` of its description:

```json
{"host": "github.com", "api": "api.github.com",
 "repos": [{"name": "org/app", "mode": "read-write", "push": ["me/*"], "tags": [], "bases": ["main"],
   "delete": false, "force_push": false, "merge_any_head": false, "delete_merged_branch": false, "signed_tags": true,
   "signing": "required", "permissions": ["pr:create", "pr:read"]}],
 "boards": [{"name": "orgs/org/projects/3", "permissions": ["project:read"]}]}
```

`permissions` is what is left of them after all denials and the mode. An empty `bases` means any.

### Answers

The status and the JSON of the forge, with credentials masked as `[redacted]`. `ci.log` is
`text/plain`. An operation the forge has no words for has an empty body (204, 202).

A new release becomes the latest one unless it is a draft, a prerelease, or sent with
`make_latest: "false"`. Send that for a release of an older line.

Some answers have parts of the gateway's own:

- `issue.sub_issue_add`: `{"changed": false}` when the child is under this parent already.
- `issue.sub_issues`: an issue of a repository this zone may not read is `{"hidden": true}`.
- An issue whose parent is in a repository this zone may not read has `"parent_hidden": true` in
  place of `parent_issue_url`.
- `issue.tasks`: `{"tasks": [{"id", "checked", "text", "heading", "parent"}]}`, the boxes in the text
  of an issue or pull request, or with `comment_id` of a comment in its conversation.
- `issue.check`: `{"changed", "task"}`. `match` is a part of the item's text and has to fit exactly
  one; `under` (its heading) and `parent` (the item it is nested in) narrow it; or `task_id` from
  `issue.tasks`. Only the box changes.
- `pr.merge` with `delete_branch`: the forge's answer and `branch_deleted`, and `branch_message` when
  it is false (somebody pushed to it, or the forge protects it). The merge is made then all the same.
  The default branch and those the rules name in `bases` are not deleted: with one of them the call
  is refused and nothing is merged.

### What to know about the answers

Learned with sekimore-gw 0.3 at the real forge:

- **Reading CI**: take all pages of `ci.checks` and the `statuses` of all pages of `ci.statuses`. No
  `conclusion` is pending; `success`, `neutral` and `skipped` are good; anything else is a failure,
  which wins over pending. Do not read the `state` of `ci.statuses`: it is `pending` when there are
  no statuses. No checks at all is "none yet", also right after a push.
- **`ci.runs`** with `ref` (a branch, tag or commit) lists the runs of the commit it is at now.
- **`issue.list`** has the pull requests among the issues; they have `pull_request`.
- **`pr.create`** for a branch that has an open pull request is a 422. Find it with `pr.list`, `head`
  `<owner>:<branch>`.
- **`release.by_tag`** does not find drafts. `release.list` has them.
- **`pr.review`**: `comments` is a list of `{path, line, body}`, with `side` (`RIGHT`, or `LEFT` for the
  old file) and `start_line` and `start_side` for several lines. A review needs `body` or `comments`
  unless it approves. In `pr.review_comments` an outdated comment has `line` null and keeps
  `original_line`.
- **`pr.reply`** to an answer goes to the comment that began the conversation; the forge takes no
  answer to an answer.
- **`project.list`** leaves archived items out. `archived`: `only` or `include`; then each item has
  `isArchived`.
- The gateway does not wait and does not try again.

### Paging

Lists of REST: `per_page` (up to 100) and `page` or `after`. If there is more, the answer has
`Link: <…>; rel="next"`. Take `page` or `after` from the query of that address and send the
operation again with it. No `Link` means that this was the last page.

`project.list`, `project.fields` and `pr.threads`: `first` (up to 100, 50 when left out) and `after`. The answer
has `pageInfo { hasNextPage endCursor }`; `endCursor` is the next `after`.

### Errors

Each has a `message` and a `kind`:

```json
{"message": "sekimore-gw: org/app: the approved rules do not permit pr:merge", "kind": "not_permitted"}
```

Show `message`; decide by `kind`. Kinds may be added.

| Status | `kind` | Meaning |
|---|---|---|
| 400 | `bad_request` | A field is missing, unknown or of the wrong form |
| 400 | `protocol` | No version of the protocol in common |
| 403 | `no_operation` | No such operation |
| 403 | `not_permitted`, `repo_not_in_rules`, `repo_read_only`, `board_not_in_rules` | The approved rules do not permit it |
| 403 | `base_not_allowed`, `head_not_allowed`, `not_own_comment`, `not_on_board`, `not_on_pull`, `no_tag`, `head_moved` | Permitted in general, but not for this branch, comment, item or tag, or no longer |
| 403 | `app_not_approved` | The organization lets only approved apps in. An owner of it has to approve the app; signing in again does not help |
| 404 | `no_ref` | `ci.runs`: no branch, tag or commit has the name in `ref` |
| 4xx, 5xx | `upstream` | The forge refuses it, or fails at something that changes nothing |
| 429 | `rate_limited` | The forge takes no more for now. `retry_after` has the seconds, if it says so |
| 403 | `upstream_sign_in`, `no_credential` | There is no credential that works: the person has to sign in, the approved rules have no secret for the forge, or the person's host gives none for another reason. The message says which, with the command to type if it is known. Ask the person |
| 503 | `no_answer` | The person's host does not answer when it is asked for the credential. Nothing was sent, and nothing is known about the sign-in: try again in a minute, then ask the person to look at the host |
| 403 | `board_not_found`, `moved` | The forge does not show the board to the person, or has the repository under another name |
| 403 | `host_not_allowed` | The log is at a host that is not in `log_hosts` |
| 503 | `busy` | The gateway has too much to do for all zones together. Nothing was sent: try again later |
| 413 | `too_large` | It needs more memory than the gateway has for one zone. Ask for less at once |
| 503 | `not_available` | The service is away. Not there yet |
| 501, 502 | `unsupported`, `plugin_reply` | Of plugins, not there yet: it cannot do this, and nothing was done; its reply cannot be read |
| 405, 415 | `bad_request` | Not the method of that path; an encoded body |
| 403 | `not_in_target`, `masked_value` | Of plugins, not there yet: the item is outside the target; a value was sent back as the mask |
| 502, 504 | `upstream_reply`, `redirect`, `failed` | The forge, or the way to it, failed. After 120 seconds the gateway gives up |
| 5xx | `maybe_done` | A change went out, and its answer was lost or is a failure of the forge. It may have been carried out: look before sending it again |

An error of the forge comes with the forge's status and body, to which the gateway adds the `kind`.
GraphQL's errors (`errors` in the body) come as 422.

Where the forge is known not to give something to a fine-grained token (`ci.checks`, the boards of a
person, a change that two owners have to permit), its refusal ends with a hint that says so. For
`ci.checks`, `ci.runs` with `head_sha` and `ci.jobs` show what GitHub Actions did.

A request larger than 1 MiB is refused, and so is an answer of the forge larger than 8 MiB (ask for
less with `per_page` or `first`) or a log larger than 16 MiB; with little memory
it is less, 8 MiB of a log where the gateway has 256 MiB for its forges (see below). Eight calls of a zone run at once and
two of its pushes; the others wait.

What all zones together take of the gateway's memory has a limit, 35 % of the machine's and between
256 MiB and 1 GiB. One zone gets no more than half of it, and a part is kept for each. JSON is counted
by what it comes to once it is read, which for many small objects is a hundred times its length. What
finds no room is `busy`, a new call after 30 seconds; what never can is `too_large`.

Read an answer at once: after five minutes without reading, or an hour, it ends in the middle. A clone or
push takes as long as it needs if each hour brings 64 MiB, and ends after five minutes of silence.

## Operations

`*` marks a required field; without a type it is a text. What it does not say:

- `issue.check` needs `task_id` or `match`; `under` and `parent` narrow it.
- `pr.update`, `issue.update` and `release.edit` need one field to change.
- `ci.runs` takes one of `ref`, `head_sha` and `branch`.

| Name | What it does | Permission | Fields |
|---|---|---|---|
| `pr.list` | List pull requests | pr:read | repo*, state (open/closed/all), head, base, sort (created/updated/popularity/long-running), direction (asc/desc), per_page (int), page (int), after |
| `pr.view` | Show a pull request | pr:read | repo*, number* (int) |
| `pr.files` | List the files a pull request changes, with the diffs | pr:read | repo*, number* (int), per_page (int), page (int), after |
| `pr.commits` | List the commits of a pull request | pr:read | repo*, number* (int), per_page (int), page (int), after |
| `pr.reviews` | List the reviews of a pull request | pr:read | repo*, number* (int), per_page (int), page (int), after |
| `pr.review_comments` | List the comments on lines of a pull request | pr:read | repo*, number* (int), per_page (int), page (int), after |
| `pr.create` | Open a pull request for a branch that is pushed | pr:create; and head has to be a branch that push of the repository permits | repo*, title, head*, base*, body, draft (bool) |
| `pr.update` | Change the title, text or base of a pull request, close or reopen it | pr:create or pr:close; pr:close for the state, pr:create for the rest | repo*, number* (int), title, body, base, state (open/closed) |
| `pr.merge` | Merge a pull request at the commit that was looked at | pr:merge | repo*, number* (int), merge_method (merge/squash/rebase), commit_title, commit_message, sha, delete_branch (bool) |
| `pr.review` | Review a pull request: approve, ask for changes or comment | pr:review | repo*, number* (int), event (APPROVE/REQUEST_CHANGES/COMMENT), body, commit_id, comments (json) |
| `pr.request_review` | Ask people or teams for a review | pr:request_review | repo*, number* (int), reviewers (list), team_reviewers (list) |
| `pr.reply` | Answer in a conversation on a line | pr:comment | repo*, number* (int), id* (int), body |
| `pr.comment_edit` | Change an own comment on a line | pr:comment_update | repo*, id* (int), body |
| `pr.comment_delete` | Delete an own comment on a line | pr:comment_delete | repo*, id* (int) |
| `issue.list` | List issues; pull requests are among them and have pull_request | issue:read | repo*, state (open/closed/all), labels, assignee, creator, mentioned, milestone, since, sort (created/updated/comments), direction (asc/desc), per_page (int), page (int), after |
| `issue.view` | Show an issue or a pull request as an issue | issue:read or pr:read; by what the number is | repo*, number* (int) |
| `issue.comments` | List the comments of an issue or pull request | issue:read or pr:read; by what the number is | repo*, number* (int), since, per_page (int), page (int), after |
| `issue.sub_issues` | List the sub-issues of an issue | issue:read | repo*, number* (int), per_page (int), page (int), after |
| `issue.parent` | Show the issue this one is a sub-issue of | issue:read | repo*, number* (int) |
| `issue.create` | Open an issue | issue:create; and issue:label, issue:assign, issue:milestone for these fields | repo*, title, body, labels (list), assignees (list), milestone (int) |
| `issue.update` | Change an issue or pull request, close or reopen it | issue:update or issue:close or issue:label or issue:assign or issue:milestone or pr:create or pr:close or pr:label or pr:assign or pr:milestone; each field needs its own, for an issue or a pull request by what the number is | repo*, number* (int), title, body, state (open/closed), state_reason (completed/not_planned/duplicate/reopened), labels (list), assignees (list), milestone (int or null) |
| `issue.comment` | Comment on an issue or pull request | issue:comment or pr:comment; by what the number is | repo*, number* (int), body |
| `issue.comment_edit` | Change an own comment | issue:comment_update or pr:comment_update; by what the number is | repo*, id* (int), body |
| `issue.comment_delete` | Delete an own comment | issue:comment_delete or pr:comment_delete; by what the number is | repo*, id* (int) |
| `issue.label` | Add labels to an issue or pull request | issue:label or pr:label; by what the number is | repo*, number* (int), labels (list) |
| `issue.unlabel` | Take a label off an issue or pull request | issue:label or pr:label; by what the number is | repo*, number* (int), label* |
| `issue.assign` | Assign people to an issue or pull request | issue:assign or pr:assign; by what the number is | repo*, number* (int), assignees (list) |
| `issue.unassign` | Take people off an issue or pull request | issue:assign or pr:assign; by what the number is | repo*, number* (int), assignees (list) |
| `issue.milestones` | List milestones | issue:read | repo*, state (open/closed/all), sort (due_on/completeness), direction (asc/desc), per_page (int), page (int), after |
| `ci.workflows` | List workflows | ci:read | repo*, per_page (int), page (int), after |
| `ci.runs` | List workflow runs | ci:read | repo*, head_sha, ref, branch, event, status, actor, created, per_page (int), page (int), after |
| `ci.run` | Show a workflow run | ci:read | repo*, id* (int) |
| `ci.jobs` | List the jobs of a run and how they ended | ci:read | repo*, id* (int), filter (latest/all), per_page (int), page (int), after |
| `ci.job` | Show a job and its steps | ci:read | repo*, id* (int) |
| `ci.log` | Show the log of a job | ci:read | repo*, id* (int) |
| `ci.dispatch` | Start a workflow that takes a dispatch | ci:dispatch | repo*, workflow*, ref, inputs (map) |
| `ci.rerun` | Run all jobs of a run again | ci:rerun | repo*, id* (int) |
| `ci.rerun_failed` | Run the failed jobs of a run again | ci:rerun | repo*, id* (int) |
| `ci.cancel` | Cancel a run | ci:rerun | repo*, id* (int) |
| `ci.checks` | List the checks of a branch, tag or commit | ci:read or pr:read | repo*, ref*, check_name, status (queued/in_progress/completed), filter (latest/all), per_page (int), page (int), after |
| `ci.statuses` | Show the commit statuses of a branch, tag or commit | ci:read or pr:read | repo*, ref*, per_page (int), page (int), after |
| `release.list` | List releases, drafts too | release:read | repo*, per_page (int), page (int), after |
| `release.latest` | Show the latest release | release:read | repo* |
| `release.view` | Show a release | release:read | repo*, id* (int) |
| `release.by_tag` | Show the release of a tag; drafts are not found | release:read | repo*, tag* |
| `release.create` | Make a release of a tag that is pushed | release:create | repo*, tag_name*, name, body, draft (bool), prerelease (bool), generate_release_notes (bool), make_latest (true/false/legacy) |
| `release.edit` | Change a release, or publish a draft | release:create; and release:publish to end a draft or for make_latest | repo*, id* (int), name, body, draft (bool), prerelease (bool), make_latest (true/false/legacy) |
| `security.alerts` | List the Dependabot alerts of a repository | security:read | repo*, state (open/dismissed/fixed/auto_dismissed), sort (created/updated), direction (asc/desc), per_page (int), after |
| `security.alert` | Show a Dependabot alert | security:read | repo*, number* (int) |
| `security.update` | Dismiss a Dependabot alert with a reason, or open it again | security:dismiss | repo*, number* (int), state* (open/dismissed), dismissed_reason (fix_started/inaccurate/no_bandwidth/not_used/tolerable_risk), dismissed_comment |
| `repo.view` | Show the repository | repo:read | repo* |
| `repo.branches` | List branches | repo:read | repo*, per_page (int), page (int), after |
| `repo.branch` | Show a branch and whether it is protected | repo:read | repo*, branch* |
| `repo.commits` | List commits | repo:read | repo*, sha, path, author, since, until, per_page (int), page (int), after |
| `repo.commit` | Show a commit and what it changes | repo:read | repo*, ref*, per_page (int), page (int), after |
| `repo.labels` | List the labels there are | repo:read | repo*, per_page (int), page (int), after |
| `repo.assignees` | List who can be assigned | repo:read | repo*, per_page (int), page (int), after |
| `pr.threads` | List the conversations on lines and whether they are resolved | pr:read | repo*, number* (int), first (int), after |
| `pr.resolve` | Mark a conversation as resolved | pr:resolve | repo*, number* (int), thread_id* |
| `pr.unresolve` | Mark a conversation as not resolved | pr:resolve | repo*, number* (int), thread_id* |
| `pr.ready` | Mark a draft as ready for review | pr:create | repo*, number* (int) |
| `pr.draft` | Turn a pull request into a draft | pr:create | repo*, number* (int) |
| `project.fields` | List the fields of a board with the ids of their options | project:read | board*, first (int), after |
| `project.list` | List the items of a board with their values | project:read | board*, first (int), after, archived (only/include) |
| `project.add_item` | Put an issue or pull request on a board | project:add_item; and issue:read or pr:read on the repository, by what the number is | board*, repo*, number* (int) |
| `project.update_item` | Set a field of an item, such as its status | project:update_item | board*, item_id*, field_id*, value* (json) |
| `project.archive` | Archive an item of a board | project:update_item | board*, item_id* |
| `project.unarchive` | Bring an archived item back | project:update_item | board*, item_id* |
| `issue.sub_issue_add` | Make an issue a sub-issue of another | issue:update; on both repositories | repo*, number* (int), child* (int), child_repo |
| `issue.sub_issue_remove` | Take a sub-issue from its parent | issue:update; on both repositories | repo*, number* (int), child* (int), child_repo |
| `issue.tasks` | List the task boxes in the text of an issue, pull request or comment | issue:read or pr:read; by what the number is | repo*, number* (int), comment_id (int) |
| `issue.check` | Check or uncheck one task box, and change nothing else | issue:check or pr:check; by what the number is | repo*, number* (int), comment_id (int), checked (bool), task_id, match, under, parent |
| `search.issues` | Search issues and pull requests of the repositories that permit it | search:read; on the repositories that permit it; the query is limited to them | query*, owner, per_page (int), page (int) |
