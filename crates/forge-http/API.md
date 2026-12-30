# The forge service, for whoever writes a client

The gateway terminates TLS for two hosts of a forge, and a client talks to them by their own names
(`github.com` and `api.github.com`; the approved rules may name others). It needs the tenant's CA
and nothing else: it sends no credential, and one that it sends is dropped. The gateway adds the
person's.

Not in any release yet: names may still be added. A name that is here keeps its meaning.

## git host

git's own HTTP protocol for fetch and push, and nothing else. A refused push is answered in git's
own form, so git prints `! [remote rejected]` with the reason. There is no 401, so git never asks
for a password.

## API host

| Request | What it does |
|---|---|
| `POST /sekimore/v1/operations/<name>` | One operation. The body is a JSON object with its fields |
| `GET /sekimore/v1/operations` | All operations with their fields, as in the table below |
| The forge's own REST paths, such as `GET /repos/org/app/pulls` | The same operations, for programs written for the forge. GraphQL does not pass |

`GET /sekimore/v1/operations` answers:

```json
{"operations": [
   {"name": "pr.view", "permission": "pr:read", "fields": [
     {"name": "repo", "kind": "text", "required": true},
     {"name": "number", "kind": "int", "required": true}]}],
 "rules": {
   "host": "github.com", "api": "api.github.com",
   "repos": [{"name": "org/app", "mode": "read-write", "push": ["me/*"], "tags": [], "bases": ["main"],
     "delete": false, "force_push": false, "merge_any_head": false, "delete_merged_branch": false, "signed_tags": true,
     "signing": "required", "permissions": ["pr:create", "pr:read"]}],
   "boards": [{"name": "orgs/org/projects/3", "permissions": ["project:read"]}]}}
```

- `kind` is `text`, `int`, `flag`, `one_of` (one of `values`), `texts` (a list), `int_or_null`,
  `inputs` (names with a text, number or flag each) or `value` (one of `singleSelectOptionId`,
  `iterationId`, `text`, `date` and `number`, with its value).
- `required` says what the gateway cannot do without. The forge may want more, and says so (422).
- `operations` is what the gateway knows; `rules` is what is approved for this zone.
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
| 403 | `no_operation` | No such operation |
| 403 | `not_permitted`, `repo_not_in_rules`, `repo_read_only`, `board_not_in_rules` | The approved rules do not permit it |
| 403 | `base_not_allowed`, `head_not_allowed`, `not_own_comment`, `not_on_board`, `not_on_pull`, `no_tag`, `head_moved` | Permitted in general, but not for this branch, comment, item or tag, or no longer |
| 403 | `app_not_approved` | The organization lets only approved apps in. An owner of it has to approve the app; signing in again does not help |
| 404 | `no_ref` | `ci.runs`: no branch, tag or commit has the name in `ref` |
| 4xx, 5xx | `forge` | The forge refuses it, or fails |
| 429 | `rate_limited` | The forge takes no more for now. `retry_after` has the seconds, if it says so |
| 403 | `forge_sign_in`, `no_credential` | The person has to sign in. Sending it again does not help until then: ask them |
| 403 | `board_not_found`, `moved` | The forge does not show the board to the person, or has the repository under another name |
| 403 | `host_not_allowed` | The log is at a host that is not in `log_hosts` |
| 503 | `busy` | The gateway has too much to do for all zones together. Nothing was sent: try again later |
| 413 | `too_large` | It needs more memory than the gateway has for one zone. Ask for less at once |
| 405, 415 | `bad_request` | Not a POST; an encoded body |
| 502, 504 | `forge_reply`, `redirect`, `failed` | The forge, or the way to it, failed. After 120 seconds the gateway gives up |
| 502, 504 | `maybe_done` | A change went out and its answer was lost. It may have been carried out: look before sending it again |

An error of the forge comes with the forge's status and body, to which the gateway adds the `kind`.
GraphQL's errors (`errors` in the body) come as 422.

Where the forge is known not to give something to a fine-grained token (`ci.checks`, the boards of a
person, a change that two owners have to permit), its refusal ends with a hint that says so. For
`ci.checks`, `ci.runs` with `head_sha` and `ci.jobs` show what GitHub Actions did.

A request larger than 1 MiB is refused, and so is an answer of the forge larger than 8 MiB (ask for
less with `per_page` or `first`) or a log larger than 16 MiB. Eight calls of a zone run at once and
two of its pushes; the others wait.

What all zones together take of the gateway's memory has a limit, 35 % of the machine's and between
256 MiB and 1 GiB. One zone gets no more than half of it, and a part is kept for each. JSON is counted
by what it comes to once it is read, which for many small objects is a hundred times its length. What
finds no room is `busy`, a new call after 30 seconds; what never can is `too_large`.

Read an answer at once: after five minutes without reading, or an hour, it ends in the middle. A clone or
push takes as long as it needs if each hour brings 64 MiB, and ends after five minutes of silence.

## Operations

`*` marks a required field; without a type it is a text.

| Name | Permission | Fields |
|---|---|---|
| `pr.list` | pr:read | repo*, state (open/closed/all), head, base, sort (created/updated/popularity/long-running), direction (asc/desc), per_page (int), page (int), after |
| `pr.view` | pr:read | repo*, number* (int) |
| `pr.files` | pr:read | repo*, number* (int), per_page (int), page (int), after |
| `pr.commits` | pr:read | repo*, number* (int), per_page (int), page (int), after |
| `pr.reviews` | pr:read | repo*, number* (int), per_page (int), page (int), after |
| `pr.review_comments` | pr:read | repo*, number* (int), per_page (int), page (int), after |
| `pr.create` | pr:create | repo*, title, head*, base*, body, draft (flag) |
| `pr.update` | by the fields: pr:create, pr:close | repo*, number* (int), title, body, base, state (open/closed) |
| `pr.merge` | pr:merge | repo*, number* (int), merge_method (merge/squash/rebase), commit_title, commit_message, sha, delete_branch (flag) |
| `pr.review` | pr:review | repo*, number* (int), event (APPROVE/REQUEST_CHANGES/COMMENT), body, commit_id, comments (notes) |
| `pr.request_review` | pr:request_review | repo*, number* (int), reviewers (texts), team_reviewers (texts) |
| `pr.reply` | pr:comment | repo*, number* (int), id* (int), body |
| `pr.comment_edit` | pr:comment_update | repo*, id* (int), body |
| `pr.comment_delete` | pr:comment_delete | repo*, id* (int) |
| `issue.list` | issue:read | repo*, state (open/closed/all), labels, assignee, creator, mentioned, milestone, since, sort (created/updated/comments), direction (asc/desc), per_page (int), page (int), after |
| `issue.view` | issue:read or pr:read, by what the number is | repo*, number* (int) |
| `issue.comments` | issue:read or pr:read, by what the number is | repo*, number* (int), since, per_page (int), page (int), after |
| `issue.sub_issues` | issue:read | repo*, number* (int), per_page (int), page (int), after |
| `issue.parent` | issue:read | repo*, number* (int) |
| `issue.create` | issue:create, and issue:label, issue:assign, issue:milestone for these fields | repo*, title, body, labels (texts), assignees (texts), milestone (int) |
| `issue.update` | by the fields: issue:… or pr:… update (create for a pull request), close, label, assign, milestone | repo*, number* (int), title, body, state (open/closed), state_reason (completed/not_planned/duplicate/reopened), labels (texts), assignees (texts), milestone (int_or_null) |
| `issue.comment` | issue:comment or pr:comment, by what the number is | repo*, number* (int), body |
| `issue.comment_edit` | issue:comment_update or pr:comment_update, by what the number is | repo*, id* (int), body |
| `issue.comment_delete` | issue:comment_delete or pr:comment_delete, by what the number is | repo*, id* (int) |
| `issue.label` | issue:label or pr:label, by what the number is | repo*, number* (int), labels (texts) |
| `issue.unlabel` | issue:label or pr:label, by what the number is | repo*, number* (int), label* |
| `issue.assign` | issue:assign or pr:assign, by what the number is | repo*, number* (int), assignees (texts) |
| `issue.unassign` | issue:assign or pr:assign, by what the number is | repo*, number* (int), assignees (texts) |
| `issue.milestones` | issue:read | repo*, state (open/closed/all), sort (due_on/completeness), direction (asc/desc), per_page (int), page (int), after |
| `ci.workflows` | ci:read | repo*, per_page (int), page (int), after |
| `ci.runs` | ci:read | repo*, head_sha, ref, branch, event, status, actor, created, per_page (int), page (int), after |
| `ci.run` | ci:read | repo*, id* (int) |
| `ci.jobs` | ci:read | repo*, id* (int), filter (latest/all), per_page (int), page (int), after |
| `ci.job` | ci:read | repo*, id* (int) |
| `ci.log` | ci:read | repo*, id* (int) |
| `ci.dispatch` | ci:dispatch | repo*, workflow*, ref, inputs (inputs) |
| `ci.rerun` | ci:rerun | repo*, id* (int) |
| `ci.rerun_failed` | ci:rerun | repo*, id* (int) |
| `ci.cancel` | ci:rerun | repo*, id* (int) |
| `ci.checks` | ci:read or pr:read | repo*, ref*, check_name, status (queued/in_progress/completed), filter (latest/all), per_page (int), page (int), after |
| `ci.statuses` | ci:read or pr:read | repo*, ref*, per_page (int), page (int), after |
| `release.list` | release:read | repo*, per_page (int), page (int), after |
| `release.latest` | release:read | repo* |
| `release.view` | release:read | repo*, id* (int) |
| `release.by_tag` | release:read | repo*, tag* |
| `release.create` | release:create | repo*, tag_name*, name, body, draft (flag), prerelease (flag), generate_release_notes (flag), make_latest (true/false/legacy) |
| `release.edit` | release:create, and release:publish to end a draft or for make_latest | repo*, id* (int), name, body, draft (flag), prerelease (flag), make_latest (true/false/legacy) |
| `repo.view` | repo:read | repo* |
| `repo.branches` | repo:read | repo*, per_page (int), page (int), after |
| `repo.branch` | repo:read | repo*, branch* |
| `repo.commits` | repo:read | repo*, sha, path, author, since, until, per_page (int), page (int), after |
| `repo.commit` | repo:read | repo*, ref*, per_page (int), page (int), after |
| `repo.labels` | repo:read | repo*, per_page (int), page (int), after |
| `repo.assignees` | repo:read | repo*, per_page (int), page (int), after |
| `pr.threads` | pr:read | repo*, number* (int), first (int), after |
| `pr.resolve` | pr:resolve | repo*, number* (int), thread_id* |
| `pr.unresolve` | pr:resolve | repo*, number* (int), thread_id* |
| `pr.ready` | pr:create | repo*, number* (int) |
| `pr.draft` | pr:create | repo*, number* (int) |
| `project.fields` | project:read | board*, first (int), after |
| `project.list` | project:read | board*, first (int), after, archived (only/include) |
| `project.add_item` | project:add_item, and issue:read or pr:read | board*, repo*, number* (int) |
| `project.update_item` | project:update_item | board*, item_id*, field_id*, value* (value) |
| `project.archive` | project:update_item | board*, item_id* |
| `project.unarchive` | project:update_item | board*, item_id* |
| `issue.sub_issue_add` | issue:update on both repositories | repo*, number* (int), child* (int), child_repo |
| `issue.sub_issue_remove` | issue:update on both repositories | repo*, number* (int), child* (int), child_repo |
| `issue.tasks` | issue:read or pr:read, by what the number is | repo*, number* (int), comment_id (int) |
| `issue.check` | issue:check or pr:check, by what the number is | repo*, number* (int), comment_id (int), checked* (flag), task_id, match, under, parent |
