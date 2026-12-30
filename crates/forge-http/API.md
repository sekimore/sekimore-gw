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
{"operations": [{"name": "pr.view", "permission": "pr:read", "fields": [
  {"name": "repo", "type": "text", "required": true},
  {"name": "number", "type": "number", "required": true}]}]}
```

- `type` is `text`, `number`, `flag`, `texts` (a list), `number or null` or `object`. `values` is
  there when only certain texts are taken.
- `required` says what the gateway cannot do without. The forge may want more, and says so (422).
- The list is of what the gateway knows. It does not say what the rules of this zone permit.

### Answers

The status and the JSON of the forge, with credentials masked as `[redacted]`. `ci.log` is
`text/plain`. An operation the forge has no words for has an empty body (204, 202).

### Paging

Lists of REST: `per_page` (up to 100) and `page` or `after`. If there is more, the answer has
`Link: <…>; rel="next"`. Take `page` or `after` from the query of that address and send the
operation again with it. No `Link` means that this was the last page.

`project.list` and `project.fields`: `first` (up to 100, 50 when left out) and `after`. The answer
has `pageInfo { hasNextPage endCursor }`; `endCursor` is the next `after`.

### Errors

The gateway's own have a `kind`, the forge's have none:

```json
{"message": "sekimore-gw: org/app: the approved rules do not permit pr:merge", "kind": "not_permitted"}
```

Show `message`; decide by `kind`. Kinds may be added.

| Status | `kind` | Meaning |
|---|---|---|
| 400 | `bad_request` | A field is missing, unknown or of the wrong form |
| 403 | `no_operation` | No such operation |
| 403 | `not_permitted`, `repo_not_in_rules`, `repo_read_only`, `board_not_in_rules` | The approved rules do not permit it |
| 403 | `base_not_allowed`, `head_not_allowed`, `not_own_comment`, `not_on_board`, `no_tag`, `head_moved` | Permitted in general, but not for this branch, comment, item or tag, or no longer |
| 403 | `forge_sign_in`, `no_credential` | The person has to sign in |
| 403 | `board_not_found`, `moved` | The forge does not show the board to the person, or has the repository under another name |
| 403 | `host_not_allowed` | The log is at a host that is not in `log_hosts` |
| 405, 415 | `bad_request` | Not a POST; an encoded body |
| 502, 504 | `forge_reply`, `redirect`, `failed` | The forge, or the way to it, failed. After 120 seconds the gateway gives up |

An error of the forge comes with the forge's status and body. GraphQL's errors (`errors` in the
body) come as 422.

A request larger than 1 MiB or an answer larger than 64 MiB is refused. Eight calls of a zone run
at once and two of its pushes; the others wait.

## Operations

`*` marks a required field; without a type it is a text.

| Name | Permission | Fields |
|---|---|---|
| `pr.list` | pr:read | repo*, state (open/closed/all), head, base, sort (created/updated/popularity/long-running), direction (asc/desc), per_page (number), page (number), after |
| `pr.view` | pr:read | repo*, number* (number) |
| `pr.files` | pr:read | repo*, number* (number), per_page (number), page (number), after |
| `pr.commits` | pr:read | repo*, number* (number), per_page (number), page (number), after |
| `pr.reviews` | pr:read | repo*, number* (number), per_page (number), page (number), after |
| `pr.review_comments` | pr:read | repo*, number* (number), per_page (number), page (number), after |
| `pr.create` | pr:create | repo*, title, head*, base*, body, draft (flag) |
| `pr.update` | by the fields: pr:create, pr:close | repo*, number* (number), title, body, base, state (open/closed) |
| `pr.merge` | pr:merge | repo*, number* (number), merge_method (merge/squash/rebase), commit_title, commit_message, sha |
| `pr.review` | pr:review | repo*, number* (number), event (APPROVE/REQUEST_CHANGES/COMMENT), body, commit_id |
| `pr.request_review` | pr:request_review | repo*, number* (number), reviewers (texts), team_reviewers (texts) |
| `pr.reply` | pr:comment | repo*, number* (number), id* (number), body |
| `issue.list` | issue:read | repo*, state (open/closed/all), labels, assignee, creator, mentioned, milestone, since, sort (created/updated/comments), direction (asc/desc), per_page (number), page (number), after |
| `issue.view` | issue:read or pr:read, by what the number is | repo*, number* (number) |
| `issue.comments` | issue:read or pr:read, by what the number is | repo*, number* (number), since, per_page (number), page (number), after |
| `issue.create` | issue:create, and issue:label, issue:assign, issue:milestone for these fields | repo*, title, body, labels (texts), assignees (texts), milestone (number) |
| `issue.update` | by the fields: issue:… or pr:… update (create for a pull request), close, label, assign, milestone | repo*, number* (number), title, body, state (open/closed), state_reason (completed/not_planned/duplicate/reopened), labels (texts), assignees (texts), milestone (number or null) |
| `issue.comment` | issue:comment or pr:comment, by what the number is | repo*, number* (number), body |
| `issue.comment_edit` | issue:comment_update or pr:comment_update, by what the number is | repo*, id* (number), body |
| `issue.comment_delete` | issue:comment_delete or pr:comment_delete, by what the number is | repo*, id* (number) |
| `issue.label` | issue:label or pr:label, by what the number is | repo*, number* (number), labels (texts) |
| `issue.unlabel` | issue:label or pr:label, by what the number is | repo*, number* (number), label* |
| `issue.assign` | issue:assign or pr:assign, by what the number is | repo*, number* (number), assignees (texts) |
| `issue.unassign` | issue:assign or pr:assign, by what the number is | repo*, number* (number), assignees (texts) |
| `issue.milestones` | issue:read | repo*, state (open/closed/all), sort (due_on/completeness), direction (asc/desc), per_page (number), page (number), after |
| `ci.workflows` | ci:read | repo*, per_page (number), page (number), after |
| `ci.runs` | ci:read | repo*, head_sha, branch, event, status, actor, created, per_page (number), page (number), after |
| `ci.run` | ci:read | repo*, id* (number) |
| `ci.jobs` | ci:read | repo*, id* (number), filter (latest/all), per_page (number), page (number), after |
| `ci.job` | ci:read | repo*, id* (number) |
| `ci.log` | ci:read | repo*, id* (number) |
| `ci.dispatch` | ci:dispatch | repo*, workflow*, ref, inputs (object) |
| `ci.rerun` | ci:rerun | repo*, id* (number) |
| `ci.rerun_failed` | ci:rerun | repo*, id* (number) |
| `ci.cancel` | ci:rerun | repo*, id* (number) |
| `ci.checks` | ci:read or pr:read | repo*, ref*, check_name, status (queued/in_progress/completed), filter (latest/all), per_page (number), page (number), after |
| `ci.statuses` | ci:read or pr:read | repo*, ref*, per_page (number), page (number), after |
| `release.list` | release:read | repo*, per_page (number), page (number), after |
| `release.latest` | release:read | repo* |
| `release.view` | release:read | repo*, id* (number) |
| `release.by_tag` | release:read | repo*, tag* |
| `release.create` | release:create | repo*, tag_name*, name, body, draft (flag), prerelease (flag), generate_release_notes (flag), make_latest (true/false/legacy) |
| `release.edit` | release:create, and release:publish to end a draft or for make_latest | repo*, id* (number), name, body, draft (flag), prerelease (flag), make_latest (true/false/legacy) |
| `repo.view` | repo:read | repo* |
| `repo.branches` | repo:read | repo*, per_page (number), page (number), after |
| `repo.branch` | repo:read | repo*, branch* |
| `repo.commits` | repo:read | repo*, sha, path, author, since, until, per_page (number), page (number), after |
| `repo.commit` | repo:read | repo*, ref*, per_page (number), page (number), after |
| `repo.labels` | repo:read | repo*, per_page (number), page (number), after |
| `repo.assignees` | repo:read | repo*, per_page (number), page (number), after |
| `pr.ready` | pr:create | repo*, number* (number) |
| `pr.draft` | pr:create | repo*, number* (number) |
| `project.fields` | project:read | board*, first (number), after |
| `project.list` | project:read | board*, first (number), after |
| `project.add_item` | project:add_item, and issue:read or pr:read | board*, repo*, number* (number) |
| `project.update_item` | project:update_item | board*, item_id*, field_id*, value* (object) |
| `project.archive` | project:update_item | board*, item_id* |
| `project.unarchive` | project:update_item | board*, item_id* |
