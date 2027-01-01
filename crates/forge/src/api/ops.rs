//! The operations there are: what each is called, which request it is, which fields it takes,
//! and what permits it. A request that is none of these gets no credential.

use Extra::*;
use Kind::*;
use Needs::*;

/// What a field may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Int,
    Flag,
    OneOf(&'static [&'static str]),
    /// A list of texts
    Texts,
    /// A number, or null to clear it
    IntOrNull,
    /// Names with a text, number or flag each
    Inputs,
    /// What a review says of lines
    Notes,
}

/// What permits an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// Any one of these
    Any(&'static [&'static str]),
    /// `issue:<action>` or `pr:<action>`, by what the number turns out to be: the forge serves
    /// pull requests from the issue paths too
    Numbered(&'static str),
    /// Each field its own: a title is not a label
    IssueFields,
    PrFields,
    /// `issue:create`, and what the labels, assignees and milestone of the new issue need
    NewIssue,
}

/// What is checked beyond the permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extra {
    Nothing,
    /// The base and head of a new pull request against the rules' `bases` and `push`
    NewPull,
    /// The same of the one to merge, asked from the forge and pinned to its present commit
    Merge,
    /// The comment is the person's own, which is what the zone writes as
    OwnComment,
    /// The comment is one of a line of this pull request. The forge takes no reply to a reply, so
    /// the answer goes to the one that opened the conversation
    Reply,
    /// The runs of a commit that `ref` names
    Runs,
    /// The tag of a new release exists: the forge would make one, past the rules for tags
    NewRelease,
    /// Taking a draft out of draft needs `release:publish`, and so does moving `latest` to a
    /// release that is out already
    EditRelease,
    /// Issues of other repositories, which have to be readable themselves
    SubIssues,
    Parent,
    /// The list has pull requests among the issues
    IssueList,
    /// The answer is at another host, fetched without the credential
    Log,
    /// A Dependabot alert is dismissed with a reason, or put back: the form of that is checked
    /// before anything is sent
    Alert,
}

/// What GitHub takes as the reason for dismissing an alert.
pub const DISMISS_REASONS: &[&str] = &[
    "fix_started",
    "inaccurate",
    "no_bandwidth",
    "not_used",
    "tolerable_risk",
];
/// GitHub's limit for the comment of a dismissal, in characters.
pub const DISMISS_COMMENT_MAX: usize = 280;

pub struct Op {
    pub name: &'static str,
    pub method: &'static str,
    /// Below `/repos/<org>/<repo>`; `{…}` stands for one segment
    pub path: &'static str,
    pub needs: Needs,
    pub extra: Extra,
    pub query: &'static [(&'static str, Kind)],
    pub body: &'static [(&'static str, Kind)],
}

const PAGE: (&str, Kind) = ("page", Int);
const PER_PAGE: (&str, Kind) = ("per_page", Int);
/// Some lists go on from a mark and have no page numbers.
const AFTER: (&str, Kind) = ("after", Text);
const PAGED: &[(&str, Kind)] = &[PER_PAGE, PAGE, AFTER];
const STATE: (&str, Kind) = ("state", OneOf(&["open", "closed", "all"]));
const ORDER: (&str, Kind) = ("direction", OneOf(&["asc", "desc"]));
const NONE: &[(&str, Kind)] = &[];

const PR_READ: Needs = Any(&["pr:read"]);
const CI_READ: Needs = Any(&["ci:read"]);
/// The checks of a commit are half of what a pull request shows.
const CHECKS: Needs = Any(&["ci:read", "pr:read"]);
const REPO_READ: Needs = Any(&["repo:read"]);
const RELEASE_READ: Needs = Any(&["release:read"]);
const SECURITY_READ: Needs = Any(&["security:read"]);

const fn get(
    name: &'static str,
    path: &'static str,
    needs: Needs,
    query: &'static [(&'static str, Kind)],
) -> Op {
    Op {
        name,
        method: "GET",
        path,
        needs,
        extra: Nothing,
        query,
        body: NONE,
    }
}

const fn send(
    name: &'static str,
    method: &'static str,
    path: &'static str,
    needs: Needs,
    extra: Extra,
    body: &'static [(&'static str, Kind)],
) -> Op {
    Op {
        name,
        method,
        path,
        needs,
        extra,
        query: NONE,
        body,
    }
}

/// `{number}` and `{id}` are digits; the other names are text.
pub const OPS: &[Op] = &[
    // pull requests
    get(
        "pr.list",
        "/pulls",
        PR_READ,
        &[
            STATE,
            ("head", Text),
            ("base", Text),
            (
                "sort",
                OneOf(&["created", "updated", "popularity", "long-running"]),
            ),
            ORDER,
            PER_PAGE,
            PAGE,
            AFTER,
        ],
    ),
    get("pr.view", "/pulls/{number}", PR_READ, NONE),
    get("pr.files", "/pulls/{number}/files", PR_READ, PAGED),
    get("pr.commits", "/pulls/{number}/commits", PR_READ, PAGED),
    get("pr.reviews", "/pulls/{number}/reviews", PR_READ, PAGED),
    get(
        "pr.review_comments",
        "/pulls/{number}/comments",
        PR_READ,
        PAGED,
    ),
    send(
        "pr.create",
        "POST",
        "/pulls",
        Any(&["pr:create"]),
        NewPull,
        &[
            ("title", Text),
            ("head", Text),
            ("base", Text),
            ("body", Text),
            ("draft", Flag),
        ],
    ),
    send(
        "pr.update",
        "PATCH",
        "/pulls/{number}",
        PrFields,
        Nothing,
        &[
            ("title", Text),
            ("body", Text),
            ("base", Text),
            ("state", OneOf(&["open", "closed"])),
        ],
    ),
    send(
        "pr.merge",
        "PUT",
        "/pulls/{number}/merge",
        Any(&["pr:merge"]),
        Merge,
        &[
            ("merge_method", OneOf(&["merge", "squash", "rebase"])),
            ("commit_title", Text),
            ("commit_message", Text),
            ("sha", Text),
            // the gateway's own: it deletes the branch when the merge is made
            ("delete_branch", Flag),
        ],
    ),
    send(
        "pr.review",
        "POST",
        "/pulls/{number}/reviews",
        Any(&["pr:review"]),
        Nothing,
        &[
            ("event", OneOf(&["APPROVE", "REQUEST_CHANGES", "COMMENT"])),
            ("body", Text),
            ("commit_id", Text),
            ("comments", Notes),
        ],
    ),
    send(
        "pr.request_review",
        "POST",
        "/pulls/{number}/requested_reviewers",
        Any(&["pr:request_review"]),
        Nothing,
        &[("reviewers", Texts), ("team_reviewers", Texts)],
    ),
    send(
        "pr.reply",
        "POST",
        "/pulls/{number}/comments/{id}/replies",
        Any(&["pr:comment"]),
        Reply,
        &[("body", Text)],
    ),
    send(
        "pr.comment_edit",
        "PATCH",
        "/pulls/comments/{id}",
        Any(&["pr:comment_update"]),
        OwnComment,
        &[("body", Text)],
    ),
    send(
        "pr.comment_delete",
        "DELETE",
        "/pulls/comments/{id}",
        Any(&["pr:comment_delete"]),
        OwnComment,
        NONE,
    ),
    // issues, and what the forge serves for pull requests under the same paths
    Op {
        name: "issue.list",
        method: "GET",
        path: "/issues",
        needs: Any(&["issue:read"]),
        extra: IssueList,
        query: &[
            STATE,
            ("labels", Text),
            ("assignee", Text),
            ("creator", Text),
            ("mentioned", Text),
            ("milestone", Text),
            ("since", Text),
            ("sort", OneOf(&["created", "updated", "comments"])),
            ORDER,
            PER_PAGE,
            PAGE,
            AFTER,
        ],
        body: NONE,
    },
    get("issue.view", "/issues/{number}", Numbered("read"), NONE),
    get(
        "issue.comments",
        "/issues/{number}/comments",
        Numbered("read"),
        &[("since", Text), PER_PAGE, PAGE, AFTER],
    ),
    Op {
        name: "issue.sub_issues",
        method: "GET",
        path: "/issues/{number}/sub_issues",
        needs: Any(&["issue:read"]),
        extra: SubIssues,
        query: PAGED,
        body: NONE,
    },
    Op {
        name: "issue.parent",
        method: "GET",
        path: "/issues/{number}/parent",
        needs: Any(&["issue:read"]),
        extra: Parent,
        query: NONE,
        body: NONE,
    },
    send(
        "issue.create",
        "POST",
        "/issues",
        NewIssue,
        Nothing,
        &[
            ("title", Text),
            ("body", Text),
            ("labels", Texts),
            ("assignees", Texts),
            ("milestone", Int),
        ],
    ),
    send(
        "issue.update",
        "PATCH",
        "/issues/{number}",
        IssueFields,
        Nothing,
        &[
            ("title", Text),
            ("body", Text),
            ("state", OneOf(&["open", "closed"])),
            (
                "state_reason",
                OneOf(&["completed", "not_planned", "duplicate", "reopened"]),
            ),
            ("labels", Texts),
            ("assignees", Texts),
            ("milestone", IntOrNull),
        ],
    ),
    send(
        "issue.comment",
        "POST",
        "/issues/{number}/comments",
        Numbered("comment"),
        Nothing,
        &[("body", Text)],
    ),
    send(
        "issue.comment_edit",
        "PATCH",
        "/issues/comments/{id}",
        Numbered("comment_update"),
        OwnComment,
        &[("body", Text)],
    ),
    send(
        "issue.comment_delete",
        "DELETE",
        "/issues/comments/{id}",
        Numbered("comment_delete"),
        OwnComment,
        NONE,
    ),
    send(
        "issue.label",
        "POST",
        "/issues/{number}/labels",
        Numbered("label"),
        Nothing,
        &[("labels", Texts)],
    ),
    send(
        "issue.unlabel",
        "DELETE",
        "/issues/{number}/labels/{label}",
        Numbered("label"),
        Nothing,
        NONE,
    ),
    send(
        "issue.assign",
        "POST",
        "/issues/{number}/assignees",
        Numbered("assign"),
        Nothing,
        &[("assignees", Texts)],
    ),
    send(
        "issue.unassign",
        "DELETE",
        "/issues/{number}/assignees",
        Numbered("assign"),
        Nothing,
        &[("assignees", Texts)],
    ),
    get(
        "issue.milestones",
        "/milestones",
        Any(&["issue:read"]),
        &[
            STATE,
            ("sort", OneOf(&["due_on", "completeness"])),
            ORDER,
            PER_PAGE,
            PAGE,
            AFTER,
        ],
    ),
    // CI. A dispatch takes any branch and any inputs: with `ci:dispatch` a zone can start what
    // the workflows of the repository do, deployments included
    get("ci.workflows", "/actions/workflows", CI_READ, PAGED),
    Op {
        name: "ci.runs",
        method: "GET",
        path: "/actions/runs",
        needs: CI_READ,
        extra: Runs,
        query: &[
            ("head_sha", Text),
            // the gateway's own: a branch, tag or commit, which becomes head_sha
            ("ref", Text),
            ("branch", Text),
            ("event", Text),
            ("status", Text),
            ("actor", Text),
            ("created", Text),
            PER_PAGE,
            PAGE,
            AFTER,
        ],
        body: NONE,
    },
    get("ci.run", "/actions/runs/{id}", CI_READ, NONE),
    get(
        "ci.jobs",
        "/actions/runs/{id}/jobs",
        CI_READ,
        &[("filter", OneOf(&["latest", "all"])), PER_PAGE, PAGE, AFTER],
    ),
    get("ci.job", "/actions/jobs/{id}", CI_READ, NONE),
    Op {
        name: "ci.log",
        method: "GET",
        path: "/actions/jobs/{id}/logs",
        needs: CI_READ,
        extra: Log,
        query: NONE,
        body: NONE,
    },
    send(
        "ci.dispatch",
        "POST",
        "/actions/workflows/{workflow}/dispatches",
        Any(&["ci:dispatch"]),
        Nothing,
        &[("ref", Text), ("inputs", Inputs)],
    ),
    send(
        "ci.rerun",
        "POST",
        "/actions/runs/{id}/rerun",
        Any(&["ci:rerun"]),
        Nothing,
        NONE,
    ),
    send(
        "ci.rerun_failed",
        "POST",
        "/actions/runs/{id}/rerun-failed-jobs",
        Any(&["ci:rerun"]),
        Nothing,
        NONE,
    ),
    send(
        "ci.cancel",
        "POST",
        "/actions/runs/{id}/cancel",
        Any(&["ci:rerun"]),
        Nothing,
        NONE,
    ),
    get(
        "ci.checks",
        "/commits/{ref}/check-runs",
        CHECKS,
        &[
            ("check_name", Text),
            ("status", OneOf(&["queued", "in_progress", "completed"])),
            ("filter", OneOf(&["latest", "all"])),
            PER_PAGE,
            PAGE,
            AFTER,
        ],
    ),
    get("ci.statuses", "/commits/{ref}/status", CHECKS, PAGED),
    // releases
    get("release.list", "/releases", RELEASE_READ, PAGED),
    get("release.latest", "/releases/latest", RELEASE_READ, NONE),
    get("release.view", "/releases/{id}", RELEASE_READ, NONE),
    get("release.by_tag", "/releases/tags/{tag}", RELEASE_READ, NONE),
    send(
        "release.create",
        "POST",
        "/releases",
        Any(&["release:create"]),
        NewRelease,
        &[
            ("tag_name", Text),
            ("name", Text),
            ("body", Text),
            ("draft", Flag),
            ("prerelease", Flag),
            ("generate_release_notes", Flag),
            ("make_latest", OneOf(&["true", "false", "legacy"])),
        ],
    ),
    send(
        "release.edit",
        "PATCH",
        "/releases/{id}",
        Any(&["release:create"]),
        EditRelease,
        &[
            ("name", Text),
            ("body", Text),
            ("draft", Flag),
            ("prerelease", Flag),
            ("make_latest", OneOf(&["true", "false", "legacy"])),
        ],
    ),
    // Dependabot alerts. Hiding one makes a vulnerability stop being shown, which is another
    // authority than seeing it: dismissing and reopening take `security:dismiss`
    get(
        "security.alerts",
        "/dependabot/alerts",
        SECURITY_READ,
        &[
            (
                "state",
                OneOf(&["open", "dismissed", "fixed", "auto_dismissed"]),
            ),
            ("sort", OneOf(&["created", "updated"])),
            ORDER,
            PER_PAGE,
            AFTER,
        ],
    ),
    get(
        "security.alert",
        "/dependabot/alerts/{number}",
        SECURITY_READ,
        NONE,
    ),
    send(
        "security.update",
        "PATCH",
        "/dependabot/alerts/{number}",
        Any(&["security:dismiss"]),
        Alert,
        &[
            ("state", OneOf(&["open", "dismissed"])),
            ("dismissed_reason", OneOf(DISMISS_REASONS)),
            ("dismissed_comment", Text),
        ],
    ),
    // the repository
    get("repo.view", "", REPO_READ, NONE),
    get("repo.branches", "/branches", REPO_READ, PAGED),
    get("repo.branch", "/branches/{branch}", REPO_READ, NONE),
    get(
        "repo.commits",
        "/commits",
        REPO_READ,
        &[
            ("sha", Text),
            ("path", Text),
            ("author", Text),
            ("since", Text),
            ("until", Text),
            PER_PAGE,
            PAGE,
            AFTER,
        ],
    ),
    get("repo.commit", "/commits/{ref}", REPO_READ, PAGED),
    get("repo.labels", "/labels", REPO_READ, PAGED),
    get("repo.assignees", "/assignees", REPO_READ, PAGED),
];
