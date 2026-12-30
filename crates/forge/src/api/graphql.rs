//! The few operations the forge serves over GraphQL only. The queries are written here and the
//! zone fills in values; a query of the zone's own is not judged and does not pass.

use serde_json::{Value, json};

pub const RESOLVE_ORG: &str = "query($login:String!,$number:Int!){ owner: organization(login:$login){ projectV2(number:$number){ id } } }";
pub const RESOLVE_USER: &str = "query($login:String!,$number:Int!){ owner: user(login:$login){ projectV2(number:$number){ id } } }";

const READY: &str = "mutation($id:ID!){ markPullRequestReadyForReview(input:{pullRequestId:$id}){ pullRequest{ number isDraft } } }";
const DRAFT: &str = "mutation($id:ID!){ convertPullRequestToDraft(input:{pullRequestId:$id}){ pullRequest{ number isDraft } } }";

const FIELDS: &str = "query($project:ID!,$first:Int!,$after:String){ node(id:$project){ ... on ProjectV2 { title fields(first:$first,after:$after){ pageInfo{ hasNextPage endCursor } nodes{ ... on ProjectV2FieldCommon { id name dataType } ... on ProjectV2SingleSelectField { id name dataType options{ id name } } ... on ProjectV2IterationField { id name dataType configuration{ iterations{ id title } } } } } } } }";
const ITEMS: &str = "query($project:ID!,$first:Int!,$after:String){
  node(id:$project){ ... on ProjectV2 { title
    items(first:$first,after:$after){ totalCount pageInfo{ hasNextPage endCursor } nodes{
      id type updatedAt
      content{
        ... on Issue       { number title repository{ nameWithOwner } issueState: state updatedAt
                             assignees(first:100){ nodes{ login } } milestone{ title } labels(first:100){ nodes{ name } } }
        ... on PullRequest { number title repository{ nameWithOwner } prState: state updatedAt
                             assignees(first:100){ nodes{ login } } milestone{ title } labels(first:100){ nodes{ name } } }
        ... on DraftIssue  { draftTitle: title updatedAt assignees(first:100){ nodes{ login } } }
      }
      fieldValues(first:100){ nodes{
        __typename
        ... on ProjectV2ItemFieldSingleSelectValue { name   field{ ... on ProjectV2FieldCommon { name } } }
        ... on ProjectV2ItemFieldTextValue         { text   field{ ... on ProjectV2FieldCommon { name } } }
        ... on ProjectV2ItemFieldNumberValue       { number field{ ... on ProjectV2FieldCommon { name } } }
        ... on ProjectV2ItemFieldDateValue         { date   field{ ... on ProjectV2FieldCommon { name } } }
        ... on ProjectV2ItemFieldIterationValue    { title startDate duration field{ ... on ProjectV2FieldCommon { name } } }
      } }
    } }
  } }
}";
/// The same with the archived items that `$archived` names. The board's own items are asked for
/// without it, as the 0.3 gateway does.
pub fn archived_items() -> String {
    ITEMS
        .replacen(
            "$after:String)",
            "$after:String,$archived:[ProjectV2ItemArchivedState!])",
            1,
        )
        .replacen("after:$after)", "after:$after,archivedStates:$archived)", 1)
        .replacen("id type", "id type isArchived", 1)
}

const ADD: &str = "mutation($project:ID!,$content:ID!){ addProjectV2ItemById(input:{projectId:$project,contentId:$content}){ item{ id } } }";
const UPDATE: &str = "mutation($project:ID!,$item:ID!,$field:ID!,$value:ProjectV2FieldValue!){ updateProjectV2ItemFieldValue(input:{projectId:$project,itemId:$item,fieldId:$field,value:$value}){ projectV2Item{ id } } }";
const ARCHIVE: &str = "mutation($project:ID!,$item:ID!){ archiveProjectV2Item(input:{projectId:$project,itemId:$item}){ item{ id } } }";
const UNARCHIVE: &str = "mutation($project:ID!,$item:ID!){ unarchiveProjectV2Item(input:{projectId:$project,itemId:$item}){ item{ id } } }";

/// Which board an item and a field are on. The forge is not known to refuse those of another
/// board than the one named with them.
pub const PARTS: &str = "query($item:ID!,$field:ID!){ item: node(id:$item){ ... on ProjectV2Item { project{ id } } } field: node(id:$field){ ... on ProjectV2FieldCommon { project{ id } } } }";
pub const PART: &str =
    "query($item:ID!){ item: node(id:$item){ ... on ProjectV2Item { project{ id } } } }";

// without the last argument it is served under an old name too, which REST answers with a redirect
const THREADS: &str = "query($owner:String!,$name:String!,$number:Int!,$first:Int!,$after:String){ repository(owner:$owner,name:$name,followRenames:false){ pullRequest(number:$number){ number reviewThreads(first:$first,after:$after){ pageInfo{ hasNextPage endCursor } nodes{ id isResolved isOutdated path line comments(first:100){ totalCount nodes{ databaseId author{ login } body createdAt url } } } } } } }";
const RESOLVE: &str = "mutation($thread:ID!){ resolveReviewThread(input:{threadId:$thread}){ thread{ id isResolved } } }";
const UNRESOLVE: &str = "mutation($thread:ID!){ unresolveReviewThread(input:{threadId:$thread}){ thread{ id isResolved } } }";
/// Which pull request a conversation is on: its id alone names it anywhere at the forge.
pub const THREAD_AT: &str = "query($thread:ID!){ node(id:$thread){ ... on PullRequestReviewThread { pullRequest{ number repository{ nameWithOwner } } } } }";

/// What the operation is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum About {
    /// `repo` and `number` of a pull request
    Pull,
    /// The same, by its name and without a question before
    PullByName,
    /// The same, and a conversation on it
    Thread,
    /// `board`
    Board,
    /// `board`, and `repo` and `number` of an issue or pull request
    BoardAndIssue,
}

pub struct GraphOp {
    pub name: &'static str,
    pub needs: &'static str,
    pub about: About,
    pub query: &'static str,
    /// The fields the zone gives and the variables they become
    pub fields: &'static [(&'static str, &'static str)],
}

const PAGED: &[(&str, &str)] = &[("first", "first"), ("after", "after")];
const ITEM_PAGES: &[(&str, &str)] = &[
    ("first", "first"),
    ("after", "after"),
    ("archived", "archived"),
];
const THREAD: &[(&str, &str)] = &[("thread_id", "thread")];
const ITEM: &[(&str, &str)] = &[("item_id", "item")];

pub const GRAPH_OPS: &[GraphOp] = &[
    GraphOp {
        name: "pr.threads",
        needs: "pr:read",
        about: About::PullByName,
        query: THREADS,
        fields: PAGED,
    },
    GraphOp {
        name: "pr.resolve",
        needs: "pr:resolve",
        about: About::Thread,
        query: RESOLVE,
        fields: THREAD,
    },
    GraphOp {
        name: "pr.unresolve",
        needs: "pr:resolve",
        about: About::Thread,
        query: UNRESOLVE,
        fields: THREAD,
    },
    GraphOp {
        name: "pr.ready",
        needs: "pr:create",
        about: About::Pull,
        query: READY,
        fields: &[],
    },
    GraphOp {
        name: "pr.draft",
        needs: "pr:create",
        about: About::Pull,
        query: DRAFT,
        fields: &[],
    },
    GraphOp {
        name: "project.fields",
        needs: "project:read",
        about: About::Board,
        query: FIELDS,
        fields: PAGED,
    },
    GraphOp {
        name: "project.list",
        needs: "project:read",
        about: About::Board,
        query: ITEMS,
        fields: ITEM_PAGES,
    },
    GraphOp {
        name: "project.add_item",
        needs: "project:add_item",
        about: About::BoardAndIssue,
        query: ADD,
        fields: &[],
    },
    GraphOp {
        name: "project.update_item",
        needs: "project:update_item",
        about: About::Board,
        query: UPDATE,
        fields: &[
            ("item_id", "item"),
            ("field_id", "field"),
            ("value", "value"),
        ],
    },
    GraphOp {
        name: "project.archive",
        needs: "project:update_item",
        about: About::Board,
        query: ARCHIVE,
        fields: ITEM,
    },
    GraphOp {
        name: "project.unarchive",
        needs: "project:update_item",
        about: About::Board,
        query: UNARCHIVE,
        fields: ITEM,
    },
];

/// One field of a GraphQL operation, or what is wrong with it.
pub fn field(name: &str, v: &Value) -> Result<Value, &'static str> {
    match (name, v) {
        ("first", Value::Number(n)) if n.as_u64().is_some_and(|n| (1..=100).contains(&n)) => {
            Ok(v.clone())
        }
        ("archived", Value::String(s)) if s == "only" => Ok(json!(["ARCHIVED"])),
        ("archived", Value::String(s)) if s == "include" => Ok(json!(["ARCHIVED", "NOT_ARCHIVED"])),
        ("archived", _) => Err("one of only and include"),
        ("first", _) => Err("a number from 1 to 100"),
        ("value", Value::Object(o)) if o.len() == 1 => {
            let ok = o.iter().all(|(k, v)| match k.as_str() {
                "singleSelectOptionId" | "iterationId" | "text" | "date" => v.is_string(),
                "number" => v.is_number(),
                _ => false,
            });
            if ok { Ok(v.clone()) } else { Err(VALUE) }
        }
        ("value", _) => Err(VALUE),
        (_, Value::String(_)) => Ok(v.clone()),
        _ => Err("a text"),
    }
}

const VALUE: &str =
    "one of singleSelectOptionId, iterationId, text, date and number, with its value";

pub fn body(query: &str, variables: Value) -> Value {
    json!({"query": query, "variables": variables})
}
