//! Judges a push: the body of `POST …/git-receive-pack`, as it streams in.
//!
//! This is work for the processor (every object is inflated and hashed), so an async caller runs
//! it off its event loop.
//!
//! ```text
//! let mut judge = PushJudge::new(auth, advertisement, limits)?;   // the gateway's own copy
//! for each piece of the request body:
//!     judge.feed(piece, &mut out)?;      // send `out` upstream, and only that
//! loop {
//!     match judge.finish(&mut out)? {
//!         Verdict::Allowed => break,     // send `out`, the last bytes, and end the request
//!         Verdict::Ask(q) => judge.answer(q, ask the forge),
//!         Verdict::AskKinds(names) => judge.answer_kinds(&names, ask the forge for each),
//!     }
//! }
//! ```
//!
//! An `Err` anywhere refuses the push for good. The caller then breaks off the upstream request
//! **without ending it properly**, and answers the zone with [`PushJudge::refusal`]. Nothing
//! changes upstream: either no byte was sent, or a pack without its checksum, which git refuses
//! before it touches any ref. (A push that only deletes has no pack; none of it goes up early.)
//!
//! The commands go upstream written anew from what was understood, never as they came. Each says
//! where its ref is now, and the forge applies it only if that is still so. Between the
//! judgement and the forge's update nobody can move the ref unnoticed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use crate::advert::{Advertisement, passes};
use crate::oid::Oid;
use crate::pack::{Check, Contents, Kind, Limits, Object, PackReader, TRAILER};
use crate::pktline::{self, FLUSH, Pkt};
use crate::rules::{Denied, GitAuthorized, Repo, Service, Signing, plain};
use crate::sshsig::Fault;

/// Longest ref name taken. Forges stop far earlier.
pub const MAX_REF: usize = 1024;
/// Refs in one push.
const MAX_REFS: usize = 1000;
/// Bytes of the commands before the pack.
const MAX_COMMANDS: usize = 1 << 20;
/// Questions to the forge for one push. An honest one asks about where its branch left the
/// history the forge has; the bound is for a pack made to spend the person's API calls.
const MAX_QUESTIONS: usize = 32;
/// Objects outside the push whose kind is asked for, in all and in one question.
const MAX_OUTSIDE: usize = 2000;
const MAX_KINDS: usize = 100;
/// Branches a commit is looked for under.
const MAX_TIPS: usize = 8;

/// One line of a push: the ref, where it is, and where it shall be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub name: String,
    pub old: Oid,
    pub new: Oid,
}

impl Command {
    pub fn is_delete(&self) -> bool {
        self.new.is_zero()
    }
}

/// Is `ancestor` in the history of `descendant` (or the same commit)? The forge knows, and the
/// gateway asks it with the person's credential. A fact of the two commits, so an answer never
/// changes. The answer is no when the forge does not know one of them: then it is not history the
/// forge has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Question {
    pub ancestor: Oid,
    pub descendant: Oid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Ask(Question),
    /// What kind of object is each of these? The forge knows, also of one that no branch of this
    /// repository reaches: a kind is a fact of the name. At most 100 in one question.
    AskKinds(Vec<Oid>),
}

/// What the judging keeps between two questions, so that none of it is done twice.
#[derive(Default)]
struct Progress {
    /// For the new tip of each moved branch, see [`Line`]
    lines: HashMap<Oid, Line>,
    signatures: Option<Signatures>,
    /// How many of [`Contents::outside`] are known to be trees and blobs
    plain: usize,
}

/// What the pack says of the history of one commit.
#[derive(Default)]
struct Line {
    /// The present tips of branches that are in it
    passed: HashSet<Oid>,
    /// Where it leaves the pack
    exits: Vec<Oid>,
}

/// How far the walk for unsigned commits is.
struct Signatures {
    /// Tips of the forge's branches and tags
    tips: HashSet<Oid>,
    /// In the forge's own history
    theirs: HashSet<Oid>,
    seen: HashSet<Oid>,
    queue: VecDeque<Oid>,
    /// The unsigned commits, for those that no ref of the push reaches
    loose: Vec<Oid>,
}

enum State {
    /// What came of the commands, and how much of it is whole lines
    Commands(Vec<u8>, usize),
    Pack(Box<PackReader>),
    /// The body has to end here
    End,
    Judging(Box<(Contents, Progress)>),
    Refused(Denied),
}

pub struct PushJudge {
    repo: Arc<Repo>,
    advert: Advertisement,
    limits: Limits,
    state: State,
    /// What waits for the verdict: the last bytes of the pack seen so far, never more than its
    /// checksum has, or the commands of a push without a pack
    held: Vec<u8>,
    commands: Vec<Command>,
    shallow: Vec<Oid>,
    caps: Vec<String>,
    answers: HashMap<Question, bool>,
}

/// Why the judging of a complete pack stopped short of a yes.
enum Stop {
    Ask(Question),
    AskKinds(Vec<Oid>),
    Denied(Denied),
}

impl From<Denied> for Stop {
    fn from(d: Denied) -> Self {
        Stop::Denied(d)
    }
}

impl PushJudge {
    /// `advert` is what the gateway itself just read from the forge.
    pub fn new(
        auth: &GitAuthorized,
        advert: Advertisement,
        limits: Limits,
    ) -> Result<Self, Denied> {
        if auth.service() != Service::ReceivePack {
            return Err(Denied::new("repo_read_only", "this is not a push"));
        }
        Ok(PushJudge {
            repo: auth.repo().clone(),
            advert,
            limits,
            state: State::Commands(Vec::new(), 0),
            held: Vec::new(),
            commands: Vec::new(),
            shallow: Vec::new(),
            caps: Vec::new(),
            answers: HashMap::new(),
        })
    }

    /// What the push asks for, once its commands were read.
    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    /// Bytes that are kept of the pack so far.
    pub fn memory(&self) -> usize {
        match &self.state {
            State::Pack(p) => p.memory(),
            _ => 0,
        }
    }

    /// Takes the next bytes of the body and appends to `out` those that may go upstream.
    pub fn feed(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Denied> {
        let r = self.take(data, out);
        self.keep_refusal(r)
    }

    /// The body has ended. When the push is allowed, `out` gets the bytes that were held back.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<Verdict, Denied> {
        let r = self.verdict(out);
        self.keep_refusal(r)
    }

    /// The forge's answer to a [`Question`]; an `Err` is why there is none, and it refuses the
    /// push.
    pub fn answer(&mut self, q: Question, a: Result<bool, String>) {
        match a {
            Ok(a) => {
                self.answers.insert(q, a);
            }
            Err(e) => {
                let d = Denied::new(
                    "upstream_reply",
                    format!(
                        "the forge could not say whether {} is in the history of {}: {}",
                        q.ancestor.short(),
                        q.descendant.short(),
                        plain(&e)
                    ),
                );
                self.state = State::Refused(d);
            }
        }
    }

    /// The forge's answer to [`Verdict::AskKinds`], one for each name in its order; `None` for an
    /// object the forge does not have. An answer to anything but the present question is not
    /// taken, and the question stands.
    pub fn answer_kinds(&mut self, names: &[Oid], a: Result<Vec<Option<Kind>>, String>) {
        let State::Judging(j) = &mut self.state else {
            return;
        };
        let (pack, progress) = &mut **j;
        let asked = kinds_question(pack, progress);
        if asked != names || asked.is_empty() {
            return;
        }
        let no = |kind, why: String| State::Refused(Denied::new(kind, why));
        self.state = match a {
            Err(e) => no(
                "upstream_reply",
                format!(
                    "the forge could not say what the objects are this push builds on: {}",
                    plain(&e)
                ),
            ),
            Ok(a) if a.len() != asked.len() => no(
                "upstream_reply",
                "the forge did not say what all the objects are this push builds on".into(),
            ),
            Ok(a) => {
                let other = asked
                    .iter()
                    .zip(&a)
                    .find(|(_, k)| !matches!(k, Some(Kind::Tree | Kind::Blob)));
                let Some((oid, k)) = other else {
                    progress.plain += asked.len();
                    return;
                };
                let what = match k {
                    Some(k) => format!(
                        "a {} came as a difference to {}, which the gateway does not have, so it cannot be read",
                        k.as_str(),
                        oid.short()
                    ),
                    None => format!(
                        "an object came as a difference to {}, which the forge does not have and the gateway cannot find in the push",
                        oid.short()
                    ),
                };
                no("commit_unread", format!("{what}{RESEND}"))
            }
        };
    }

    fn keep_refusal<T>(&mut self, r: Result<T, Denied>) -> Result<T, Denied> {
        if let Err(d) = &r {
            self.state = State::Refused(d.clone());
        }
        r
    }

    fn take(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> Result<(), Denied> {
        if let State::Commands(buf, at) = &mut self.state {
            buf.extend_from_slice(data);
            let end = match section_end(buf, at) {
                Ok(Some(n)) if n <= MAX_COMMANDS => n,
                Ok(None) if buf.len() <= MAX_COMMANDS => return Ok(()),
                Ok(_) => {
                    return Err(Denied::new(
                        "malformed",
                        "the push names more refs than the gateway reads",
                    ));
                }
                Err(e) => {
                    return Err(Denied::new(
                        "malformed",
                        format!("the push cannot be read: {e}"),
                    ));
                }
            };
            let rest = buf.split_off(end);
            let section = std::mem::take(buf);
            self.read_commands(&section)?;
            self.check_commands()?;
            if self.commands.iter().any(|c| !c.is_delete()) {
                self.write_commands(out);
                let check = Check {
                    commits: self.repo.signing == Signing::Required,
                    tags: self.repo.signed_tags,
                    signers: self.repo.signers.clone(),
                };
                self.state = State::Pack(Box::new(PackReader::new(self.limits.clone(), check)));
            } else {
                // without a pack the forge acts on the commands alone: they wait for the verdict
                let mut held = Vec::new();
                self.write_commands(&mut held);
                self.held = held;
                self.state = State::End;
            }
            return self.take(&rest, out);
        }
        if data.is_empty() {
            return Ok(());
        }
        match &mut self.state {
            State::Pack(p) => p
                .feed(data)
                .map_err(|e| Denied::new("pack", e.to_string()))?,
            State::Refused(d) => return Err(d.clone()),
            _ => return Err(Denied::new("malformed", "bytes follow the end of the push")),
        }
        // all but the last bytes, whichever those turn out to be
        let over = (self.held.len() + data.len()).saturating_sub(TRAILER);
        let from_held = over.min(self.held.len());
        out.extend(self.held.drain(..from_held));
        let (go, stay) = data.split_at(over - from_held);
        out.extend_from_slice(go);
        data = stay;
        self.held.extend_from_slice(data);
        Ok(())
    }

    fn verdict(&mut self, out: &mut Vec<u8>) -> Result<Verdict, Denied> {
        if let State::Pack(_) = self.state {
            let State::Pack(p) = std::mem::replace(&mut self.state, State::End) else {
                return Err(Denied::new("malformed", "the push ends early"));
            };
            let contents = p.finish().map_err(|e| Denied::new("pack", e.to_string()))?;
            let progress = Progress {
                lines: self.lines(&contents)?,
                ..Progress::default()
            };
            self.state = State::Judging(Box::new((contents, progress)));
        }
        let mut state = std::mem::replace(&mut self.state, State::End);
        let judged = match &mut state {
            State::Judging(j) => Some(self.judge(&j.0, &mut j.1)),
            _ => None,
        };
        self.state = state;
        match &self.state {
            State::Judging(_) => match judged.unwrap_or(Ok(())) {
                Ok(()) => {
                    out.append(&mut self.held);
                    self.state = State::End;
                    Ok(Verdict::Allowed)
                }
                Err(Stop::Denied(d)) => Err(d),
                Err(Stop::Ask(_)) if self.answers.len() >= MAX_QUESTIONS => Err(Denied::new(
                    "too_many_questions",
                    "the push touches the forge's history in more places than the gateway asks about; push fewer branches at once",
                )),
                Err(Stop::Ask(q)) => Ok(Verdict::Ask(q)),
                Err(Stop::AskKinds(names)) => Ok(Verdict::AskKinds(names)),
            },
            State::End => {
                out.append(&mut self.held);
                Ok(Verdict::Allowed)
            }
            State::Refused(d) => Err(d.clone()),
            _ => Err(Denied::new("malformed", "the push ends early")),
        }
    }

    fn read_commands(&mut self, section: &[u8]) -> Result<(), Denied> {
        let bad = |why: &str| Denied::new("malformed", format!("the push cannot be read: {why}"));
        let (lines, _) = pktline::section(section).map_err(|e| bad(&e.to_string()))?;
        for line in &lines {
            let (line, caps) = pktline::split_caps(line);
            if let Some(oid) = line.strip_prefix(b"shallow ") {
                // where the zone's clone ends. Nothing is judged by it: a commit names its
                // parents whether the clone has them or not
                let oid = Oid::from_hex(oid).filter(|_| caps.is_none());
                self.shallow
                    .push(oid.ok_or_else(|| bad("a shallow line that names no commit"))?);
                continue;
            }
            if let Some(caps) = caps {
                let caps = std::str::from_utf8(caps)
                    .ok()
                    .filter(|c| c.bytes().all(|b| (b' '..=b'~').contains(&b)))
                    .ok_or_else(|| bad("capabilities that are not text"))?;
                if !self.commands.is_empty() {
                    return Err(bad("capabilities after the first line"));
                }
                self.caps = caps
                    .split(' ')
                    .filter(|c| !c.is_empty())
                    .map(str::to_string)
                    .collect();
            }
            let field = |r: std::ops::Range<usize>| line.get(r).and_then(Oid::from_hex);
            let (Some(old), Some(new), Some(b' '), Some(b' ')) =
                (field(0..40), field(41..81), line.get(40), line.get(81))
            else {
                return Err(bad("a line that is not `<old> <new> <ref>`"));
            };
            let name =
                std::str::from_utf8(&line[82..]).map_err(|_| bad("a ref name that is not text"))?;
            self.commands.push(Command {
                name: name.to_string(),
                old,
                new,
            });
            if self.commands.len() > MAX_REFS {
                return Err(Denied::new(
                    "malformed",
                    format!("a push of more than {MAX_REFS} refs"),
                ));
            }
        }
        if self.commands.is_empty() && !self.shallow.is_empty() {
            return Err(bad("it names no ref"));
        }
        // after the commands, so that a refusal can name the refs to git
        if let Some(c) = self.caps.iter().find(|c| !passes(c)) {
            return Err(Denied::new(
                "capability",
                format!(
                    "the push asks for {}, which does not pass the gateway",
                    plain(c)
                ),
            ));
        }
        Ok(())
    }

    /// What the commands alone can decide, before a byte goes upstream.
    fn check_commands(&self) -> Result<(), Denied> {
        let repo = &self.repo;
        let mut seen = HashSet::new();
        for c in &self.commands {
            let name = plain(&c.name);
            let no = |kind, why: &str| Err(Denied::new(kind, format!("{name}: {why}")));
            if let Err(why) = check_ref(&c.name) {
                return no("ref_name", why);
            }
            if !seen.insert(&c.name) {
                return no("ref_twice", "the push names it twice");
            }
            let now = self.advert.get(&c.name);
            let allowed = if let Some(branch) = c.name.strip_prefix("refs/heads/") {
                if !repo.allows_push(branch) {
                    return no(
                        "branch_not_allowed",
                        &format!(
                            "the approved rules let a push write only the branches {}",
                            list(&repo.push)
                        ),
                    );
                }
                true
            } else if let Some(tag) = c.name.strip_prefix("refs/tags/") {
                if !repo.allows_tag(tag) {
                    return no(
                        "tag_not_allowed",
                        &format!(
                            "the approved rules let a push create only the tags {}",
                            list(&repo.tags)
                        ),
                    );
                }
                // delete and create again leaves the same as a move, so both need the same right
                now.is_none() || repo.delete || c.is_delete()
            } else {
                return no(
                    "ref_not_allowed",
                    "only branches and tags can be pushed. For a pull request push its branch, then use pr.create",
                );
            };
            if !allowed {
                return no(
                    "tag_exists",
                    "the tag exists, and the approved rules let nobody move it (delete)",
                );
            }
            if c.is_delete() && !repo.delete {
                return no(
                    "delete_not_allowed",
                    "the approved rules let nobody delete it (delete)",
                );
            }
            if c.old != now.unwrap_or(Oid::ZERO) {
                return no(
                    "ref_moved",
                    "it is not where this push expects it; run `git fetch` and try again",
                );
            }
            if c.is_delete() && now.is_none() {
                return no("ref_missing", "there is nothing to delete");
            }
        }
        Ok(())
    }

    fn write_commands(&self, out: &mut Vec<u8>) {
        for oid in &self.shallow {
            pktline::put(out, format!("shallow {oid}").as_bytes());
        }
        let mut caps = format!("\0{}", self.caps.join(" "));
        for c in &self.commands {
            pktline::put(
                out,
                format!(
                    "{} {} {}{}",
                    c.old,
                    c.new,
                    c.name,
                    std::mem::take(&mut caps)
                )
                .as_bytes(),
            );
        }
        out.extend_from_slice(FLUSH);
    }

    fn judge(&self, pack: &Contents, progress: &mut Progress) -> Result<(), Stop> {
        let updates = || self.commands.iter().filter(|c| !c.is_delete());
        for c in updates() {
            let kind = match pack.get(&c.new) {
                Some(Object::Tag { .. }) => Kind::Tag.as_str(),
                Some(Object::Other(k)) => k.as_str(),
                _ => continue,
            };
            if c.name.starts_with("refs/heads/") {
                return Err(Denied::new(
                    "not_a_commit",
                    format!("{}: a branch cannot point at a {kind}", c.name),
                )
                .into());
            }
        }
        if self.repo.signed_tags {
            for c in updates().filter(|c| c.name.starts_with("refs/tags/")) {
                self.judge_tag(pack, c)?;
            }
        }
        if self.repo.signing == Signing::Required {
            let walk = progress
                .signatures
                .get_or_insert_with(|| self.signatures(pack));
            self.judge_signatures(pack, walk)?;
        }
        if !self.repo.force_push {
            for c in updates().filter(|c| c.name.starts_with("refs/heads/") && !c.old.is_zero()) {
                self.judge_fast_forward(&progress.lines, c)?;
            }
        }
        if self.repo.signing == Signing::Required {
            self.judge_outside(pack, progress)?;
        }
        Ok(())
    }

    fn judge_tag(&self, pack: &Contents, c: &Command) -> Result<(), Denied> {
        let why = match pack.get(&c.new) {
            Some(Object::Tag {
                signature: Err(f), ..
            }) => format!("the tag {}", f.why()),
            // a signed v1.0 under the name v2.0 would say something nobody signed
            Some(Object::Tag { name, .. })
                if Some(name) != c.name.strip_prefix("refs/tags/").map(str::as_bytes) =>
            {
                format!(
                    "the tag was signed under another name, {}",
                    plain(&String::from_utf8_lossy(name))
                )
            }
            Some(Object::Tag { .. }) => return Ok(()),
            Some(Object::Commit { .. }) => {
                "it points straight at a commit (a lightweight tag)".into()
            }
            Some(Object::Other(Kind::Tag)) => "the tag is too large to read".into(),
            Some(Object::Other(k)) => format!("it points straight at a {}", k.as_str()),
            None => format!(
                "its tag object is not in this push{}: it is a lightweight tag, or the forge has the object already",
                unread_hint(pack)
            ),
        };
        Err(Denied::new(
            "tag_not_signed",
            format!(
                "{}: {why}. The approved rules take signed tags only (`git tag -s`)",
                c.name
            ),
        ))
    }

    /// Every commit this push brings has a signature that counts.
    ///
    /// From each new tip the walk follows the parents. It ends where the forge's own history
    /// begins: at a tip of a branch or tag, or at a commit the forge says is under one. A commit
    /// that is neither signed nor the forge's already refuses the push, and so does a name the
    /// pack does not explain: it may be a commit behind a delta nobody could read. That the forge
    /// *has* such an object would prove nothing, because it shares objects between forks.
    ///
    /// Commits that no ref of the push reaches are judged too: the forge keeps them, and its API
    /// takes them by name.
    fn judge_signatures(&self, pack: &Contents, walk: &mut Signatures) -> Result<(), Stop> {
        if pack.unread_commits > 0 {
            return Err(Denied::new("commit_unread", format!("{} commits or tags of this push are too large, or too many, to be read{RESEND}", pack.unread_commits)).into());
        }
        let Signatures {
            tips,
            theirs,
            seen,
            queue,
            loose,
        } = walk;
        // what no ref of the push reaches comes last: by then most of it is known to be theirs
        while let Some(oid) = queue.pop_front().or_else(|| loose.pop()) {
            if theirs.contains(&oid) || !seen.insert(oid) {
                continue;
            }
            let why = if tips.contains(&oid) {
                None
            } else {
                match pack.get(&oid) {
                    Some(Object::Commit {
                        signature: Ok(()),
                        parents,
                    }) => {
                        queue.extend(parents);
                        continue;
                    }
                    Some(Object::Tag { target, .. }) => {
                        queue.push_back(target);
                        continue;
                    }
                    Some(Object::Other(Kind::Tree | Kind::Blob)) => continue,
                    Some(Object::Commit {
                        signature: Err(f), ..
                    }) => Some(f.why()),
                    Some(Object::Other(_)) => Some(Fault::TooLarge.why()),
                    None => Some(
                        "is neither in this push nor in the history of the branches the gateway asked about",
                    ),
                }
            };
            if let Some(why) = why {
                let is_theirs = self.is_theirs(oid).inspect_err(|_| {
                    // goes on with this one when the answer is there
                    seen.remove(&oid);
                    queue.push_front(oid);
                })?;
                if !is_theirs {
                    let what = if pack.get(&oid).is_some() {
                        String::new()
                    } else {
                        unread_hint(pack)
                    };
                    return Err(Denied::new(
                        "commit_not_signed",
                        format!("commit {} {why}{what}. The approved rules take signed commits only (`git commit -S`)", oid.short()),
                    )
                    .into());
                }
            }
            // and with it all that is under it
            let mut under = vec![oid];
            while let Some(o) = under.pop() {
                if theirs.insert(o) {
                    if let Some(Object::Commit { parents, .. }) = pack.get(&o) {
                        under.extend(parents);
                    }
                }
            }
        }
        Ok(())
    }

    fn signatures(&self, pack: &Contents) -> Signatures {
        let pushed = self.commands.iter().filter(|c| !c.is_delete());
        Signatures {
            tips: self.advert.refs().map(|r| r.1).collect(),
            theirs: HashSet::new(),
            seen: HashSet::new(),
            queue: pushed.map(|c| c.new).collect(),
            loose: pack.unsigned_commits().copied().collect(),
        }
    }

    /// No delta on an object outside the pack makes a commit, which nobody would have judged.
    fn judge_outside(&self, pack: &Contents, progress: &Progress) -> Result<(), Stop> {
        if pack.outside.len() > MAX_OUTSIDE {
            return Err(Denied::new("commit_unread", format!("the push has differences to {} objects the gateway does not have, more than it asks the forge about{RESEND}", pack.outside.len())).into());
        }
        match kinds_question(pack, progress) {
            [] => Ok(()),
            names => Err(Stop::AskKinds(names.to_vec())),
        }
    }

    /// Whether a commit is under one of the repository's branches.
    fn is_theirs(&self, oid: Oid) -> Result<bool, Stop> {
        for tip in self.likely_tips() {
            if self.ask(oid, tip)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The branches a commit is most likely under: those this push moves, the bases of pull
    /// requests, the usual names, then any.
    fn likely_tips(&self) -> Vec<Oid> {
        let head = |b: &str| self.advert.get(&format!("refs/heads/{b}"));
        let mut tips: Vec<Oid> = Vec::new();
        let moved = self
            .commands
            .iter()
            .filter(|c| c.name.starts_with("refs/heads/") && !c.old.is_zero())
            .map(|c| c.old);
        let bases = self.repo.bases.iter().filter_map(|b| head(b));
        let usual = ["main", "master", "develop"].iter().filter_map(|b| head(b));
        let any = self
            .advert
            .refs()
            .filter(|r| r.0.starts_with("refs/heads/"))
            .map(|r| r.1);
        for t in moved.chain(bases).chain(usual).chain(any) {
            if tips.len() == MAX_TIPS {
                break;
            }
            if !tips.contains(&t) {
                tips.push(t);
            }
        }
        tips
    }

    /// Follows the parents of each moved branch's new tip through the pack, once for all
    /// branches that move there.
    fn lines(&self, pack: &Contents) -> Result<HashMap<Oid, Line>, Denied> {
        let mut wanted: HashMap<Oid, HashSet<Oid>> = HashMap::new();
        if !self.repo.force_push {
            for c in self
                .commands
                .iter()
                .filter(|c| c.name.starts_with("refs/heads/") && !c.is_delete() && !c.old.is_zero())
            {
                wanted.entry(c.new).or_default().insert(c.old);
            }
        }
        let mut lines = HashMap::new();
        let mut steps = 0;
        for (new, mut olds) in wanted {
            let mut line = Line::default();
            let mut seen: HashSet<Oid> = HashSet::from([new]);
            let mut queue: VecDeque<Oid> = VecDeque::from([new]);
            while let Some(oid) = queue.pop_front() {
                if olds.remove(&oid) {
                    line.passed.insert(oid);
                }
                if olds.is_empty() {
                    break;
                }
                match pack.get(&oid) {
                    Some(Object::Commit { parents, .. }) => {
                        steps += 1 + parents.len();
                        queue.extend(parents.iter().filter(|p| seen.insert(**p)))
                    }
                    // more than can be asked about need no place: the push is refused before
                    _ if line.exits.len() <= MAX_QUESTIONS => line.exits.push(oid),
                    _ => {}
                }
                if steps > self.limits.steps {
                    return Err(Denied::new(
                        "too_much_history",
                        "the push moves too many branches with too much new history to follow each; push fewer branches at once",
                    ));
                }
            }
            lines.insert(new, line);
        }
        Ok(lines)
    }

    /// The branch's present tip is in the history of the new one.
    ///
    /// Inside the pack the parents say so. Where they leave it, the forge has the commit, and
    /// whether the present tip is under it is the forge's to say.
    fn judge_fast_forward(&self, lines: &HashMap<Oid, Line>, c: &Command) -> Result<(), Stop> {
        if let Some(line) = lines.get(&c.new) {
            if line.passed.contains(&c.old) {
                return Ok(());
            }
            for e in &line.exits {
                if self.ask(c.old, *e)? {
                    return Ok(());
                }
            }
        }
        Err(Denied::new(
            "force_push",
            format!(
                "{}: {} does not come after the branch's present commit {}, and the approved rules let nobody rewrite a branch (force_push). Merge the branch instead of rebasing, or push under a new name",
                c.name,
                c.new.short(),
                c.old.short()
            ),
        )
        .into())
    }

    fn ask(&self, ancestor: Oid, descendant: Oid) -> Result<bool, Stop> {
        let q = Question {
            ancestor,
            descendant,
        };
        if ancestor == descendant {
            return Ok(true);
        }
        self.answers.get(&q).copied().ok_or(Stop::Ask(q))
    }

    /// The body of the reply (`application/x-git-receive-pack-result`, status 200) that makes
    /// git print the refusal for each ref and fail. `None` when the push was not understood far
    /// enough for that: then the caller answers 400 with the message as text.
    pub fn refusal(&self, why: &Denied) -> Option<Vec<u8>> {
        let has = |c: &str| self.caps.iter().any(|x| x == c);
        if self.commands.is_empty() || !(has("report-status") || has("report-status-v2")) {
            return None;
        }
        let message = plain(&why.message);
        let mut report = Vec::new();
        pktline::put(&mut report, b"unpack ok\n");
        for c in &self.commands {
            pktline::put(
                &mut report,
                format!("ng {} {}\n", plain(&c.name), "refused by the gateway").as_bytes(),
            );
        }
        report.extend_from_slice(FLUSH);
        if !has("side-band-64k") {
            return Some(report);
        }
        let mut out = Vec::new();
        pktline::put(&mut out, format!("\x02sekimore-gw: {message}\n").as_bytes());
        for part in report.chunks(pktline::MAX_PKT - 5) {
            pktline::put(&mut out, &[b"\x01", part].concat());
        }
        out.extend_from_slice(FLUSH);
        Some(out)
    }
}

const RESEND: &str = ". `git -c pack.window=0 push --no-thin` sends every object whole";

fn unread_hint(pack: &Contents) -> String {
    match pack.unknown {
        0 => String::new(),
        n => format!(
            " ({n} objects came as differences to something the gateway does not have{RESEND})"
        ),
    }
}

/// The next objects whose kind is to be asked for.
fn kinds_question<'a>(pack: &'a Contents, progress: &Progress) -> &'a [Oid] {
    let left = pack.outside.get(progress.plain..).unwrap_or_default();
    &left[..left.len().min(MAX_KINDS)]
}

/// Where the first flush ends, if it is there. `at` remembers the lines already looked at: a
/// sender that sends byte by byte must not have them all read again each time.
fn section_end(buf: &[u8], at: &mut usize) -> Result<Option<usize>, pktline::PktError> {
    loop {
        match pktline::first(&buf[*at..])? {
            None => return Ok(None),
            Some((Pkt::Flush, n)) => return Ok(Some(*at + n)),
            Some((_, n)) => *at += n,
        }
    }
}

/// The rules of `git check-ref-format`, for a full name.
pub(crate) fn check_ref(name: &str) -> Result<(), &'static str> {
    const BAD: &str = "not a name git takes for a ref";
    let bytes_ok = name
        .bytes()
        .all(|b| b > b' ' && b != 0x7f && !b"~^:?*[\\".contains(&b));
    let parts_ok = name
        .split('/')
        .all(|p| !p.is_empty() && !p.starts_with('.') && !p.ends_with(".lock"));
    if name.len() > MAX_REF {
        return Err("the name is too long");
    }
    if !bytes_ok || !parts_ok || name.ends_with('.') || name.contains("..") || name.contains("@{") {
        return Err(BAD);
    }
    Ok(())
}

fn list(patterns: &[String]) -> String {
    if patterns.is_empty() {
        "(none)".into()
    } else {
        patterns.join(", ")
    }
}
