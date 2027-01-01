//! What a requested `config.yml` would change, for a person who decides about it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use sekimore_gw_core::{AllowList, Layer, Pattern, PrivateHost, RuleSet};
use sekimore_gw_forge::relay::Relay;
use serde::Serialize;
use serde_yaml_ng::Value;

use crate::ConfigError;
use crate::forges::Zones;
use crate::rules::{NOT_YET, PROJECT_KEYS, Project, Settings, both_or_none, document, effective};
use crate::yaml::shown;

/// A top-level key that is not the gateway's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtherKey {
    /// As it is in the document, to compare with. Can hold anything: not to be shown
    pub key: String,
    /// The same, safe to show
    pub shown: String,
    /// Whether the caller named it as its own; if not, it is why the document is refused
    pub callers: bool,
}

/// A document read once: the project's part, or why it is refused, and the keys of others,
/// which are there also when it is refused (None if it does not even read as a mapping).
pub struct Request {
    pub project: Result<Project, ConfigError>,
    pub others_keys: Option<Vec<OtherKey>>,
}

impl Request {
    pub fn read(bytes: &[u8], callers_keys: &[String]) -> Request {
        let m = match document(bytes) {
            Ok(m) => m,
            Err(e) => {
                return Request {
                    project: Err(e),
                    others_keys: None,
                };
            }
        };
        let others = m
            .keys()
            .filter_map(Value::as_str)
            .filter(|k| !PROJECT_KEYS.contains(k) && !NOT_YET.contains(k))
            .map(|k| OtherKey {
                key: k.to_string(),
                shown: shown(k),
                callers: callers_keys.iter().any(|c| c == k),
            })
            .collect();
        Request {
            others_keys: Some(others),
            project: Project::from_document(m, callers_keys),
        }
    }
}

/// One line of a `config.yml` as a person is shown it: a key and one entry, normalized.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Line {
    pub key: &'static str,
    pub entry: String,
}

/// What a changed line does to what is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    /// Something it covers is refused now and would pass
    Opens,
    /// Something it covers passes now and would be refused
    Closes,
    /// Neither: another entry, the ceiling or the person's own settings decide there
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    #[serde(flatten)]
    pub line: Line,
    pub effect: Effect,
    /// Of a line that opens a host at a private address: that can do harm
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<Weight>,
    /// Of a line of `forges`
    #[serde(skip)]
    pub forge: Option<Box<crate::forges::About>>,
}

/// What a person has to look at first. The lines of `forges` have the same word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Weight {
    Harm,
}

/// What a requested `config.yml` would change against the approved one.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Changes {
    /// Whether anything at all, in either zone, would pass that is refused now
    pub opens: bool,
    pub removed: Vec<Change>,
    pub added: Vec<Change>,
    /// The lines of `forges`, where they are not among the others
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forges: Option<crate::forges::Together>,
}

impl Changes {
    /// Takes the lines of `forges` out of the others and puts them together.
    pub fn put_forges_together(&mut self) {
        let take = |all: &mut Vec<Change>| -> Vec<Change> {
            let of_forge;
            (of_forge, *all) = std::mem::take(all)
                .into_iter()
                .partition(|c| c.forge.is_some());
            of_forge
        };
        let (gone, come) = (take(&mut self.removed), take(&mut self.added));
        self.forges = Some(crate::forges::together(&gone, &come));
    }
}

/// An entry of which something else takes a part or all: the ceiling, or the person's own removals.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Cut {
    #[serde(flatten)]
    pub line: Line,
    /// Nothing of the entry is left; otherwise some names under its wildcard are cut
    pub whole: bool,
    /// The entries that do it: the first ones, up to `MAX_CUT_BY`
    pub by: Vec<String>,
    pub by_count: usize,
}

pub const MAX_CUT_BY: usize = 20;

impl Project {
    /// Every entry once, in the order of the file.
    fn lines(&self) -> Result<Vec<(Line, Pattern)>, ConfigError> {
        let (base, diff) = (self.base()?, self.trusted.layer("trusted")?);
        let mut out: Vec<(Line, Pattern)> = Vec::new();
        let mut seen = HashSet::new();
        for (key, names, tcp) in [
            ("allow_domains", &base.add, &vec![]),
            ("allow_tcp", &AllowList::default(), &base.add_tcp),
            ("trusted.add", &diff.add, &diff.add_tcp),
            ("trusted.remove", &diff.remove, &diff.remove_tcp),
        ] {
            let names = names.patterns().iter().map(|p| (p.to_string(), p.clone()));
            let tcp = tcp
                .iter()
                .map(|(h, p)| (format!("{h}:{p}"), Pattern::Exact(h.clone())));
            for (entry, pattern) in names.chain(tcp) {
                let line = Line { key, entry };
                if seen.insert(line.clone()) {
                    out.push((line, pattern));
                }
            }
        }
        Ok(out)
    }

    /// Every entry for a host at a private address, which `lines` does not have: what it opens is
    /// a name and a range together.
    fn private_lines(&self) -> Result<Vec<(Line, PrivateHost)>, ConfigError> {
        let (base, diff) = (self.base()?, self.trusted.layer("trusted")?);
        let of = |key, all: Vec<PrivateHost>| {
            all.into_iter().map(move |e| {
                let entry = e.to_string();
                (Line { key, entry }, e)
            })
        };
        let base = of("allow_private", base.add_private);
        Ok(base.chain(of("trusted.add", diff.add_private)).collect())
    }
}

/// What passes under one set of rules and not under another.
#[derive(Default)]
struct Differs {
    names: Vec<String>,
    tcp: Vec<(String, u16)>,
    /// The same at private addresses
    private: Vec<(String, u16)>,
}

/// The changed lines, found by the name at the end of their entry.
struct ByBase<'a>(HashMap<&'a str, Vec<usize>>);

impl ByBase<'_> {
    fn of(lines: &[(Line, Pattern)]) -> ByBase<'_> {
        let mut m: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, (_, p)) in lines.iter().enumerate() {
            m.entry(p.base()).or_default().push(i);
        }
        ByBase(m)
    }

    /// Those whose pattern can match `name`.
    fn near<'b>(&'b self, name: &'b str) -> impl Iterator<Item = usize> + 'b {
        parents(name)
            .filter_map(|n| self.0.get(n))
            .flatten()
            .copied()
    }
}

/// `name` and every name it is under.
fn parents(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |n| n.split_once('.').map(|(_, up)| up))
}

/// `approved` is None before the first approval: nothing passes then. Both are taken as they
/// would be enforced, with the ceiling and the person's difference for `project`.
///
/// Whether an entry opens or closes is not read off its key: dropping one from `trusted.remove`
/// opens, and adding a name that a wildcard already covers does nothing. The rules before and
/// after are asked about a set of names that stands for all: for each name in any entry, that
/// name and one under it that no entry has. Any other name is judged like one of these.
pub fn changes(
    approved: Option<&Project>,
    requested: &Project,
    s: &Settings,
    project: &str,
) -> Result<Changes, ConfigError> {
    let old = approved.map_or(Ok(Vec::new()), Project::lines)?;
    let new = requested.lines()?;
    let only = |a: &[(Line, Pattern)], b: &[(Line, Pattern)]| -> Vec<(Line, Pattern)> {
        let b: HashSet<&Line> = b.iter().map(|(l, _)| l).collect();
        a.iter().filter(|(l, _)| !b.contains(l)).cloned().collect()
    };
    let (removed, added) = (only(&old, &new), only(&new, &old));

    let names = names_for_all(old.iter().chain(&new), s, project)?;

    let mut of_removed = vec![Effect::None; removed.len()];
    let mut of_added = vec![Effect::None; added.len()];
    // what opens a private address without being an entry for one: a removal that ends
    let mut opens_private = vec![false; removed.len()];
    let mut any = false;
    for trusted in [false, true] {
        let before = match approved {
            Some(p) => effective(p, s, project, trusted)?,
            None => RuleSet::default(),
        };
        let after = effective(requested, s, project, trusted)?;
        let gone = differs(&before, &after, &names);
        let come = differs(&after, &before, &names);
        any |= !come.names.is_empty() || !come.tcp.is_empty() || !come.private.is_empty();
        for (lines, effects, is_added) in [
            (&removed, &mut of_removed, false),
            (&added, &mut of_added, true),
        ] {
            let near = ByBase::of(lines);
            for (what, effect) in [(&gone, Effect::Closes), (&come, Effect::Opens)] {
                // the direction a line can work in: more allowed or less removed opens
                let works = |l: &Line| {
                    let allows = l.key != "trusted.remove";
                    (allows == is_added) == (effect == Effect::Opens)
                        && (trusted || !l.key.starts_with("trusted."))
                };
                let mut mark = |name: &str, port: Option<u16>, private: bool| {
                    for i in near.near(name) {
                        let Some((l, p)) = lines.get(i) else { continue };
                        let covers = match (l.port(), port) {
                            (Some(a), Some(b)) => a == b,
                            (Some(_), None) => false,
                            // a name removed is removed for every port; one added is not
                            // added for any
                            (None, Some(_)) => l.key == "trusted.remove",
                            (None, None) => true,
                        };
                        let covers = covers && (!private || l.key == "trusted.remove");
                        if covers && works(l) && p.matches(name) {
                            effects[i] = effect;
                            if private && effect == Effect::Opens {
                                opens_private[i] = true;
                            }
                        }
                    }
                };
                what.names.iter().for_each(|n| mark(n, None, false));
                let tcp = what.tcp.iter();
                tcp.for_each(|(n, p)| mark(n, Some(*p), false));
                let private = what.private.iter();
                private.for_each(|(n, p)| mark(n, Some(*p), true));
            }
        }
    }
    let with = |lines: Vec<(Line, Pattern)>, effects: Vec<Effect>| {
        lines
            .into_iter()
            .zip(effects)
            .map(|((line, _), effect)| Change {
                line,
                effect,
                weight: None,
                forge: None,
            })
            .collect()
    };
    let (mut removed, mut added): (Vec<Change>, Vec<Change>) =
        (with(removed, of_removed), with(added, of_added));
    for (c, _) in removed.iter_mut().zip(opens_private).filter(|(_, o)| *o) {
        c.weight = Some(Weight::Harm);
    }
    let zones = |p: &Project| -> Result<Zones, ConfigError> {
        Ok(Zones {
            relays: p.relays()?,
            sets: [
                both_or_none(p, s, project, false)?,
                both_or_none(p, s, project, true)?,
            ],
        })
    };
    let before = approved.map_or(Ok(Zones::default()), zones)?;
    let (gone, come) = crate::forges::changes(&before, &zones(requested)?);
    any |= gone.iter().chain(&come).any(|c| c.effect == Effect::Opens);
    removed.extend(gone);
    added.extend(come);
    let mut out = Changes {
        opens: any,
        removed,
        added,
        forges: None,
    };
    let (was, is) = (
        approved.is_some_and(|p| p.git_signing),
        requested.git_signing,
    );
    if was != is {
        let effect = match s.signing_key()? {
            None => Effect::None,
            Some(_) if is => Effect::Opens,
            Some(_) => Effect::Closes,
        };
        out.opens |= effect == Effect::Opens;
        let line = signing_line();
        let side = if is { &mut out.added } else { &mut out.removed };
        side.push(Change {
            line,
            effect,
            weight: None,
            forge: None,
        });
    }
    private_changes(approved, requested, s, project, &mut out)?;
    secret_changes(approved, requested, &mut out)?;
    model_changes(approved, requested, &mut out)?;
    Ok(out)
}

/// The entries for hosts at private addresses. One opens where a part of its range is not open yet
/// for its host at one of its ports; a wider range in place of a narrow one does.
fn private_changes(
    approved: Option<&Project>,
    requested: &Project,
    s: &Settings,
    project: &str,
    out: &mut Changes,
) -> Result<(), ConfigError> {
    let old = approved.map_or(Ok(Vec::new()), Project::private_lines)?;
    let new = requested.private_lines()?;
    let mut zones = Vec::new();
    for trusted in [false, true] {
        let before = match approved {
            Some(p) => effective(p, s, project, trusted)?,
            None => RuleSet::default(),
        };
        zones.push((trusted, before, effective(requested, s, project, trusted)?));
    }
    for (lines, others, is_added, side) in [
        (&old, &new, false, &mut out.removed),
        (&new, &old, true, &mut out.added),
    ] {
        for (line, e) in lines {
            if others.iter().any(|(l, _)| l == line) {
                continue;
            }
            let of_zone = |t: &bool| *t || line.key == "allow_private";
            let works = zones.iter().filter(|(t, ..)| of_zone(t)).any(|(_, b, a)| {
                let (with, without) = if is_added { (a, b) } else { (b, a) };
                let is_open = |set: &RuleSet, p: &u16| set.opens_range(e.host(), *p, e.range());
                let mut ports = e.ports().iter();
                ports.any(|p| is_open(with, p) && !is_open(without, p))
            });
            let effect = match (works, is_added) {
                (false, _) => Effect::None,
                (true, true) => Effect::Opens,
                (true, false) => Effect::Closes,
            };
            side.push(Change {
                line: line.clone(),
                effect,
                weight: (effect == Effect::Opens).then_some(Weight::Harm),
                forge: None,
            });
        }
    }
    Ok(())
}

/// A secret at another place opens, whatever was reachable there before: also where the ceiling
/// closes the host now, as that can change without another approval.
fn secret_changes(
    approved: Option<&Project>,
    requested: &Project,
    out: &mut Changes,
) -> Result<(), ConfigError> {
    for trusted in [false, true] {
        let lines = |p: &Project| -> Result<Vec<String>, ConfigError> {
            let all = p.secrets(trusted)?;
            Ok(all.iter().map(|b| b.line(trusted)).collect())
        };
        let (old, new) = (approved.map_or(Ok(Vec::new()), lines)?, lines(requested)?);
        let change = |entry: &String, effect| Change {
            line: Line {
                key: "secrets",
                entry: entry.clone(),
            },
            effect,
            weight: None,
            forge: None,
        };
        let gone = old.iter().filter(|l| !new.contains(l));
        out.removed.extend(gone.map(|l| change(l, Effect::Closes)));
        let come = new.iter().filter(|l| !old.contains(l));
        let before = out.added.len();
        out.added.extend(come.map(|l| change(l, Effect::Opens)));
        out.opens |= out.added.len() > before;
    }
    Ok(())
}

/// The same for the credentials of model providers.
fn model_changes(
    approved: Option<&Project>,
    requested: &Project,
    out: &mut Changes,
) -> Result<(), ConfigError> {
    for trusted in [false, true] {
        let lines = |p: &Project| -> Result<Vec<String>, ConfigError> {
            let all = p.models(trusted)?;
            Ok(all.iter().map(|b| b.line(trusted)).collect())
        };
        let (old, new) = (approved.map_or(Ok(Vec::new()), lines)?, lines(requested)?);
        let change = |entry: &String, effect| Change {
            line: Line {
                key: "model_credentials",
                entry: entry.clone(),
            },
            effect,
            weight: None,
            forge: None,
        };
        let gone = old.iter().filter(|l| !new.contains(l));
        out.removed.extend(gone.map(|l| change(l, Effect::Closes)));
        let come = new.iter().filter(|l| !old.contains(l));
        let before = out.added.len();
        out.added.extend(come.map(|l| change(l, Effect::Opens)));
        out.opens |= out.added.len() > before;
    }
    Ok(())
}

fn signing_line() -> Line {
    Line {
        key: "git_signing",
        entry: "true".into(),
    }
}

/// Names that stand for all: see `changes`.
fn names_for_all<'a>(
    lines: impl Iterator<Item = &'a (Line, Pattern)>,
    s: &Settings,
    project: &str,
) -> Result<Vec<String>, ConfigError> {
    let (deny, own) = (s.deny()?, own_layer(s, project)?);
    let persons = [&deny, &own.add, &own.remove];
    let bases: HashSet<&str> = lines
        .map(|(_, p)| p)
        .chain(persons.into_iter().flat_map(AllowList::patterns))
        .map(Pattern::base)
        .collect();
    // no name in an entry has a `?`
    Ok(bases
        .iter()
        .flat_map(|b| [b.to_string(), format!("?.{b}")])
        .collect())
}

fn own_layer(s: &Settings, project: &str) -> Result<Layer, ConfigError> {
    match s.projects.get(project) {
        Some(o) => o.trusted.layer("trusted"),
        None => Ok(Layer::default()),
    }
}

/// What passes in `a` and not in `b`.
fn differs(a: &RuleSet, b: &RuleSet, names: &[String]) -> Differs {
    let b_tcp: HashSet<_> = b.tcp().iter().collect();
    Differs {
        names: names
            .iter()
            .filter(|n| a.allows_public_name(n) && !b.allows_public_name(n))
            .cloned()
            .collect(),
        tcp: a
            .tcp()
            .iter()
            .filter(|e| !b_tcp.contains(e))
            .cloned()
            .collect(),
        private: a
            .private()
            .iter()
            .flat_map(|e| e.ports().iter().map(move |p| (e, *p)))
            .filter(|(e, p)| !b.opens_range(e.host(), *p, e.range()))
            .map(|(e, p)| (e.host().to_string(), p))
            .collect(),
    }
}

impl Line {
    /// Of a `host:port` entry.
    fn port(&self) -> Option<u16> {
        self.entry.split_once(':').and_then(|(_, p)| p.parse().ok())
    }
}

/// The other host of each forge that has one in `pattern`: both are closed when one is.
fn others<'a>(relays: &'a [Arc<Relay>], pattern: &'a Pattern) -> impl Iterator<Item = &'a str> {
    relays
        .iter()
        .flat_map(|f| [(&f.host, &f.api), (&f.api, &f.host)])
        .filter(|(this, _)| pattern.matches(this))
        .map(|(_, other)| &other[..])
}

/// The entries of `p` that open something the ceiling denies.
pub fn over_ceiling(p: &Project, s: &Settings) -> Result<Vec<Cut>, ConfigError> {
    let deny = s.deny()?;
    let mut out = Vec::new();
    let relays = p.relays()?;
    // under the ceiling alone: the person's settings for a project are not what this is about
    let mut ceiling = s.clone();
    ceiling.projects.clear();
    let zones = [false, true].map(|trusted| effective(p, &ceiling, "", trusted));
    let [sandbox, trusted] = zones;
    let zones = [(false, sandbox?), (true, trusted?)];
    for (line, pattern) in p.lines()? {
        if line.key == "trusted.remove" {
            continue;
        }
        let whole = deny.patterns().iter().find(|d| d.covers(&pattern));
        // whether it works, in each zone it is for: one in which the project has taken away the
        // other half itself is not closed for that
        let works = |set: &RuleSet| match (&pattern, line.port()) {
            (Pattern::Exact(h), Some(port)) => set.allows_public_tcp(h, port),
            (Pattern::Exact(h), None) => set.allows_public_name(h),
            _ => false,
        };
        let own: Vec<bool> = zones
            .iter()
            .filter(|(trusted, _)| *trusted || !line.key.starts_with("trusted."))
            .map(|(_, set)| works(set))
            .collect();
        let half: Vec<&Pattern> = others(&relays, &pattern)
            .filter(|_| whole.is_none() && own.contains(&false))
            .filter_map(|other| deny.patterns().iter().find(|d| d.matches(other)))
            .collect();
        let exact = matches!(pattern, Pattern::Exact(_));
        let all = whole.is_some() || (exact && !half.is_empty() && !own.contains(&true));
        let by: Vec<&Pattern> = match whole {
            Some(d) => vec![d],
            None => deny
                .patterns()
                .iter()
                .filter(|d| d.meets(&pattern) || half.contains(d))
                .collect(),
        };
        if !by.is_empty() {
            out.push(Cut {
                line,
                whole: all,
                by: by.iter().take(MAX_CUT_BY).map(|d| d.to_string()).collect(),
                by_count: by.len(),
            });
        }
    }
    for (line, e) in p.private_lines()? {
        let of_zone = |t: &bool| *t || line.key == "allow_private";
        let works = |set: &RuleSet| {
            let mut ports = e.ports().iter();
            ports.any(|p| set.opens_range(e.host(), *p, e.range()))
        };
        let exact = Pattern::Exact(e.host().into());
        let half: Vec<&str> = others(&relays, &exact).collect();
        let denies = |d: &&Pattern| d.matches(e.host()) || half.iter().any(|h| d.matches(h));
        let all = s.ceiling.deny_private.then(|| "deny_private".to_string());
        let by = deny.patterns().iter().filter(denies);
        let by: Vec<String> = all.into_iter().chain(by.map(|d| d.to_string())).collect();
        let mut own = zones.iter().filter(|(t, _)| of_zone(t));
        if !by.is_empty() {
            out.push(Cut {
                whole: !own.any(|(_, set)| works(set)),
                line,
                by_count: by.len(),
                by: by.into_iter().take(MAX_CUT_BY).collect(),
            });
        }
    }
    Ok(out)
}

/// The entries of `p` that do less than they say because of the person's settings: in the trusted
/// zone what those for `project` remove, and `git_signing` while they name no key. When the person
/// changes that they work, without another approval: who approves the entry approves that.
pub fn held_back(p: &Project, s: &Settings, project: &str) -> Result<Vec<Cut>, ConfigError> {
    let own = own_layer(s, project)?;
    let mut without = s.clone();
    if let Some(o) = without.projects.get_mut(project) {
        o.trusted.remove.clear();
    }
    let (lines, relays) = (p.lines()?, p.relays()?);
    let names = names_for_all(lines.iter(), s, project)?;
    let now = effective(p, s, project, true)?;
    let held = differs(&effective(p, &without, project, true)?, &now, &names);
    let diff = p.trusted.layer("trusted")?;

    let near = ByBase::of(&lines);
    let mut is_held = vec![false; lines.len()];
    let mut passes = vec![false; lines.len()];
    let mark = |name: &str, port: Option<u16>, what: &mut Vec<bool>| {
        // removed by the project itself: then what is below its difference is not what opens it
        let removed = diff.remove.allows_normalized(name)
            || port.is_some_and(|p| diff.remove_tcp.iter().any(|(h, q)| h == name && *q == p));
        for i in near.near(name) {
            let Some((l, pattern)) = lines.get(i) else {
                continue;
            };
            let works = l.key == "trusted.add" || (l.key != "trusted.remove" && !removed);
            if works && l.port() == port && pattern.matches(name) {
                what[i] = true;
            }
        }
    };
    held.names.iter().for_each(|n| mark(n, None, &mut is_held));
    held.tcp
        .iter()
        .for_each(|(n, p)| mark(n, Some(*p), &mut is_held));
    names
        .iter()
        .filter(|n| now.allows_public_name(n))
        .for_each(|n| mark(n, None, &mut passes));

    let mut out = Vec::new();
    for (((line, pattern), _), passes) in lines
        .into_iter()
        .zip(is_held)
        .zip(passes)
        .filter(|((_, held), _)| *held)
    {
        let names = own
            .remove
            .patterns()
            .iter()
            .filter(|r| r.meets(&pattern) || others(&relays, &pattern).any(|o| r.matches(o)));
        let tcp = own
            .remove_tcp
            .iter()
            .map(|(h, p)| format!("{h}:{p}"))
            .filter(|e| *e == line.entry);
        let by: Vec<String> = names.map(|r| r.to_string()).chain(tcp).collect();
        out.push(Cut {
            line,
            whole: !passes,
            by_count: by.len(),
            by: by.into_iter().take(MAX_CUT_BY).collect(),
        });
    }
    let before = effective(p, &without, project, true)?;
    for (line, e) in p.private_lines()? {
        let is_open = |set: &RuleSet, p: &u16| set.opens_range(e.host(), *p, e.range());
        let lost = |p: &&u16| is_open(&before, p) && !is_open(&now, p);
        if !e.ports().iter().any(|p| lost(&p)) {
            continue;
        }
        let exact = Pattern::Exact(e.host().into());
        let names = own
            .remove
            .patterns()
            .iter()
            .filter(|r| r.matches(e.host()) || others(&relays, &exact).any(|o| r.matches(o)));
        let tcp = own.remove_tcp.iter().filter(|(h, _)| h == e.host());
        let tcp = tcp.map(|(h, p)| format!("{h}:{p}"));
        let by: Vec<String> = names.map(|r| r.to_string()).chain(tcp).collect();
        out.push(Cut {
            line,
            whole: !e.ports().iter().any(|p| is_open(&now, p)),
            by_count: by.len(),
            by: by.into_iter().take(MAX_CUT_BY).collect(),
        });
    }
    if p.git_signing && s.signing_key()?.is_none() {
        out.push(Cut {
            line: signing_line(),
            whole: true,
            by: vec!["no git_signing.key in the settings".into()],
            by_count: 1,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn p(text: &str) -> Project {
        Project::read(text.as_bytes(), &[]).unwrap()
    }

    fn s(text: &str) -> Settings {
        Settings::read(text.as_bytes()).unwrap()
    }

    fn diff_with(old: &str, new: &str, settings: &str) -> (bool, Vec<String>) {
        let c = changes(Some(&p(old)), &p(new), &s(settings), "shop").unwrap();
        let line = |sign: &str, c: &Change| {
            format!("{sign}{} {} {:?}", c.line.key, c.line.entry, c.effect).to_lowercase()
        };
        let removed = c.removed.iter().map(|c| line("-", c));
        (
            c.opens,
            removed
                .chain(c.added.iter().map(|c| line("+", c)))
                .collect(),
        )
    }

    fn diff(old: &str, new: &str) -> (bool, Vec<String>) {
        diff_with(old, new, "{}")
    }

    fn is(got: (bool, Vec<String>), opens: bool, lines: &[&str]) {
        assert_eq!(got, (opens, lines.iter().map(|l| l.to_string()).collect()));
    }

    #[test]
    fn layout_order_case_and_repeats_are_no_change() {
        let a = "allow_domains: [pypi.org, .example.com]\nallow_tcp: ['git.example:22']\n\
                 trusted: {add: ['*.cloud.example', 'deploy.example:22'], remove: [pypi.org]}\n";
        let b = "# moved\nallow_tcp:\n- git.example:22\ntrusted: {remove: [PyPI.org.], \
                 add: ['deploy.example:22', '*.cloud.example']}\n\
                 allow_domains: [.example.com, pypi.org, pypi.org]\n";
        is(diff(a, b), false, &[]);
    }

    /// Each kind of entry, added and removed, in each section, where it changes something.
    #[test]
    fn every_kind_of_entry_opens_or_closes() {
        let base = "allow_domains: [.corp.example]\nallow_tcp: ['git.corp.example:22']\n";
        for (with, line, opens) in [
            (
                "allow_domains: [.corp.example, a.example]\nallow_tcp: ['git.corp.example:22']\n",
                "allow_domains a.example",
                true,
            ),
            (
                "allow_domains: [.corp.example, '*.b.example']\nallow_tcp: ['git.corp.example:22']\n",
                "allow_domains *.b.example",
                true,
            ),
            (
                "allow_domains: [.corp.example]\nallow_tcp: ['git.corp.example:22', 'h.example:22']\n",
                "allow_tcp h.example:22",
                true,
            ),
            // the name passes already, TCP to it does not
            (
                "allow_domains: [.corp.example]\nallow_tcp: ['git.corp.example:22', 'a.corp.example:22']\n",
                "allow_tcp a.corp.example:22",
                true,
            ),
            (
                &format!("{base}trusted: {{add: [a.example]}}"),
                "trusted.add a.example",
                true,
            ),
            (
                &format!("{base}trusted: {{add: [.b.example]}}"),
                "trusted.add .b.example",
                true,
            ),
            (
                &format!("{base}trusted: {{add: ['h.example:22']}}"),
                "trusted.add h.example:22",
                true,
            ),
            (
                &format!("{base}trusted: {{remove: [secret.corp.example]}}"),
                "trusted.remove secret.corp.example",
                false,
            ),
            (
                &format!("{base}trusted: {{remove: ['*.corp.example']}}"),
                "trusted.remove *.corp.example",
                false,
            ),
            (
                &format!("{base}trusted: {{remove: ['git.corp.example:22']}}"),
                "trusted.remove git.corp.example:22",
                false,
            ),
        ] {
            let word = |o: bool| if o { "opens" } else { "closes" };
            is(
                diff(base, with),
                opens,
                &[&format!("+{line} {}", word(opens))],
            );
            is(
                diff(with, base),
                !opens,
                &[&format!("-{line} {}", word(!opens))],
            );
        }
        // a bare name taken away for the trusted zone also takes TCP to it
        let tcp = "allow_tcp: ['git.example:22']\n";
        let less =
            "allow_tcp: ['git.example:22']\ntrusted: {remove: [.example.org, git.example]}\n";
        is(
            diff(tcp, less),
            false,
            &[
                "+trusted.remove .example.org none",
                "+trusted.remove git.example closes",
            ],
        );
        is(
            diff(less, tcp),
            true,
            &[
                "-trusted.remove .example.org none",
                "-trusted.remove git.example opens",
            ],
        );
    }

    #[test]
    fn an_entry_that_another_one_covers_does_nothing() {
        let wide = "allow_domains: [.corp.example]";
        let both = "allow_domains: [.corp.example, a.corp.example, '*.corp.example']";
        is(
            diff(wide, both),
            false,
            &[
                "+allow_domains a.corp.example none",
                "+allow_domains *.corp.example none",
            ],
        );
        // taking the narrow one away looks like less, and is not
        is(
            diff(both, wide),
            false,
            &[
                "-allow_domains a.corp.example none",
                "-allow_domains *.corp.example none",
            ],
        );
        // the wildcard goes, one name under it stays
        is(
            diff(
                "allow_domains: [.corp.example, a.corp.example]",
                "allow_domains: [a.corp.example]",
            ),
            false,
            &["-allow_domains .corp.example closes"],
        );
        // `.x` and `*.x` differ in x alone
        is(
            diff("allow_domains: ['*.corp.example']", wide),
            true,
            &[
                "-allow_domains *.corp.example none",
                "+allow_domains .corp.example opens",
            ],
        );
        is(
            diff(wide, "allow_domains: ['*.corp.example']"),
            false,
            &[
                "-allow_domains .corp.example closes",
                "+allow_domains *.corp.example none",
            ],
        );
        // nothing below allows it, so removing it is idle; so is allowing it for the trusted
        // zone when both have it
        is(
            diff(
                wide,
                &format!("{wide}\ntrusted: {{add: [x.corp.example], remove: [other.example]}}"),
            ),
            false,
            &[
                "+trusted.add x.corp.example none",
                "+trusted.remove other.example none",
            ],
        );
        // moved from both zones to one
        is(
            diff("allow_domains: [a.example]", "trusted: {add: [a.example]}"),
            false,
            &[
                "-allow_domains a.example closes",
                "+trusted.add a.example none",
            ],
        );
        // a removal swapped for a narrower one
        is(
            diff(
                &format!("{wide}\ntrusted: {{remove: ['*.corp.example']}}"),
                &format!("{wide}\ntrusted: {{remove: [a.corp.example]}}"),
            ),
            true,
            &[
                "-trusted.remove *.corp.example opens",
                "+trusted.remove a.corp.example none",
            ],
        );
    }

    #[test]
    fn the_ceiling_and_the_persons_settings_count() {
        let own = "ceiling: {deny_domains: [.bad.example]}\n\
                   projects: {shop: {trusted: {add: [a.example], remove: [b.example]}}}";
        let new = "allow_domains: [x.bad.example, .example]".replace(".example]", "c.example]");
        is(
            diff_with("{}", &new, own),
            true,
            &[
                "+allow_domains x.bad.example none",
                "+allow_domains c.example opens",
            ],
        );
        // cut in part
        is(
            diff_with(
                "{}",
                "allow_domains: ['*.top.example']",
                "ceiling: {deny_domains: [a.top.example]}",
            ),
            true,
            &["+allow_domains *.top.example opens"],
        );
        is(
            diff_with("{}", "trusted: {add: [a.example, b.example]}", own),
            false,
            &["+trusted.add a.example none", "+trusted.add b.example none"],
        );
        // in the other zone it still counts
        is(
            diff_with("{}", "allow_domains: [b.example]", own),
            true,
            &["+allow_domains b.example opens"],
        );
    }

    #[test]
    fn before_the_first_approval_all_that_passes_is_opened() {
        let c = changes(None, &p("allow_domains: [a.example]"), &s("{}"), "shop").unwrap();
        assert!(c.opens && c.removed.is_empty() && c.added[0].effect == Effect::Opens);
        let c = changes(None, &p("{}"), &s("{}"), "shop").unwrap();
        assert_eq!(c, Changes::default());
    }

    /// Against plain asking, over many pairs of small documents: `opens` is right, and what is
    /// opened is always under a line that says so.
    #[test]
    fn effects_agree_with_asking_about_every_name() {
        let entries = [
            "a.example.org",
            "b.a.example.org",
            ".example.org",
            "*.example.org",
            "*.a.example.org",
            ".a.example.org",
            "other.org",
        ];
        let tcp = ["a.example.org:22", "other.org:22"];
        let mut asked: Vec<String> = Vec::new();
        for e in entries {
            let b = e.trim_start_matches("*.").trim_start_matches('.');
            asked.extend([b.to_string(), format!("zz.{b}"), format!("y.zz.{b}")]);
        }
        let mut seed = 7u64;
        let mut coin = |n: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % n == 0
        };
        let mut doc = |with_schema: bool| {
            let mut pick = |from: &[&str], n: u64| -> Vec<String> {
                from.iter()
                    .filter(|_| coin(n))
                    .map(|e| format!("'{e}'"))
                    .collect()
            };
            let (d, t) = (pick(&entries, 3), pick(&tcp, 3));
            let mut add = pick(&entries, 5);
            add.extend(pick(&tcp, 4));
            let mut remove = pick(&entries, 4);
            remove.extend(pick(&tcp, 4));
            remove.retain(|e| !add.contains(e));
            let diff = format!(
                "trusted: {{add: [{}], remove: [{}]}}",
                add.join(","),
                remove.join(",")
            );
            if with_schema {
                format!(
                    "allow_domains: [{}]\nallow_tcp: [{}]\n{diff}\n",
                    d.join(","),
                    t.join(",")
                )
            } else {
                format!(
                    "ceiling: {{deny_domains: [{}]}}\nprojects: {{shop: {{{diff}}}}}\n",
                    d.first().cloned().unwrap_or_default()
                )
            }
        };
        let (mut n_open, mut n_not, mut n_held) = (0, 0, 0);
        for i in 0..3000 {
            let (old, new) = (p(&doc(true)), p(&doc(true)));
            let own = if i % 2 == 0 { s("{}") } else { s(&doc(false)) };
            let c = changes(Some(&old), &new, &own, "shop").unwrap();
            let mut opened = Vec::new();
            for z in [false, true] {
                let (b, a) = (
                    effective(&old, &own, "shop", z).unwrap(),
                    effective(&new, &own, "shop", z).unwrap(),
                );
                for n in &asked {
                    if a.allows_name(n) && !b.allows_name(n) {
                        opened.push((n.clone(), false));
                    }
                    if a.allows_tcp(n, 22) && !b.allows_tcp(n, 22) {
                        opened.push((n.clone(), true));
                    }
                }
            }
            assert_eq!(c.opens, !opened.is_empty(), "{old:?}\n{new:?}\n{own:?}");
            for (n, is_tcp) in &opened {
                let told = c.removed.iter().chain(&c.added).any(|c| {
                    let host = c.line.entry.strip_suffix(":22");
                    c.effect == Effect::Opens
                        && match host {
                            Some(h) => *is_tcp && h == n,
                            None => {
                                (!is_tcp || c.line.key == "trusted.remove")
                                    && Pattern::parse(&c.line.entry).unwrap().matches(n)
                            }
                        }
                });
                assert!(told, "{n} {is_tcp}: {c:?}");
            }
            // what would pass if the person dropped the removals is under a line that says so
            let mut dropped = own.clone();
            for o in dropped.projects.values_mut() {
                o.trusted.remove.clear();
            }
            let held = held_back(&new, &own, "shop").unwrap();
            let now = effective(&new, &own, "shop", true).unwrap();
            let then = effective(&new, &dropped, "shop", true).unwrap();
            let mut waits = false;
            for n in &asked {
                for (is_tcp, waiting) in [
                    (false, then.allows_name(n) && !now.allows_name(n)),
                    (true, then.allows_tcp(n, 22) && !now.allows_tcp(n, 22)),
                ] {
                    let told = held.iter().any(|c| match c.line.entry.strip_suffix(":22") {
                        Some(h) => is_tcp && h == n,
                        None => !is_tcp && Pattern::parse(&c.line.entry).unwrap().matches(n),
                    });
                    waits |= waiting;
                    n_held += usize::from(waiting);
                    assert!(told || !waiting, "{n} {is_tcp}: {held:?}");
                }
            }
            assert_eq!(!held.is_empty(), waits, "{new:?}\n{own:?}\n{held:?}");
            assert!(held.iter().all(|c| c.by_count > 0), "{held:?}");
            if opened.is_empty() {
                n_not += 1
            } else {
                n_open += 1
            }
        }
        assert!(
            n_open > 100 && n_not > 100 && n_held > 100,
            "{n_open} {n_not} {n_held}"
        );
    }

    #[test]
    fn the_largest_documents_are_compared_quickly() {
        let doc = |k: usize| {
            let l: Vec<String> = (0..2000).map(|i| format!(".h{i}.n{k}.example")).collect();
            format!("allow_domains: [{}]", l.join(","))
        };
        let deny = doc(0).replace("allow_domains: ", "ceiling: {deny_domains: ") + "}";
        let t0 = std::time::Instant::now();
        let c = changes(Some(&p(&doc(1))), &p(&doc(2)), &s(&deny), "shop").unwrap();
        over_ceiling(&p(&doc(2)), &s(&deny)).unwrap();
        let own = doc(2).replace("allow_domains: ", "projects: {shop: {trusted: {remove: ") + "}}}";
        let h = held_back(&p(&doc(2)), &s(&own), "shop").unwrap();
        assert!(h.len() == 2000 && h.iter().all(|c| c.whole));
        assert!(c.opens && c.added.iter().all(|c| c.effect == Effect::Opens));
        assert!(t0.elapsed().as_secs() < 5, "{:?}", t0.elapsed());
    }

    #[test]
    fn the_ceiling_cuts_whole_entries_and_parts_of_wildcards() {
        let s =
            Settings::read(b"ceiling: {deny_domains: [gist.example.com, .bad.example]}").unwrap();
        let r = p(
            "allow_domains: [.example.com, gist.example.com, x.bad.example, ok.example]\n\
                   allow_tcp: ['gist.example.com:22']\n\
                   trusted: {add: ['*.bad.example'], remove: [y.bad.example]}",
        );
        let got: Vec<_> = over_ceiling(&r, &s)
            .unwrap()
            .into_iter()
            .map(|c| {
                (
                    format!("{} {}", c.line.key, c.line.entry),
                    c.whole,
                    c.by.join(","),
                )
            })
            .collect();
        let want = [
            ("allow_domains .example.com", false, "gist.example.com"),
            ("allow_domains gist.example.com", true, "gist.example.com"),
            ("allow_domains x.bad.example", true, ".bad.example"),
            ("allow_tcp gist.example.com:22", true, "gist.example.com"),
            ("trusted.add *.bad.example", true, ".bad.example"),
        ];
        assert_eq!(got, want.map(|(a, b, c)| (a.to_string(), b, c.to_string())));
        let deny: Vec<String> = (0..100).map(|i| format!("h{i}.example.com")).collect();
        let s = format!("ceiling: {{deny_domains: [{}]}}", deny.join(", "));
        let c = over_ceiling(
            &p("allow_domains: [.example.com]"),
            &Settings::read(s.as_bytes()).unwrap(),
        );
        let c = c.unwrap().remove(0);
        assert_eq!((c.by.len(), c.by_count, c.whole), (MAX_CUT_BY, 100, false));
    }

    fn held(project: &str, settings: &str) -> Vec<String> {
        held_back(&p(project), &s(settings), "shop")
            .unwrap()
            .into_iter()
            .map(|c| {
                let part = if c.whole { "whole" } else { "part" };
                assert_eq!(c.by_count, c.by.len());
                format!("{} {} {part} {}", c.line.key, c.line.entry, c.by.join(","))
            })
            .collect()
    }

    #[test]
    fn what_the_persons_own_removals_hold_back_is_said() {
        let own = |diff: &str| format!("projects: {{shop: {{trusted: {{{diff}}}}}}}");
        let none: [&str; 0] = [];
        let add = "trusted: {add: [a.example, .b.example, 'git.example:22', 'c.example:22']}";
        assert_eq!(held(add, "{}"), none);
        assert_eq!(held(add, &own("remove: [other.example]")), none);
        assert_eq!(
            held(add, &own("remove: [a.example]").replace("shop", "blog")),
            none
        );
        assert_eq!(
            held(
                add,
                &own("remove: [a.example, x.b.example, 'git.example:22', c.example]")
            ),
            [
                "trusted.add a.example whole a.example",
                "trusted.add .b.example part x.b.example",
                "trusted.add git.example:22 whole git.example:22",
                "trusted.add c.example:22 whole c.example",
            ]
        );
        // entries for both zones are held back in one of them
        assert_eq!(
            held(
                "allow_domains: [a.example]\nallow_tcp: ['a.example:22']",
                &own("remove: ['*.example.org', a.example]")
            ),
            [
                "allow_domains a.example whole a.example",
                "allow_tcp a.example:22 whole a.example"
            ]
        );
        // dropping the removal opens nothing: the ceiling has it, the project removes it, or the
        // person adds it again
        let ceiling = "ceiling: {deny_domains: [a.example]}\n".to_string();
        let gone = own("remove: [a.example]");
        assert_eq!(
            held("trusted: {add: [a.example]}", &(ceiling + &gone)),
            none
        );
        assert_eq!(
            held(
                "allow_domains: [a.example]\ntrusted: {remove: [a.example]}",
                &gone
            ),
            none
        );
        assert_eq!(
            held(
                "trusted: {add: [x.b.example]}",
                &own("remove: ['*.b.example'], add: [x.b.example]")
            ),
            none
        );
        // the project removes the wide entry and adds the narrow one: only that one waits
        assert_eq!(
            held(
                "allow_domains: [.b.example]\ntrusted: {remove: [.b.example], add: [x.b.example]}",
                &own("remove: [x.b.example]")
            ),
            ["trusted.add x.b.example whole x.b.example"]
        );
        let many: Vec<String> = (0..100).map(|i| format!("h{i}.b.example")).collect();
        let c = held_back(
            &p(add),
            &s(&own(&format!("remove: [{}]", many.join(", ")))),
            "shop",
        )
        .unwrap()
        .remove(0);
        assert_eq!((c.by.len(), c.by_count, c.whole), (MAX_CUT_BY, 100, false));
    }

    #[test]
    fn others_keys_come_with_a_form_to_show_also_when_the_document_is_refused() {
        let t = "ports: {a: 1}\nallow_domains: 7\n\"\\u202Enope\": 1\nsecrets: {}\n";
        let r = Request::read(t.as_bytes(), &["ports".into()]);
        assert!(r.project.is_err());
        let k = |key: &str, shown: &str, callers| OtherKey {
            key: key.into(),
            shown: shown.into(),
            callers,
        };
        assert_eq!(
            r.others_keys.unwrap(),
            [
                k("ports", "ports", true),
                k("\u{202e}nope", "\\u{202e}nope", false)
            ]
        );
        assert_eq!(Request::read(b"{}", &[]).others_keys, Some(vec![]));
        assert_eq!(Request::read(b"a: [", &[]).others_keys, None);
    }

    #[test]
    fn git_signing_is_shown_and_opens_only_with_a_key() {
        let on = "git_signing: true";
        let key = "git_signing: { key: \"SHA256:eomEJOdcUphRs8qyRec1VM8LWI4HNJSgtt4BzZOoi1k\" }";
        let line = |sign: &str, effect: &str| vec![format!("{sign}git_signing true {effect}")];
        assert_eq!(diff_with("{}", on, key), (true, line("+", "opens")));
        assert_eq!(diff_with("{}", on, "{}"), (false, line("+", "none")));
        assert_eq!(diff_with(on, "{}", key), (false, line("-", "closes")));
        assert_eq!(diff_with(on, on, key), (false, vec![]));
        assert_eq!(diff_with("{}", "git_signing: false", key), (false, vec![]));
        let first = changes(None, &p(on), &s(key), "shop").unwrap();
        assert!(first.opens && first.added.len() == 1);

        let held = held_back(&p(on), &s("{}"), "shop").unwrap();
        assert_eq!(
            (held.len(), held[0].line.key, held[0].whole),
            (1, "git_signing", true)
        );
        assert!(held_back(&p(on), &s(key), "shop").unwrap().is_empty());
        assert!(held_back(&p("{}"), &s("{}"), "shop").unwrap().is_empty());
    }

    #[test]
    fn a_change_of_a_forge_is_shown_and_opens() {
        let doc = |repo: &str| {
            let y = format!(
                "allow_domains: [github.com, api.github.com]\nforges: [{{host: github.com, repos: [{repo}]}}]\n"
            );
            Project::read(y.as_bytes(), &[]).unwrap()
        };
        let none = Settings::read(b"{}").unwrap();
        let (old, new) = (
            doc("{name: org/app}"),
            doc("{name: org/app, permissions: {allow: [pr:read]}}"),
        );
        let c = changes(Some(&old), &new, &none, "shop").unwrap();
        let line = |c: &Change| (c.line.key, c.line.entry.clone(), c.effect);
        assert!(c.opens && c.removed.is_empty());
        let want = (
            "forges",
            "github.com org/app pr:read".to_string(),
            Effect::Opens,
        );
        assert_eq!(c.added.iter().map(line).collect::<Vec<_>>(), [want]);
        let c = changes(Some(&new), &old, &none, "shop").unwrap();
        assert!(!c.opens && c.added.is_empty() && c.removed[0].effect == Effect::Closes);
        // before the first approval every line is new
        let c = changes(None, &new, &none, "shop").unwrap();
        let of_forges = c.added.iter().filter(|c| c.line.key == "forges").count();
        assert_eq!(of_forges, 4, "{:?}", c.added);

        // the forge goes and its hosts stay: then nobody judges them
        let hosts = "allow_domains: [github.com, api.github.com]\n";
        let read = |y: &str| Project::read(y.as_bytes(), &[]).unwrap();
        let c = changes(Some(&new), &read(hosts), &none, "shop").unwrap();
        assert!(c.opens, "{:?}", c.removed);
        let c = changes(Some(&new), &read("{}"), &none, "shop").unwrap();
        assert!(!c.opens, "{:?}", c.removed);

        // half of a forge is closed whole, and the way back opens
        let less = read(&format!(
            "{hosts}forges: [{{host: github.com}}]\ntrusted: {{remove: [api.github.com]}}\n"
        ));
        let whole = read(&format!("{hosts}forges: [{{host: github.com}}]\n"));
        assert!(!changes(Some(&whole), &less, &none, "shop").unwrap().opens);
        assert!(changes(Some(&less), &whole, &none, "shop").unwrap().opens);
        // and without the forge the other half would pass
        let bare = read(&format!("{hosts}trusted: {{remove: [api.github.com]}}\n"));
        assert!(changes(Some(&less), &bare, &none, "shop").unwrap().opens);
        let cut = Settings::read(b"ceiling: {deny_domains: [api.github.com]}").unwrap();
        let cut = over_ceiling(&whole, &cut).unwrap();
        let cut: Vec<_> = cut
            .iter()
            .map(|c| (&c.line.entry[..], &c.by[0][..]))
            .collect();
        assert_eq!(
            cut,
            [
                ("github.com", "api.github.com"),
                ("api.github.com", "api.github.com")
            ]
        );
    }

    #[test]
    fn what_reaches_a_forge_past_the_judge_is_shown() {
        let doc = |allow: &str, rest: &str| {
            format!(
                "allow_domains: [github.com, api.github.com{allow}]\nforges: [{{host: github.com}}]\n{rest}"
            )
        };
        let plain = doc("", "");
        let ssh = "forges github.com ssh at port 22 of github.com: allowed, and nobody judges it";
        let tcp = "allow_tcp: ['github.com:22']\n";
        for (rest, entry) in [
            (tcp, "allow_tcp github.com:22"),
            (
                "trusted: {add: ['github.com:22']}\n",
                "trusted.add github.com:22",
            ),
        ] {
            let with = doc("", rest);
            let (a, b) = (format!("+{entry} opens"), format!("+{ssh} opens"));
            is(diff(&plain, &with), true, &[&a, &b]);
            let (a, b) = (format!("-{entry} closes"), format!("-{ssh} closes"));
            is(diff(&with, &plain), false, &[&a, &b]);
        }
        // it was there before the forge, and stays when the forge goes
        let bare = format!("allow_domains: [github.com, api.github.com]\n{tcp}");
        let line = |sign: &str| format!("{sign}{ssh} none");
        assert!(diff(&bare, &doc("", tcp)).1.contains(&line("+")));
        assert!(diff(&doc("", tcp), &bare).1.contains(&line("-")));
        // the ceiling has it
        let deny = "ceiling: {deny_domains: [api.github.com]}";
        let c = diff_with(&plain, &doc("", tcp), deny);
        is(c, false, &["+allow_tcp github.com:22 none"]);
        // names below, by a wildcard
        let below = |h: &str| {
            format!("+forges github.com names below {h}: allowed, and nobody judges it opens")
        };
        let (all, api) = (below("github.com"), below("api.github.com"));
        let c = diff(&plain, &doc(", .github.com", ""));
        is(c, true, &["+allow_domains .github.com opens", &api, &all]);
    }

    /// Entry, whether nothing is left of it, and what does it
    fn cut(all: Vec<Cut>) -> Vec<(String, bool, String)> {
        let one = |c: Cut| {
            assert_eq!(c.by.len(), c.by_count);
            (c.line.entry, c.whole, c.by.join(" "))
        };
        all.into_iter().map(one).collect()
    }

    #[test]
    fn a_forge_closed_for_one_host_says_so() {
        let hosts = "allow_domains: [github.com, api.github.com, .hub.example]\nallow_tcp: ['github.com:22']\n";
        let forge = "forges: [{host: github.com, repos: [{name: o/r}]}, {host: git.hub.example, api: api.hub.example}]\n";
        let whole = format!("{hosts}{forge}");
        let want = |by: &str| {
            let one = |e: &str| (e.to_string(), true, by.to_string());
            ["github.com", "api.github.com", "github.com:22"]
                .map(one)
                .to_vec()
        };
        let deny = "ceiling: {deny_domains: [api.github.com]}";
        assert_eq!(
            cut(over_ceiling(&p(&whole), &s(deny)).unwrap()),
            want("api.github.com")
        );
        let own = "projects: {shop: {trusted: {remove: [api.github.com]}}}";
        assert_eq!(
            cut(held_back(&p(&whole), &s(own), "shop").unwrap()),
            want("api.github.com")
        );
        // of a wildcard something is left
        let deny = "ceiling: {deny_domains: [api.hub.example]}";
        let c = cut(over_ceiling(&p(&whole), &s(deny)).unwrap());
        assert_eq!(
            c,
            [(".hub.example".into(), false, "api.hub.example".into())]
        );

        // the project itself cuts it, in the trusted zone
        let less = format!("{whole}trusted: {{remove: [api.github.com]}}\n");
        let shut = "forges github.com closed in the trusted zone, all of it: api.github.com is not allowed there";
        let (a, b) = (format!("+{shut} closes"), format!("-{shut} opens"));
        is(
            diff(&whole, &less),
            false,
            &["+trusted.remove api.github.com closes", &a],
        );
        is(
            diff(&less, &whole),
            true,
            &["-trusted.remove api.github.com opens", &b],
        );

        // in the trusted zone the project has taken away the rest itself, and SSH stays
        let ssh = "trusted: {remove: [github.com], add: ['github.com:22']}\n";
        let one = "allow_domains: [github.com, api.github.com]\nforges: [{host: github.com}]\n";
        let deny = "ceiling: {deny_domains: [api.github.com]}";
        let c = cut(over_ceiling(&p(&format!("{one}{ssh}")), &s(deny)).unwrap());
        assert_eq!(c, want("api.github.com")[..2]);
        let c = cut(over_ceiling(
            &p(&format!("{one}allow_tcp: ['github.com:22']\n{ssh}")),
            &s(deny),
        )
        .unwrap());
        assert_eq!(
            c[2],
            ("github.com:22".into(), false, "api.github.com".into())
        );
        // the forge goes, and with it what kept port 22 closed
        let tcp = "allow_tcp: ['github.com:22']\n";
        let (opens, lines) = diff_with(&format!("{one}{tcp}"), tcp, deny);
        for zone in ["sandbox", "trusted"] {
            let line = format!(
                "-forges github.com closed in the {zone} zone, all of it: api.github.com is not allowed there opens"
            );
            assert!(opens && lines.contains(&line), "{lines:?}");
        }

        // a new forge that the ceiling closes opens nothing
        let deny = "ceiling: {deny_domains: [api.github.com]}";
        let new = "allow_domains: [github.com, api.github.com]\nforges: [{host: github.com, log_hosts: [.x.example], repos: [{name: o/r}]}]\n";
        let c = diff_with("{}", new, deny);
        assert!(!c.0 && c.1.iter().all(|l| !l.ends_with(" opens")), "{c:?}");
        let c = diff_with(new, "{}", deny);
        assert!(!c.0 && c.1.iter().all(|l| l.ends_with(" none")), "{c:?}");
        // open in one zone only it is open
        let sandbox = format!("{new}trusted: {{remove: [api.github.com]}}\n");
        let opens = diff("{}", &sandbox).1;
        assert!(
            opens.contains(&"+forges github.com o/r git-fetch opens".into()),
            "{opens:?}"
        );
    }

    /// The forge goes, and its host stays for the trusted zone alone.
    #[test]
    fn a_host_left_open_for_the_trusted_zone_opens() {
        let forge = "allow_domains: [github.com, api.github.com]\nforges: [{host: github.com}]\n";
        let (opens, lines) = diff(forge, "trusted: {add: [github.com]}\n");
        assert!(opens, "{lines:?}");
        let line = "-forges github.com judged by these rules opens".to_string();
        assert!(lines.contains(&line), "{lines:?}");
    }

    const GIT: &str = "allow_private: [{ host: git.example, range: 10.20.0.0/16 }]\n";

    fn weights(old: &str, new: &str) -> Vec<(String, bool)> {
        let c = changes(Some(&p(old)), &p(new), &s("{}"), "shop").unwrap();
        let all = c.removed.iter().chain(&c.added);
        all.map(|c| (c.line.key.to_string(), c.weight == Some(Weight::Harm)))
            .collect()
    }

    #[test]
    fn a_private_host_opens_and_can_do_harm() {
        let line = "allow_private git.example in 10.20.0.0/16";
        is(diff("{}", GIT), true, &[&format!("+{line} opens")]);
        is(diff(GIT, "{}"), false, &[&format!("-{line} closes")]);
        assert_eq!(weights("{}", GIT), [("allow_private".into(), true)]);
        assert_eq!(weights(GIT, "{}"), [("allow_private".into(), false)]);
        let first = changes(None, &p(GIT), &s("{}"), "shop").unwrap();
        let first = serde_json::to_value(&first).unwrap();
        assert_eq!(
            first["added"][0],
            serde_json::json!({"key": "allow_private", "entry": "git.example in 10.20.0.0/16",
                "effect": "opens", "weight": "harm"})
        );
        // no other line has the word
        let plain = changes(None, &p("allow_domains: [a.example]"), &s("{}"), "shop").unwrap();
        let plain = serde_json::to_value(&plain).unwrap();
        assert!(plain["added"][0].get("weight").is_none());

        // for the trusted zone alone
        let trusted = "trusted: { add: [{ host: git.example, range: 10.20.0.0/16 }] }";
        let line = "trusted.add git.example in 10.20.0.0/16";
        is(diff("{}", trusted), true, &[&format!("+{line} opens")]);
        // what both zones have already
        let both = format!("{GIT}{trusted}");
        is(diff(GIT, &both), false, &[&format!("+{line} none")]);
    }

    #[test]
    fn a_wider_range_or_another_port_opens_and_a_narrower_one_does_not() {
        let with = |rest: &str| format!("allow_private: [{{ host: git.example, range: {rest} }}]");
        let (wide, narrow) = (with("10.20.0.0/16"), with("10.20.3.0/24"));
        is(
            diff(&narrow, &wide),
            true,
            &[
                "-allow_private git.example in 10.20.3.0/24 none",
                "+allow_private git.example in 10.20.0.0/16 opens",
            ],
        );
        is(
            diff(&wide, &narrow),
            false,
            &[
                "-allow_private git.example in 10.20.0.0/16 closes",
                "+allow_private git.example in 10.20.3.0/24 none",
            ],
        );
        let ssh = with("10.20.0.0/16, ports: [22, 80, 443]");
        let (opens, lines) = diff(&wide, &ssh);
        assert!(
            opens && lines[1].ends_with("on ports 22, 80, 443 opens"),
            "{lines:?}"
        );
        // the order of the ports is no change
        is(
            diff(&ssh, &with("10.20.0.0/16, ports: [443, 22, 80]")),
            false,
            &[],
        );
        // a name in allow_domains says nothing about the private address, and the other way round
        let named = format!("allow_domains: [git.example]\n{GIT}");
        is(
            diff("allow_domains: [git.example]", &named),
            true,
            &["+allow_private git.example in 10.20.0.0/16 opens"],
        );
        is(
            diff(GIT, &named),
            true,
            &["+allow_domains git.example opens"],
        );
    }

    #[test]
    fn a_removal_that_ends_opens_a_private_host_again() {
        for (remove, port) in [
            ("git.example", ""),
            (".git.example", ""),
            ("'git.example:22'", ", ports: [22]"),
        ] {
            let git = GIT.replace("/16", &format!("/16{port}"));
            let less = format!("{git}trusted: {{ remove: [{remove}] }}");
            let line = format!("trusted.remove {}", remove.trim_matches('\''));
            is(diff(&git, &less), false, &[&format!("+{line} closes")]);
            is(diff(&less, &git), true, &[&format!("-{line} opens")]);
            assert_eq!(weights(&less, &git), [("trusted.remove".into(), true)]);
        }
    }

    #[test]
    fn a_private_host_under_the_ceiling_and_the_persons_settings() {
        let config =
            format!("{GIT}trusted: {{ add: [{{ host: db.example, range: 10.9.0.0/16 }}] }}");
        let cut = |settings: &str| -> Vec<String> {
            let c = over_ceiling(&p(&config), &s(settings)).unwrap();
            c.iter()
                .map(|c| format!("{} {} {}", c.line.entry, c.whole, c.by.join(",")))
                .collect()
        };
        let (git, db) = ("git.example in 10.20.0.0/16", "db.example in 10.9.0.0/16");
        assert!(cut("{}").is_empty());
        assert_eq!(
            cut("ceiling: { deny_private: true }"),
            [
                format!("{git} true deny_private"),
                format!("{db} true deny_private")
            ]
        );
        assert_eq!(
            cut("ceiling: { deny_domains: [db.example] }"),
            [format!("{db} true db.example")]
        );
        let c = diff_with("{}", &config, "ceiling: { deny_private: true }");
        is(
            c,
            false,
            &[
                &format!("+allow_private {git} none"),
                &format!("+trusted.add {db} none"),
            ],
        );
        let own = "projects: { shop: { trusted: { remove: [git.example] } } }";
        let held = held_back(&p(&config), &s(own), "shop").unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!((held[0].line.entry.as_str(), held[0].whole), (git, true));
        assert_eq!(held[0].by, ["git.example"]);
    }
}
