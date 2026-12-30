//! The command line: words, then options with their values.

use serde_json::Value;

use crate::api::{Fail, USAGE, fail};

#[derive(Debug, Default, Clone)]
pub struct Args(Vec<(String, Option<String>)>);

impl Args {
    /// The words, and the options. The options of every command (`--repo`, `-v`,
    /// `--show-unavailable`) may also come before the words.
    pub fn read(argv: &[String]) -> Result<(Vec<String>, Args), Fail> {
        let (mut words, mut args) = (Vec::new(), Vec::new());
        let mut it = argv.iter().peekable();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-v" | "-vv" | "--verbose" => continue,
                "-h" | "--help" | "--show-unavailable" => {
                    let name = if a.starts_with("--s") {
                        "show-unavailable"
                    } else {
                        "help"
                    };
                    args.push((name.into(), None));
                    continue;
                }
                _ => {}
            }
            let Some(f) = a.strip_prefix("--") else {
                let late = args.iter().any(|(n, _): &(String, _)| {
                    !["repo", "help", "show-unavailable"].contains(&n.as_str())
                });
                if late || a.starts_with('-') {
                    return fail(USAGE, format!("unexpected argument {a:?}"));
                }
                words.push(a.clone());
                continue;
            };
            let (name, value) = match f.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (f, it.next_if(|v| !v.starts_with("--")).cloned()),
            };
            args.push((name.to_string(), value));
        }
        Ok((words, Args(args)))
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(n, _)| n == name)
    }

    /// Every value of a repeated option, in order.
    pub fn all(&mut self, name: &str) -> Result<Vec<String>, Fail> {
        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.0)
            .into_iter()
            .partition(|(n, _)| n == name);
        self.0 = rest;
        let missing = || Fail {
            code: USAGE,
            why: format!(
                "--{name} needs a value (one that starts with - is written --{name}=\"…\")"
            ),
            ..Fail::default()
        };
        mine.into_iter()
            .map(|(_, v)| v.ok_or_else(missing))
            .collect()
    }

    /// An empty one is a variable that was not set. It is refused: to take the default, to drop a
    /// filter or to write nothing would be what nobody asked for.
    pub fn text(&mut self, name: &str) -> Result<Option<String>, Fail> {
        match self.loose(name)? {
            Some(t) if t.trim().is_empty() => fail(
                USAGE,
                format!("--{name} is empty: give it a value or leave it out"),
            ),
            t => Ok(t),
        }
    }

    /// Where an empty one and none at all are the same.
    pub fn loose(&mut self, name: &str) -> Result<Option<String>, Fail> {
        let mut all = self.all(name)?;
        if all.len() > 1 {
            return fail(USAGE, format!("--{name} is given twice"));
        }
        Ok(all.pop())
    }

    /// `a, b`.
    pub fn list(&mut self, name: &str) -> Result<Vec<String>, Fail> {
        self.text(name)?
            .map_or(Ok(Vec::new()), |t| commas(name, &t))
    }

    pub fn number(&mut self, name: &str) -> Result<Option<u64>, Fail> {
        let n = self.text(name)?.map(|t| number(name, &t)).transpose()?;
        let of_a_thing = name == "number" || name.ends_with("-id");
        if of_a_thing && n == Some(0) {
            return fail(USAGE, format!("--{name}: there is no 0"));
        }
        Ok(n)
    }

    /// `--json`, and `--json=false`.
    pub fn flag(&mut self, name: &str) -> Result<bool, Fail> {
        for (n, v) in &mut self.0 {
            if n == name {
                v.get_or_insert_with(|| "true".into());
            }
        }
        Ok(self.text(name)?.map(|t| truth(name, &t)).transpose()? == Some(true))
    }

    pub fn set(&mut self, name: &str, value: String) {
        self.0.push((name.into(), Some(value)));
    }

    /// What nobody took is a mistake, and nothing is sent then.
    pub fn end(&self) -> Result<(), Fail> {
        match self.0.first() {
            None => Ok(()),
            Some((n, _)) => fail(USAGE, format!("unexpected argument \"--{n}\"")),
        }
    }
}

pub fn number(name: &str, t: &str) -> Result<u64, Fail> {
    let n = t.strip_prefix('#').unwrap_or(t).parse().ok();
    n.map_or_else(
        || fail(USAGE, format!("--{name} is a number, not {t:?}")),
        Ok,
    )
}

fn truth(name: &str, t: &str) -> Result<bool, Fail> {
    match t {
        "true" => Ok(true),
        "false" => Ok(false),
        t => fail(USAGE, format!("--{name} is true or false, not {t:?}")),
    }
}

/// `a, b` as a list. An empty part is a variable that was not set: the rest alone is not what was meant.
pub fn commas(name: &str, s: &str) -> Result<Vec<String>, Fail> {
    let all: Vec<String> = s.split(',').map(|p| p.trim().into()).collect();
    if all.iter().any(String::is_empty) {
        return fail(USAGE, format!("--{name} {s:?}: a part of it is empty"));
    }
    Ok(all)
}

/// `key=value`, as a pair.
pub fn pair(name: &str, t: &str) -> Result<(String, Value), Fail> {
    match t.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.into(), v.into())),
        _ => fail(USAGE, format!("--{name}: expected key=value, got {t:?}")),
    }
}
