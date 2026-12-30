//! Which handler judges the requests to a name: what `domain_handlers` in the rules says.

use std::fmt;

/// TLS to a name with a handler is terminated and each request is judged; TLS to every other
/// name passes as it came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerKind {
    /// GET, HEAD and OPTIONS, and what `git fetch` and `git clone` send
    ReadOnly,
    /// Every request
    Forward,
}

impl HandlerKind {
    pub const ALL: [HandlerKind; 2] = [HandlerKind::ReadOnly, HandlerKind::Forward];

    pub fn parse(s: &str) -> Option<HandlerKind> {
        HandlerKind::ALL.into_iter().find(|k| k.name() == s)
    }

    pub fn name(self) -> &'static str {
        match self {
            HandlerKind::ReadOnly => "read-only",
            HandlerKind::Forward => "forward",
        }
    }
}

impl fmt::Display for HandlerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
