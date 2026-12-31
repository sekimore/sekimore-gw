//! What is said to an upstream proxy, and what of its answers goes on to a zone: nothing that
//! tells of the proxy.

use zeroize::Zeroizing;

use crate::host::{Request, head_end};

/// The most the head of an answer may have.
pub const MAX_HEAD: usize = 64 * 1024;

/// `auth`: the value of `Proxy-Authorization`.
pub fn connect(name: &str, port: u16, auth: Option<&str>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(1024));
    out.extend_from_slice(b"CONNECT ");
    for p in [
        name,
        ":",
        &port.to_string(),
        " HTTP/1.1\r\nHost: ",
        name,
        ":",
    ] {
        out.extend_from_slice(p.as_bytes());
    }
    out.extend_from_slice(format!("{port}\r\n").as_bytes());
    end(&mut out, auth);
    out
}

fn end(out: &mut Vec<u8>, auth: Option<&str>) {
    if let Some(a) = auth {
        for p in ["Proxy-Authorization: ", a, "\r\n"] {
            out.extend_from_slice(p.as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
}

/// The head of a judged plain HTTP request as a proxy gets it: for `name` on port 80, whatever port
/// the zone wrote.
pub fn plain(
    r: &Request,
    name: &str,
    auth: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    // the proxy would say back what it got, with the credential
    if r.method == "TRACE" {
        return Err("TRACE does not go through an upstream proxy");
    }
    let path = match r.target.strip_prefix("http://") {
        Some(rest) => rest
            .find(['/', '?'])
            .and_then(|at| rest.get(at..))
            .unwrap_or(""),
        None if r.target == "*" => "",
        None => &r.target,
    };
    let head = std::str::from_utf8(&r.forward).map_err(|_| "request head is not UTF-8")?;
    let mut out = Zeroizing::new(Vec::with_capacity(head.len() + 1024));
    let first = format!(
        "{} http://{name}{path} {}\r\nHost: {name}\r\n",
        r.method, r.version
    );
    out.extend_from_slice(first.as_bytes());
    for l in head.split("\r\n").skip(1).filter(|l| !l.is_empty()) {
        let key = l.split(':').next().unwrap_or_default();
        // the second would be for the proxy to answer
        if !["host", "max-forwards"]
            .iter()
            .any(|k| key.eq_ignore_ascii_case(k))
        {
            out.extend_from_slice(l.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    end(&mut out, auth);
    Ok(out)
}

/// What a proxy says to `CONNECT`, and at the head of its other answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    pub status: u16,
    /// The text after the status: one short line of plain text
    pub text: String,
    /// The ways to authenticate it names, with 407
    pub schemes: Vec<String>,
    /// It is the proxy's own word, not that of the server
    pub own: bool,
}

/// `head`: up to the blank line, that included. `None`: not HTTP.
pub fn said(head: &[u8]) -> Option<Said> {
    let head = String::from_utf8_lossy(head);
    let mut lines = head.split('\n').map(|l| l.trim_end_matches('\r'));
    let mut first = lines.next()?.splitn(3, ' ');
    let version = first.next()?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return None;
    }
    let status = first.next().filter(|s| s.len() == 3)?;
    let status = status
        .parse::<u16>()
        .ok()
        .filter(|s| (100..600).contains(s))?;
    let text = first.next().unwrap_or_default();
    let text = text.chars().filter(|c| c.is_ascii_graphic() || *c == ' ');
    let mut said = Said {
        status,
        text: text.take(80).collect::<String>().trim().into(),
        schemes: Vec::new(),
        own: status == 407,
    };
    for (key, value) in lines.filter_map(|l| l.split_once(':')) {
        if key.eq_ignore_ascii_case("proxy-authenticate") {
            let scheme = value.split_whitespace().next().unwrap_or_default();
            let scheme = scheme.trim_end_matches(',');
            let word = !scheme.is_empty() && scheme.len() <= 20;
            if word
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                said.schemes.push(scheme.into());
            }
        }
        // squid says so on the pages it writes itself
        said.own |= key.eq_ignore_ascii_case("x-squid-error");
    }
    Some(said)
}

impl Said {
    /// `503 Service Unavailable`
    pub fn line(&self) -> String {
        format!("{} {}", self.status, self.text).trim_end().into()
    }
}

/// The head of a server's answer without what the proxy added.
fn without_proxy(head: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len());
    let mut dropped = false;
    for l in head.split_inclusive(|b| *b == b'\n') {
        // a line that goes on
        if !l.starts_with(b" ") && !l.starts_with(b"\t") {
            let key = l.split(|b| *b == b':').next().unwrap_or_default();
            let key = String::from_utf8_lossy(key).trim().to_ascii_lowercase();
            dropped = l.contains(&b':')
                && (matches!(
                    &*key,
                    "via" | "x-cache" | "x-cache-lookup" | "x-squid-error"
                ) || key.starts_with("proxy-"));
        }
        if !dropped {
            out.extend_from_slice(l);
        }
    }
    out
}

/// Reads what comes back for a `plain` request until it is known to be the server's.
#[derive(Default)]
pub struct Answer {
    head: Vec<u8>,
    /// What of the credential must not come back
    secret: Option<Zeroizing<String>>,
    /// An answer that is an error, whole: it can be a page of the proxy, with what it was sent
    held: Option<(Said, Vec<u8>)>,
}

/// What `Answer::read` makes of the next bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum Read {
    More,
    /// To go on to the zone. The head is done: what follows goes on as it is.
    Pass(Vec<u8>),
    /// Not an answer of the server
    Not(Option<Said>),
}

/// The part of the value of `Proxy-Authorization` that is looked for: it is written the same
/// wherever it stands.
fn core(auth: &str) -> &str {
    let v = auth.split(' ').next_back().unwrap_or_default();
    v.trim_end_matches('=')
}

/// Whether the text has the credential in it.
pub fn tells(text: &[u8], auth: &str) -> bool {
    let c = core(auth).as_bytes();
    !c.is_empty() && text.windows(c.len()).any(|w| w == c)
}

impl Answer {
    pub fn new(auth: Option<&str>) -> Answer {
        Answer {
            secret: auth.map(|a| Zeroizing::new(a.to_string())),
            ..Answer::default()
        }
    }

    /// Nothing more comes.
    pub fn end(&mut self) -> Read {
        match self.held {
            Some(_) => self.held_back(true),
            None => Read::Not(None),
        }
    }

    /// An error page goes on once it is whole, or as large as no page with the headers of the
    /// request is; when that is does not depend on what is in it.
    fn held_back(&mut self, end: bool) -> Read {
        match self.held.take() {
            Some((said, all)) if end || all.len() > MAX_HEAD => {
                match self.secret.as_ref().is_some_and(|s| tells(&all, s)) {
                    true => Read::Not(Some(said)),
                    false => Read::Pass(all),
                }
            }
            held => {
                self.held = held;
                Read::More
            }
        }
    }

    pub fn read(&mut self, more: &[u8]) -> Read {
        if let Some((_, all)) = &mut self.held {
            all.extend_from_slice(more);
            return self.held_back(false);
        }
        let mut from = self.head.len();
        self.head.extend_from_slice(more);
        let mut pass = Vec::new();
        loop {
            let Some(end) = head_end(&self.head, from) else {
                return match self.head.len() > MAX_HEAD {
                    true => Read::Not(None),
                    // an interim answer waits for the real one: nothing needs it sooner
                    false => Read::More,
                };
            };
            let (head, rest) = self.head.split_at(end);
            let Some(said) = said(head) else {
                return Read::Not(None);
            };
            if said.own {
                return Read::Not(Some(said));
            }
            if (100..200).contains(&said.status) && said.status != 101 {
                self.head = rest.to_vec();
                from = 0;
                continue;
            }
            pass.extend_from_slice(&without_proxy(head));
            pass.extend_from_slice(rest);
            if self.secret.is_some() && said.status >= 400 {
                self.held = Some((said, pass));
                return self.held_back(false);
            }
            return Read::Pass(pass);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::host;

    fn text(b: &[u8]) -> String {
        String::from_utf8(b.to_vec()).unwrap()
    }

    #[test]
    fn connect_requests() {
        assert_eq!(
            text(&connect("pypi.org", 443, None)),
            "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n"
        );
        assert_eq!(
            text(&connect("git.example", 22, Some("Basic YTpi"))),
            "CONNECT git.example:22 HTTP/1.1\r\nHost: git.example:22\r\nProxy-Authorization: Basic YTpi\r\n\r\n"
        );
    }

    #[test]
    fn a_plain_request_names_its_host_and_has_only_the_gateways_credential() {
        for (target, url) in [
            ("/a?b=c", "http://deb.example/a?b=c"),
            ("http://DEB.example:8080/a", "http://deb.example/a"),
            ("http://deb.example?x", "http://deb.example?x"),
            ("http://deb.example", "http://deb.example"),
            ("*", "http://deb.example"),
        ] {
            let r = format!(
                "GET {target} HTTP/1.1\r\nhOst: Deb.example\r\nA: b\r\nProxy-Authorization: Basic enone\r\nMax-Forwards: 0\r\n\r\n"
            );
            let r = host::request(r.as_bytes()).unwrap();
            assert_eq!(
                text(&plain(&r, "deb.example", Some("Basic YTpi")).unwrap()),
                format!(
                    "GET {url} HTTP/1.1\r\nHost: deb.example\r\nA: b\r\nConnection: close\r\nProxy-Authorization: Basic YTpi\r\n\r\n"
                )
            );
        }
        let r = host::request(b"TRACE / HTTP/1.1\r\nHost: a.example\r\n\r\n").unwrap();
        assert!(plain(&r, "a.example", None).is_err());
    }

    #[test]
    fn what_a_proxy_says() {
        let s = said(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nproxy-authenticate: Basic realm=\"x\"\r\n\r\n").unwrap();
        assert_eq!(
            (s.status, s.schemes, s.own),
            (407, vec!["Negotiate".to_string(), "Basic".into()], true)
        );
        let s = said(b"HTTP/1.0 200\r\n\r\n").unwrap();
        assert_eq!((s.status, s.line()), (200, "200".to_string()));
        let s = said(b"HTTP/1.1 503 \x1b[2Jno\r\nX-Squid-Error: ERR_DNS_FAIL 0\r\n\r\n").unwrap();
        assert_eq!((s.line(), s.own), ("503 [2Jno".to_string(), true));
        for bad in [
            &b"SSH-2.0-x\r\n\r\n"[..],
            b"\x15\x03\x01\x00\x02\x02\x50\r\n\r\n",
            b"HTTP/1.1 20 x\r\n\r\n",
            b"HTTP/1.1 +20 x\r\n\r\n",
            b"HTTP/2 200\r\n\r\n",
            b"\r\n\r\n",
        ] {
            assert_eq!(said(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_answer_passes_without_a_word_of_the_proxy() {
        let whole = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nVia: 1.1 proxy.example\r\n (squid)\r\nX-Cache: MISS from proxy.example\r\nX-Cache-Lookup: MISS\r\nProxy-Connection: close\r\nA: via b\r\n\r\nVia: body\r\n\r\n";
        let want = "HTTP/1.1 200 OK\r\nA: via b\r\n\r\nVia: body\r\n\r\n";
        for cut in 1..=whole.len() {
            let mut a = Answer::default();
            let mut out = Vec::new();
            let mut head = true;
            for p in whole.chunks(cut) {
                match (head, p) {
                    (false, p) => out.extend_from_slice(p),
                    (true, p) => match a.read(p) {
                        Read::More => {}
                        Read::Pass(b) => {
                            head = false;
                            out.extend(b);
                        }
                        n => panic!("{n:?}"),
                    },
                }
            }
            assert_eq!(text(&out), want, "{cut}");
        }
    }

    #[test]
    fn an_error_page_does_not_say_the_credential_back() {
        let auth = "Basic Z3c6cGFzc3dvcmQ=";
        let page = |b: &str| format!("HTTP/1.1 502 Bad\r\nA: b\r\n\r\n<p>{b}</p>");
        let run = |text: &str, cut: usize| {
            let mut a = Answer::new(Some(auth));
            for p in text.as_bytes().chunks(cut) {
                assert_eq!(a.read(p), Read::More);
            }
            a.end()
        };
        for cut in [1, 7, 1000] {
            let bad = page("Proxy-Authorization: Basic Z3c6cGFzc3dvcmQ&#61;");
            assert!(matches!(run(&bad, cut), Read::Not(Some(_))));
            let good = page("Basic Z3c6cGFzc3dvcm");
            assert_eq!(run(&good, cut), Read::Pass(good.clone().into_bytes()));
        }
        // what is no error passes as it comes, and so does the rest of a large one
        let mut a = Answer::new(Some(auth));
        assert!(matches!(a.read(b"HTTP/1.1 200 OK\r\n\r\n"), Read::Pass(_)));
        let large = page(&"x".repeat(MAX_HEAD));
        assert!(matches!(
            Answer::new(Some(auth)).read(large.as_bytes()),
            Read::Pass(_)
        ));
        assert_eq!(Answer::default().end(), Read::Not(None));
    }

    #[test]
    fn what_is_not_the_servers_answer_does_not_pass() {
        for own in [
            &b"HTTP/1.1 407 no\r\nProxy-Authenticate: Basic\r\n\r\nproxy.example"[..],
            b"HTTP/1.1 503 no\r\nX-Squid-Error: ERR_X 0\r\n\r\nproxy.example",
        ] {
            assert!(matches!(Answer::default().read(own), Read::Not(Some(_))));
        }
        assert_eq!(Answer::default().read(b"nothing\r\n\r\n"), Read::Not(None));
        assert_eq!(
            Answer::default().read(&vec![b'a'; MAX_HEAD + 1]),
            Read::Not(None)
        );
    }
}
