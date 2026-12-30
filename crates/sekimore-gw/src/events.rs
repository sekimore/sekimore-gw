//! What the gateway asks of the host. The gateway cannot connect to it, so the host opens a
//! stream (`GET /v1/events`, one JSON object per line) and answers each question by its id
//! (`POST /v1/events/{id}/answer`). A line whose `event` the host does not know is to be skipped.
//!
//! There is one kind of question so far, `secret`: the value of a secret the approved rules of a
//! tenant name. Whatever goes wrong ends as "no answer": nobody listens, the stream ends, the
//! answer is late or is for something else.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::log::info;
use crate::manage::{Refused, random};
use crate::secrets::Secret;

pub const PATH: &str = "/v1/events";
/// The request in the zone waits for the answer.
const ANSWER_TIME: Duration = Duration::from_secs(20);
/// Something is sent at least this often, so that both ends notice when the other is gone.
const ALIVE: Duration = Duration::from_secs(15);
const WRITE_TIME: Duration = Duration::from_secs(10);
/// Questions the host has not read yet. More are not asked: nobody waits for a slow reader.
const UNREAD: usize = 256;

/// Whose secret is asked for, and why.
#[derive(Debug, Clone)]
pub struct Question {
    pub tenant: String,
    pub instance: Option<Arc<str>>,
    pub project: String,
    pub name: String,
    /// The server said 401 to the value there was
    pub rejected: bool,
}

struct Open {
    stream: u64,
    tenant: String,
    name: String,
    /// None: the host has no value
    /// The value; or that there is none, and the hint
    answer: oneshot::Sender<Result<Secret, Option<String>>>,
}

#[derive(Default)]
struct Inner {
    /// The number of the stream opened last
    streams: u64,
    listener: Option<mpsc::Sender<String>>,
    open: HashMap<Arc<str>, Open>,
}

#[derive(Default)]
pub struct Events(Mutex<Inner>);

/// There is no value.
#[derive(Debug)]
pub struct No {
    /// For the zone and the records
    pub why: String,
    /// The host said so itself: it needs a person to change that
    pub said: bool,
}

impl From<String> for No {
    fn from(why: String) -> No {
        No { why, said: false }
    }
}

/// Closes the question when nobody waits for its answer any more.
struct Asked<'a>(&'a Events, Arc<str>);

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        self.0.lock().open.remove(&self.1);
    }
}

/// Ends the listening of one stream.
struct Listening<'a>(&'a Events, u64);

impl Drop for Listening<'_> {
    fn drop(&mut self) {
        let mut g = self.0.lock();
        // a newer one may have taken over
        if g.streams == self.1 {
            g.listener = None;
        }
        g.open.retain(|_, o| o.stream != self.1);
    }
}

/// The body of an answer. It names what was asked for, so that an answer that got to the wrong
/// question is noticed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    tenant: String,
    name: String,
    #[serde(default)]
    value_base64: Option<Zeroizing<String>>,
    #[serde(default)]
    missing: bool,
    /// With `missing`: what the person can do, for the zone to read
    #[serde(default)]
    hint: Option<String>,
}

impl Events {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn has_listener(&self) -> bool {
        self.lock().listener.is_some()
    }

    /// Asks and waits for the answer.
    pub async fn ask(&self, q: &Question) -> Result<Secret, No> {
        let nobody = "nobody on the host answers for secrets now";
        let id = random().map_err(|e| format!("no random numbers: {e}"))?;
        let line = json!({
            "event": "secret",
            "id": &*id,
            "tenant": q.tenant,
            "instance": q.instance.as_deref(),
            "project": q.project,
            "name": q.name,
            "reason": if q.rejected { "rejected" } else { "needed" },
            "answer_secs": ANSWER_TIME.as_secs(),
        });
        let (tx, rx) = oneshot::channel();
        let _asked = {
            let mut g = self.lock();
            let Some(l) = &g.listener else {
                return Err(nobody.to_string().into());
            };
            if l.try_send(format!("{line}\n")).is_err() {
                return Err("the host does not read what it is asked".to_string().into());
            }
            let open = Open {
                stream: g.streams,
                tenant: q.tenant.clone(),
                name: q.name.clone(),
                answer: tx,
            };
            g.open.insert(id.clone(), open);
            Asked(self, id)
        };
        match timeout(ANSWER_TIME, rx).await {
            Ok(Ok(Ok(v))) => Ok(v),
            Ok(Ok(Err(hint))) => Err(No {
                why: match hint {
                    Some(h) => format!("not set on the host: {h}"),
                    None => "not set on the host".into(),
                },
                said: true,
            }),
            Ok(Err(_)) => Err("the host gave no usable answer".to_string().into()),
            Err(_) => {
                let secs = ANSWER_TIME.as_secs();
                Err(format!("no answer from the host within {secs} seconds").into())
            }
        }
    }

    /// Takes an answer. A question is closed by the first one, also by one that is refused.
    pub fn answer(&self, id: &str, body: &[u8]) -> Result<Value, Refused> {
        let Some(open) = self.lock().open.remove(id) else {
            let why = "no such question: it was answered, took too long or was withdrawn";
            return Err(Refused(404, why.into()));
        };
        let refuse = |code, why: &str| Err(Refused(code, format!("{why}; the question is closed")));
        // not why it cannot be read: that could quote the value
        let Ok(a) = serde_json::from_slice::<Answer>(body) else {
            return refuse(400, "not an answer to a question for a secret");
        };
        if (&a.tenant, &a.name) != (&open.tenant, &open.name) {
            return refuse(409, "the answer is for another tenant or name");
        }
        let value = match (a.value_base64, a.missing) {
            (None, true) => match a.hint {
                Some(h) if h.len() > 200 || !h.bytes().all(|b| matches!(b, b' '..=b'~')) => {
                    return refuse(422, "hint: up to 200 printable ASCII characters");
                }
                hint => Err(hint),
            },
            (Some(b), false) => {
                let Ok(v) = STANDARD.decode(b.as_bytes()) else {
                    return refuse(400, "value_base64: not base64");
                };
                match Secret::new(v) {
                    Ok(v) => Ok(v),
                    Err(why) => return refuse(422, why),
                }
            }
            _ => return refuse(400, "either value_base64 or missing: true"),
        };
        if open.answer.send(value).is_err() {
            return Err(Refused(404, "nobody waits for this answer any more".into()));
        }
        Ok(json!({"id": id, "taken": true}))
    }

    fn listen(&self) -> (Listening<'_>, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel(UNREAD);
        let mut g = self.lock();
        g.streams += 1;
        g.listener = Some(tx);
        // the host may not have noticed yet that its earlier stream is dead
        g.open.clear();
        (Listening(self, g.streams), rx)
    }

    /// Serves a stream until the client hangs up, reads too slowly or another one is opened.
    pub async fn stream(&self, s: impl AsyncRead + AsyncWrite) {
        let (mut r, mut w) = tokio::io::split(s);
        // before the client is told that it listens
        let (_listening, mut lines) = self.listen();
        info!("events: the host listens");
        let mut line = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}\n",
            json!({"event": "listening"})
        );
        let mut sink = [0u8; 256];
        let why = loop {
            match timeout(WRITE_TIME, w.write_all(line.as_bytes())).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => break "it hung up",
                Err(_) => break "it does not read",
            }
            let next = async {
                loop {
                    // what it sends means nothing here
                    match r.read(&mut sink).await {
                        Ok(n) if n > 0 => {}
                        _ => return,
                    }
                }
            };
            line = tokio::select! {
                l = lines.recv() => match l {
                    Some(l) => l,
                    None => break "another stream was opened",
                },
                () = next => break "it hung up",
                () = tokio::time::sleep(ALIVE) => format!("{}\n", json!({"event": "alive"})),
            };
        };
        info!("events: the host no longer listens on this stream: {why}");
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, Lines};

    fn q(name: &str) -> Question {
        Question {
            tenant: "a".into(),
            instance: None,
            project: "shop".into(),
            name: name.into(),
            rejected: false,
        }
    }

    async fn listener(ev: &Arc<Events>) -> Lines<BufReader<DuplexStream>> {
        let (host, gw) = tokio::io::duplex(4096);
        let ev = ev.clone();
        tokio::spawn(async move { ev.stream(gw).await });
        let mut l = BufReader::new(host).lines();
        while l.next_line().await.unwrap().unwrap() != r#"{"event":"listening"}"# {}
        l
    }

    async fn asked(l: &mut Lines<BufReader<DuplexStream>>) -> Value {
        loop {
            let v: Value = serde_json::from_str(&l.next_line().await.unwrap().unwrap()).unwrap();
            if v["event"] == "secret" {
                return v;
            }
        }
    }

    fn answer(ev: &Events, id: &Value, body: Value) -> u16 {
        match ev.answer(id.as_str().unwrap(), body.to_string().as_bytes()) {
            Ok(_) => 200,
            Err(Refused(code, why)) => {
                assert!(!why.contains("c2VjcmV0"), "{why}");
                code
            }
        }
    }

    fn good() -> Value {
        json!({"tenant": "a", "name": "npm", "value_base64": "c2VjcmV0LTEyMzQ1"})
    }

    fn ask(ev: &Arc<Events>) -> tokio::task::JoinHandle<Result<Secret, No>> {
        let ev = ev.clone();
        tokio::spawn(async move { ev.ask(&q("npm")).await })
    }

    #[tokio::test]
    async fn the_first_answer_counts_and_only_for_what_was_asked() {
        let ev = Arc::new(Events::default());
        let mut l = listener(&ev).await;
        let waiting = ask(&ev);
        let e = asked(&mut l).await;
        assert_eq!(
            (&e["tenant"], &e["name"], &e["reason"]),
            (&json!("a"), &json!("npm"), &json!("needed"))
        );
        assert_eq!(answer(&ev, &e["id"], good()), 200);
        assert_eq!(waiting.await.unwrap().unwrap().bytes(), b"secret-12345");
        assert_eq!(answer(&ev, &e["id"], good()), 404);
        for (body, code) in [
            (
                json!({"tenant": "b", "name": "npm", "value_base64": "c2VjcmV0LTEyMzQ1"}),
                409,
            ),
            (
                json!({"tenant": "a", "name": "other", "value_base64": "c2VjcmV0LTEyMzQ1"}),
                409,
            ),
            (json!({"tenant": "a", "name": "npm"}), 400),
            (
                json!({"tenant": "a", "name": "npm", "missing": true, "value_base64": "c2VjcmV0LTEyMzQ1"}),
                400,
            ),
            (
                json!({"tenant": "a", "name": "npm", "value_base64": 5}),
                400,
            ),
            (
                json!({"tenant": "a", "name": "npm", "value": "c2VjcmV0"}),
                400,
            ),
            (
                json!({"tenant": "a", "name": "npm", "value_base64": "%c2VjcmV0"}),
                400,
            ),
            // a line end would be another header
            (
                json!({"tenant": "a", "name": "npm", "value_base64": STANDARD.encode("secret-1\r\nX: 1")}),
                422,
            ),
        ] {
            let waiting = ask(&ev);
            let e = asked(&mut l).await;
            assert_eq!(answer(&ev, &e["id"], body.clone()), code, "{body}");
            assert!(waiting.await.unwrap().is_err());
            // closed by it: a good one does not come after
            assert_eq!(answer(&ev, &e["id"], good()), 404);
        }
        let waiting = ask(&ev);
        let e = asked(&mut l).await;
        assert_eq!(
            answer(
                &ev,
                &e["id"],
                json!({"tenant": "a", "name": "npm", "missing": true})
            ),
            200
        );
        let no = waiting.await.unwrap().unwrap_err();
        assert_eq!((no.why.as_str(), no.said), ("not set on the host", true));
    }

    #[tokio::test(start_paused = true)]
    async fn without_an_answer_it_ends() {
        let ev = Arc::new(Events::default());
        assert!(ev.ask(&q("npm")).await.unwrap_err().why.contains("nobody"));
        let mut l = listener(&ev).await;
        let waiting = ask(&ev);
        let late = asked(&mut l).await;
        assert!(
            waiting
                .await
                .unwrap()
                .unwrap_err()
                .why
                .contains("within 20 seconds")
        );
        assert_eq!(answer(&ev, &late["id"], good()), 404);
        // the stream ends
        let waiting = ask(&ev);
        asked(&mut l).await;
        drop(l);
        assert!(waiting.await.unwrap().is_err());
        assert!(!ev.has_listener());
        // another takes over, and its end is not that of the older one
        let mut old = listener(&ev).await;
        let waiting = ask(&ev);
        let e = asked(&mut old).await;
        let mut new = listener(&ev).await;
        assert!(waiting.await.unwrap().is_err());
        assert_eq!(answer(&ev, &e["id"], good()), 404);
        assert_eq!(old.next_line().await.unwrap(), None);
        let waiting = ask(&ev);
        let e = asked(&mut new).await;
        assert_eq!(answer(&ev, &e["id"], good()), 200);
        assert!(waiting.await.unwrap().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_host_that_does_not_read_is_let_go() {
        let ev = Arc::new(Events::default());
        let _l = listener(&ev).await;
        let all: Vec<_> = (0..UNREAD + 100).map(|_| ask(&ev)).collect();
        for a in all {
            assert!(a.await.unwrap().is_err());
        }
        assert!(!ev.has_listener());
        assert!(ev.lock().open.is_empty());
    }
}
