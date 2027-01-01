//! What passes to Amazon Bedrock where the gateway holds the credential: model calls, counting
//! tokens, and reading the lists of models and inference profiles. The credential can do what
//! its role can do; the rest of Bedrock (guardrails, logging, jobs with their own output, imports)
//! is refused here, however the request is spelled.
//!
//! The path is read the way AWS reads it: split at `/` first, then each segment decoded once.
//! A model id that is an ARN comes with its `:` and `/` encoded (`arn%3Aaws%3A...%2Fname`), and
//! decoding before splitting would make more segments of it. `target::check` has refused `.`,
//! `..` and empty segments before, also where they are encoded.

use http::Method;

/// Of the host of model calls (`bedrock-runtime`): the method, the segments and the operation.
const RUNTIME: &[(&str, &str)] = &[
    ("invoke", "bedrock-invoke"),
    ("invoke-with-response-stream", "bedrock-invoke-stream"),
    ("converse", "bedrock-converse"),
    ("converse-stream", "bedrock-converse-stream"),
    ("count-tokens", "bedrock-count-tokens"),
];

/// Of the other host (`bedrock`): the lists, and one entry of them, to read.
const LISTS: &[&str] = &["foundation-models", "inference-profiles"];

/// The operation, in the words of the record, or why it is refused. `runtime`: the host is the
/// one of the model calls.
pub fn operation(runtime: bool, method: &Method, path: &str) -> Result<&'static str, String> {
    let refused = || {
        let what = match runtime {
            true => {
                "model calls (invoke, converse, their streams, count-tokens) and POST /openai/v1/responses"
            }
            false => "reading the lists of foundation models and inference profiles",
        };
        Err(format!("not a model call: only {what} pass here"))
    };
    let Some(segments) = segments(path) else {
        return refused();
    };
    let s: Vec<&str> = segments.iter().map(String::as_str).collect();
    match (runtime, method, s.as_slice()) {
        (true, &Method::POST, ["model", id, op]) if !id.is_empty() => {
            match RUNTIME.iter().find(|(o, _)| o == op) {
                Some((_, name)) => Ok(name),
                None => refused(),
            }
        }
        (true, &Method::POST, ["openai", "v1", "responses"]) => Ok("bedrock-responses"),
        (false, &Method::GET | &Method::HEAD, [list]) if LISTS.contains(list) => Ok("bedrock-list"),
        (false, &Method::GET | &Method::HEAD, [list, id])
            if LISTS.contains(list) && !id.is_empty() =>
        {
            Ok("bedrock-list")
        }
        _ => refused(),
    }
}

/// The segments after the first `/`, each decoded once. None if one is not UTF-8 then, or if an
/// escape is broken.
fn segments(path: &str) -> Option<Vec<String>> {
    let rest = path.strip_prefix('/')?;
    rest.split('/').map(decode).collect()
}

fn decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        if c != b'%' {
            out.push(c);
            continue;
        }
        let hex = |b: Option<u8>| b.and_then(|b| char::from(b).to_digit(16));
        let (h, l) = (hex(b.next())?, hex(b.next())?);
        out.push((h * 16 + l) as u8);
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const ARN: &str = "arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-sonnet-4-5-20250929-v1%3A0";

    #[test]
    fn model_calls_pass() {
        let post = |p: &str| operation(true, &Method::POST, p);
        for (p, op) in [
            (
                "/model/anthropic.claude-3-haiku-20240307-v1:0/invoke",
                "bedrock-invoke",
            ),
            (
                &format!("/model/{ARN}/invoke-with-response-stream"),
                "bedrock-invoke-stream",
            ),
            (
                "/model/us.anthropic.claude-sonnet-4-5-20250929-v1%3A0/converse",
                "bedrock-converse",
            ),
            ("/model/x/converse-stream", "bedrock-converse-stream"),
            ("/model/x/count-tokens", "bedrock-count-tokens"),
            ("/openai/v1/responses", "bedrock-responses"),
        ] {
            assert_eq!(post(p), Ok(op), "{p}");
        }
        let get = |p: &str| operation(false, &Method::GET, p);
        for p in [
            "/foundation-models",
            "/foundation-models/anthropic.claude-3-haiku-20240307-v1:0",
            "/inference-profiles",
            &format!("/inference-profiles/{ARN}"),
        ] {
            assert_eq!(get(p), Ok("bedrock-list"), "{p}");
        }
        assert_eq!(
            operation(false, &Method::HEAD, "/inference-profiles"),
            Ok("bedrock-list")
        );
    }

    #[test]
    fn the_rest_of_bedrock_is_refused() {
        for (runtime, m, p) in [
            (true, Method::GET, "/model/x/invoke"),
            (true, Method::POST, "/model/x/Invoke"),
            (true, Method::POST, "/model/x/invoke/"),
            (true, Method::POST, "/model//invoke"),
            (true, Method::POST, "/model/x/invoke/more"),
            (true, Method::POST, "/model/x%2Finvoke"),
            (true, Method::POST, "/async-invoke"),
            (true, Method::POST, "/guardrail/g/version/1/apply"),
            (true, Method::POST, "/openai/v1/chat/completions"),
            (true, Method::GET, "/openai/v1/responses/resp_1"),
            (true, Method::DELETE, "/openai/v1/responses"),
            (true, Method::POST, "/model/%ff/invoke"),
            (true, Method::POST, "/model/x/invoke%"),
            (true, Method::GET, "/foundation-models"),
            (false, Method::POST, "/model/x/invoke"),
            (false, Method::DELETE, "/inference-profiles/p"),
            (false, Method::POST, "/inference-profiles"),
            (false, Method::GET, "/inference-profiles/a/b"),
            (false, Method::GET, "/guardrails"),
            (false, Method::GET, "/logging/modelinvocations"),
            (false, Method::PUT, "/logging/modelinvocations"),
            (false, Method::GET, "/foundation-models/"),
            (false, Method::GET, "/custom-models"),
        ] {
            assert!(operation(runtime, &m, p).is_err(), "{runtime} {m} {p}");
        }
    }

    /// The id of the model is one segment, however many `/` it has encoded; a `/` that is not
    /// encoded makes another.
    #[test]
    fn segments_are_decoded_after_splitting() {
        assert_eq!(
            segments(&format!("/model/{ARN}/invoke")).unwrap()[1],
            "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-sonnet-4-5-20250929-v1:0"
        );
        assert_eq!(segments("/a%252Fb").unwrap(), ["a%2Fb"]);
        assert_eq!(segments("a"), None);
    }
}
