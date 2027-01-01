//! AWS Signature Version 4 in the `Authorization` header, as a service other than S3 reads it.
//!
//! - The path is signed as it goes on the wire, each segment URI-encoded once more: `%3A` in the
//!   id of a model is `%253A` in the canonical request. The gateway sends the path as the zone
//!   wrote it, and judges it by the same segments (`sekimore_gw_handler::bedrock`).
//! - The query is signed with each name and value decoded and encoded again, sorted.
//! - Signed are `host`, `x-amz-date`, `x-amz-security-token` with a session token, and what the
//!   caller adds (`x-amz-content-sha256`).
//! - The hash of the body is the caller's: computed from the whole body, or the one the zone sent
//!   in `x-amz-content-sha256`, which is then checked as the body passes (`credentials`).

use ring::{digest, hmac};
use zeroize::Zeroizing;

pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// What a request is signed with.
pub struct Keys<'a> {
    pub access_key_id: &'a [u8],
    pub secret_access_key: &'a [u8],
    pub session_token: Option<&'a [u8]>,
}

pub struct Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    /// As on the wire: encoded
    pub path: &'a str,
    pub query: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    /// Lower-case hex of the SHA-256 of the body
    pub payload_hash: &'a str,
    /// More headers to sign, with lower-case names, beside the ones the signature has itself
    pub headers: &'a [(&'a str, &'a str)],
}

/// The headers to set: `x-amz-date`, `x-amz-security-token` if there is a session token, and
/// `authorization`.
pub struct Signed {
    pub amz_date: String,
    pub authorization: Zeroizing<String>,
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn mac(key: &[u8], data: &[u8]) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
}

/// RFC 3986: all but the unreserved characters, as SigV4 wants it.
pub fn encode(s: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b))
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Percent escapes undone once; a broken one stays as it is.
pub fn decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: Option<&u8>| c.and_then(|c| char::from(*c).to_digit(16));
        if b[i] == b'%' {
            if let (Some(h), Some(l)) = (hex(b.get(i + 1)), hex(b.get(i + 2))) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// `20150830T123600Z`
pub fn amz_date(unix: u64) -> String {
    let (days, secs) = (unix / 86_400, unix % 86_400);
    let (y, m, d) = civil(days as i64);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// The date of a day since 1970-01-01 (H. Hinnant's algorithm).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

pub fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (encode(&decode(k)), encode(&decode(v)))
        })
        .collect();
    pairs.sort();
    let pairs: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect();
    pairs.join("&")
}

pub fn sign(r: &Request<'_>, keys: &Keys<'_>, now_unix: u64) -> Signed {
    let amz_date = amz_date(now_unix);
    let date = &amz_date[..8];
    let scope = format!("{date}/{}/{}/aws4_request", r.region, r.service);
    let path: Vec<String> = r.path.split('/').map(|s| encode(s.as_bytes())).collect();
    let path = match path.join("/") {
        p if p.is_empty() => "/".to_string(),
        p => p,
    };
    let token = keys
        .session_token
        .map(|t| Zeroizing::new(String::from_utf8_lossy(t).into_owned()));
    let mut headers: Vec<(&str, &str)> = vec![("host", r.host), ("x-amz-date", &amz_date)];
    if let Some(t) = &token {
        headers.push(("x-amz-security-token", t));
    }
    headers.extend(r.headers.iter().copied());
    headers.sort();
    let mut canonical_headers = Zeroizing::new(String::new());
    for (k, v) in &headers {
        canonical_headers.push_str(&format!("{k}:{}\n", v.trim()));
    }
    let signed: Vec<&str> = headers.iter().map(|(k, _)| *k).collect();
    let signed = signed.join(";");
    let canonical = Zeroizing::new(format!(
        "{}\n{path}\n{}\n{}\n{signed}\n{}",
        r.method,
        canonical_query(r.query),
        *canonical_headers,
        r.payload_hash
    ));
    let to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let first = Zeroizing::new([b"AWS4", keys.secret_access_key].concat());
    let k_date = mac(&first, date.as_bytes());
    let k_region = mac(k_date.as_ref(), r.region.as_bytes());
    let k_service = mac(k_region.as_ref(), r.service.as_bytes());
    let k_signing = mac(k_service.as_ref(), b"aws4_request");
    let signature = hex(mac(k_signing.as_ref(), to_sign.as_bytes()).as_ref());
    let id = Zeroizing::new(String::from_utf8_lossy(keys.access_key_id).into_owned());
    Signed {
        authorization: Zeroizing::new(format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}",
            *id
        )),
        amz_date,
    }
}

/// What the `Authorization` of a request signed by the zone says.
#[derive(Debug, PartialEq, Eq)]
pub struct Said<'a> {
    pub access_key_id: &'a str,
    pub date: &'a str,
    pub region: &'a str,
    pub service: &'a str,
}

/// Reads the shape of a SigV4 `Authorization`; None if it is not one.
pub fn parse(v: &str) -> Option<Said<'_>> {
    let rest = v.strip_prefix(ALGORITHM)?.strip_prefix(' ')?;
    let mut credential = None;
    let (mut headers, mut signature) = (None, None);
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        let slot = match k {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut headers,
            "Signature" => &mut signature,
            _ => return None,
        };
        if slot.replace(v).is_some() {
            return None;
        }
    }
    let (credential, headers, signature) = (credential?, headers?, signature?);
    let names = headers.split(';');
    let name_ok = |n: &str| {
        !n.is_empty()
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let hex_ok = signature.len() == 64
        && signature
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !names.clone().all(name_ok) || !names.clone().any(|n| n == "host") || !hex_ok {
        return None;
    }
    let mut c = credential.split('/');
    let said = Said {
        access_key_id: c.next()?,
        date: c.next()?,
        region: c.next()?,
        service: c.next()?,
    };
    let date_ok = said.date.len() == 8 && said.date.bytes().all(|b| b.is_ascii_digit());
    (c.next()? == "aws4_request" && c.next().is_none() && date_ok).then_some(said)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// 2015-08-30T12:36:00Z, the time of the AWS SigV4 test suite
    const SUITE_TIME: u64 = 1_440_938_160;
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn suite(method: &str, path: &str, query: &str, token: Option<&[u8]>) -> String {
        let r = Request {
            method,
            host: "example.amazonaws.com",
            path,
            query,
            region: "us-east-1",
            service: "service",
            payload_hash: EMPTY,
            headers: &[],
        };
        let keys = Keys {
            access_key_id: b"AKIDEXAMPLE",
            secret_access_key: b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: token,
        };
        let s = sign(&r, &keys, SUITE_TIME);
        assert_eq!(s.amz_date, "20150830T123600Z");
        s.authorization.to_string()
    }

    /// The expected signatures are those of the AWS SigV4 test suite (get-vanilla,
    /// get-vanilla-query-order-key-case, get-utf8, post-vanilla, post-sts-header-after).
    #[test]
    fn it_signs_as_the_aws_test_suite_says() {
        assert_eq!(
            suite("GET", "/", "", None),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        for (method, path, query, sig) in [
            (
                "GET",
                "/",
                "Param2=value2&Param1=value1",
                "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
            ),
            (
                "GET",
                "/ሴ",
                "",
                "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85",
            ),
            (
                "POST",
                "/",
                "",
                "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
            ),
        ] {
            let got = suite(method, path, query, None);
            assert!(
                got.ends_with(&format!("Signature={sig}")),
                "{path}?{query}: {got}"
            );
        }
        let token = b"AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";
        let got = suite("POST", "/", "", Some(token));
        assert!(
            got.ends_with("SignedHeaders=host;x-amz-date;x-amz-security-token, Signature=85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"),
            "{got}"
        );
    }

    #[test]
    fn an_encoded_segment_is_encoded_again() {
        let a = suite("POST", "/model/arn%3Aaws/invoke", "", None);
        let b = suite("POST", "/model/arn:aws/invoke", "", None);
        assert_ne!(a, b);
        assert_eq!(encode(b"arn%3Aaws"), "arn%253Aaws");
        assert_eq!(canonical_query("b=%7e&a=x y"), "a=x%20y&b=~");
    }

    #[test]
    fn dates() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(951_782_400), "20000229T000000Z");
        assert_eq!(amz_date(4_102_444_799), "20991231T235959Z");
    }

    #[test]
    fn the_shape_of_a_signature() {
        let good = "AWS4-HMAC-SHA256 Credential=ASIAPLACEHOLDER/20260101/us-east-1/bedrock/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=".to_string() + &"0a".repeat(32);
        assert_eq!(
            parse(&good),
            Some(Said {
                access_key_id: "ASIAPLACEHOLDER",
                date: "20260101",
                region: "us-east-1",
                service: "bedrock",
            })
        );
        for bad in [
            good.replace("AWS4-HMAC-SHA256 ", "AWS4-HMAC-SHA512 "),
            good.replace("host;", ""),
            good.replace("Signature=0a", "Signature=0A"),
            good.replace("/aws4_request", "/aws4_request/x"),
            good.replace("/20260101/", "/2026011/"),
            good.replace("SignedHeaders=", "SignedHeaders=Host;"),
            format!("{good}, Signature=00"),
            format!("{good}0"),
            "Bearer x".into(),
        ] {
            assert_eq!(parse(&bad), None, "{bad}");
        }
    }
}
