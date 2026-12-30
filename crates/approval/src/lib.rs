//! The signature that rules need before they are applied (`mode: managed`): Ed25519, with the
//! approval key of the program that keeps what a person approved. The gateway has the public key
//! only.
//!
//! What is signed names everything that decides what the tenant may reach, and where and when it
//! may be applied. `token` is a random number of the gateway's, new each time a tenant is created or
//! started and each time rules are applied to it. So a signature is good for one change, on one
//! gateway, once, and there is nothing to remember about the ones used before. Nor can one be made
//! for later: a number that can be foretold, such as a count of the changes, could be shown to the
//! signer before its time.

use std::fmt;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use ring::signature::{ED25519, UnparsedPublicKey};

/// The formats of the signed message this version takes.
pub const SCHEMA_MIN: u64 = 1;
pub const SCHEMA_MAX: u64 = 1;
/// The first field. Another format gets another one, so that no message is read as both, and a
/// signature the key made for something else is none here.
const DOMAIN: &str = "sekimore-gw approved rules v1";
const PREFIX: &str = "ed25519:";
pub const MAX_ID: usize = 128;

/// A public key, written `ed25519:` and the base64 of its 32 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; 32]);

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", BASE64_STANDARD.encode(self.0))
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Key {
    /// Does not tell 32 bytes that are the key of nobody (about half of all there are, so a typo
    /// likely): no signature verifies then.
    pub fn parse(s: &str) -> Result<Key, &'static str> {
        let b: [u8; 32] = s
            .strip_prefix(PREFIX)
            .and_then(|b| BASE64_STANDARD.decode(b).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or("is not ed25519: and the base64 of 32 bytes")?;
        let key = Key(b);
        if key.is_anyones() {
            return Err("is not a key: anyone can sign for it");
        }
        Ok(key)
    }

    /// Whether signatures can be made without a private key, as for 32 zero bytes, which someone
    /// may put in as a placeholder. For these few points (of small order) at least one message in
    /// eight has the signature R = the neutral point, S = 0; for any other key none has.
    fn is_anyones(&self) -> bool {
        let mut nothing = [0u8; 64];
        nothing[0] = 1;
        (0..=u8::MAX).any(|m| self.signed(&[m], &nothing))
    }

    fn signed(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(message, signature)
            .is_ok()
    }
}

/// The key of `keys` that made `signature` over `message`.
pub fn signer<'a>(keys: &'a [Key], message: &[u8], signature: &[u8]) -> Option<&'a Key> {
    keys.iter().find(|k| k.signed(message, signature))
}

/// For the gateway it is a name to show: 1 to 128 of `A-Z a-z 0-9 - _ . : @ /`.
pub fn is_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:@/".contains(&b))
}

/// What a signature is over. The wire is part of it: whoever can create tenants could otherwise
/// put another zone's wire under a name that gets wider rules.
#[derive(Debug, Clone, Copy)]
pub struct Statement<'a> {
    pub tenant: &'a str,
    /// Lower case, with colons
    pub mac: &'a str,
    /// With the prefix length
    pub address: &'a str,
    pub peer_mac: &'a str,
    pub peer_address: &'a str,
    pub instance: &'a str,
    /// The tenant's, as it is before these rules are applied
    pub token: &'a str,
    pub approval_id: &'a str,
    pub project: &'a str,
    pub trusted: bool,
    pub caller_keys: &'a [String],
    pub config: &'a [u8],
    pub settings: &'a [u8],
}

impl Statement<'_> {
    /// Each field with its length before it, as 8 bytes, the highest first. All fields are always
    /// there, in this order, text as UTF-8; `caller_keys` is their number, in decimal, and then
    /// each of them.
    pub fn message(&self) -> Vec<u8> {
        let count = self.caller_keys.len().to_string();
        let mut out = Vec::with_capacity(self.config.len() + self.settings.len() + 1024);
        let mut field = |b: &[u8]| {
            out.extend_from_slice(&(b.len() as u64).to_be_bytes());
            out.extend_from_slice(b);
        };
        for text in [
            DOMAIN,
            self.tenant,
            self.mac,
            self.address,
            self.peer_mac,
            self.peer_address,
            self.instance,
            self.token,
            self.approval_id,
            self.project,
            if self.trusted { "true" } else { "false" },
            &count,
        ] {
            field(text.as_bytes());
        }
        for k in self.caller_keys {
            field(k.as_bytes());
        }
        field(self.config);
        field(self.settings);
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::Value;

    /// Written by test/netns/approval.py, with openssl as the signer.
    fn vectors() -> Vec<Value> {
        let v: Value =
            serde_json::from_str(include_str!("../../../test/netns/approval-vectors.json"))
                .unwrap();
        v["vectors"].as_array().unwrap().clone()
    }

    fn b64(v: &Value) -> Vec<u8> {
        BASE64_STANDARD.decode(v.as_str().unwrap()).unwrap()
    }

    /// The parts of a vector that a statement borrows.
    struct Parts {
        s: Vec<String>,
        caller_keys: Vec<String>,
        config: Vec<u8>,
        settings: Vec<u8>,
        trusted: bool,
    }

    impl Parts {
        fn of(v: &Value) -> Parts {
            let (w, r) = (&v["tenant"], &v["request"]);
            let s = [
                &v["name"],
                &w["mac"],
                &w["address"],
                &w["peer"]["mac"],
                &w["peer"]["address"],
                &r["instance"],
                &r["token"],
                &r["approval_id"],
                &r["project"],
            ];
            Parts {
                s: s.iter().map(|x| x.as_str().unwrap().into()).collect(),
                caller_keys: serde_json::from_value(r["caller_keys"].clone()).unwrap(),
                config: b64(&r["config_base64"]),
                settings: b64(&r["settings_base64"]),
                trusted: r["trusted"].as_bool().unwrap(),
            }
        }

        fn message(&self) -> Vec<u8> {
            Statement {
                tenant: &self.s[0],
                mac: &self.s[1],
                address: &self.s[2],
                peer_mac: &self.s[3],
                peer_address: &self.s[4],
                instance: &self.s[5],
                token: &self.s[6],
                approval_id: &self.s[7],
                project: &self.s[8],
                trusted: self.trusted,
                caller_keys: &self.caller_keys,
                config: &self.config,
                settings: &self.settings,
            }
            .message()
        }
    }

    #[test]
    fn the_vectors_verify() {
        let vs = vectors();
        assert!(vs.len() >= 3);
        for v in vs {
            let m = Parts::of(&v).message();
            let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, v["message_hex"].as_str().unwrap(), "{}", v["what"]);
            let key = Key::parse(v["public_key"].as_str().unwrap()).unwrap();
            assert_eq!(key.to_string(), v["public_key"].as_str().unwrap());
            let sig = b64(&v["request"]["signature_base64"]);
            let other = Key([7; 32]);
            assert_eq!(signer(&[other.clone(), key.clone()], &m, &sig), Some(&key));
            assert_eq!(signer(&[other], &m, &sig), None);
            assert_eq!(signer(&[], &m, &sig), None);
            for n in [0, 1, 63] {
                assert_eq!(signer(std::slice::from_ref(&key), &m, &sig[..n]), None);
            }
            for i in 0..sig.len() {
                let mut bad = sig.clone();
                bad[i] ^= 1;
                assert_eq!(
                    signer(std::slice::from_ref(&key), &m, &bad),
                    None,
                    "byte {i}"
                );
            }
        }
    }

    #[test]
    fn every_field_is_signed_and_none_runs_into_the_next() {
        let v = &vectors()[0];
        let whole = Parts::of(v).message();
        let mut seen = vec![whole];
        let mut add = |change: &dyn Fn(&mut Parts)| {
            let mut p = Parts::of(v);
            change(&mut p);
            let m = p.message();
            assert!(!seen.contains(&m));
            seen.push(m);
        };
        for i in 0..9 {
            add(&|p| p.s[i].push('x'));
            // the last letter goes to the next field
            if i < 8 {
                add(&|p| {
                    let c = p.s[i].pop().unwrap();
                    p.s[i + 1].insert(0, c);
                });
            }
        }
        add(&|p| p.trusted = !p.trusted);
        add(&|p| p.config.push(b'\n'));
        add(&|p| p.settings.push(b'\n'));
        add(&|p| {
            let b = p.config.pop().unwrap();
            p.settings.insert(0, b);
        });
        for keys in [
            &["ab", "c"][..],
            &["a", "bc"],
            &["abc"],
            &["", "abc"],
            &["abc", ""],
        ] {
            add(&|p| p.caller_keys = keys.iter().map(|k| k.to_string()).collect());
        }
    }

    #[test]
    fn keys_that_are_none() {
        let k = |b: [u8; 32]| Key::parse(&Key(b).to_string());
        let mut points = vec![[0u8; 32]; 3];
        points[1][0] = 1;
        // y = -1, the point of order 2
        points[2] = [0xff; 32];
        (points[2][0], points[2][31]) = (0xec, 0x7f);
        for p in points {
            assert!(k(p).unwrap_err().contains("anyone"), "{p:?}");
        }
        for bad in [
            "",
            "ed25519:",
            "ed25519:AAAA",
            "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
            "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo",
            " ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
            "rsa:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
        ] {
            assert!(Key::parse(bad).unwrap_err().contains("base64"), "{bad}");
        }
    }

    #[test]
    fn ids() {
        for good in ["4f4e67c", "sha256:ab/CD@1_2-3.4", &"x".repeat(MAX_ID)] {
            assert!(is_id(good), "{good}");
        }
        for bad in ["", "a b", "a\n", "\u{202e}", "a\"", &"x".repeat(MAX_ID + 1)] {
            assert!(!is_id(bad), "{bad}");
        }
    }
}
