//! Whether what the agent signed is the request, with the permitted key.
//!
//! Ed25519, ECDSA P-256 and P-384, the two kinds of a security key, and RSA of 2048 to 8192 bits.
//! `ring` has no ECDSA P-521 and no RSA of another length, so those keys are refused before.

use ring::digest::{SHA256, digest};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents, UnparsedPublicKey, VerificationAlgorithm,
};

use crate::wire::Reader;

/// `signature` is all of what the agent gave, `data` what it was to sign.
pub(crate) fn is_of(key: &[u8], algorithm: &str, data: &[u8], signature: &[u8]) -> bool {
    check(key, algorithm, data, signature).unwrap_or(false)
}

/// `None` if the key or the signature does not read.
fn check(key: &[u8], algorithm: &str, data: &[u8], signature: &[u8]) -> Option<bool> {
    let mut k = Reader(key);
    let kind = k.string()?;
    let mut s = Reader(signature);
    if s.string()? != algorithm.as_bytes() {
        return None;
    }
    let value = s.string()?;
    let ok = match kind {
        b"ssh-ed25519" => {
            let point = k.string()?;
            verify(&ED25519, point, data, value)
        }
        b"sk-ssh-ed25519@openssh.com" => {
            let (point, application) = (k.string()?, k.string()?);
            let data = by_security_key(application, &mut s, data)?;
            verify(&ED25519, point, &data, value)
        }
        b"sk-ecdsa-sha2-nistp256@openssh.com" => {
            let (_curve, point, application) = (k.string()?, k.string()?, k.string()?);
            let data = by_security_key(application, &mut s, data)?;
            verify(&ECDSA_P256_SHA256_FIXED, point, &data, &pair(value, 32)?)
        }
        b"ecdsa-sha2-nistp256" => {
            let (_curve, point) = (k.string()?, k.string()?);
            verify(&ECDSA_P256_SHA256_FIXED, point, data, &pair(value, 32)?)
        }
        b"ecdsa-sha2-nistp384" => {
            let (_curve, point) = (k.string()?, k.string()?);
            verify(&ECDSA_P384_SHA384_FIXED, point, data, &pair(value, 48)?)
        }
        b"ssh-rsa" => {
            let (e, n) = (k.mpint()?, k.mpint()?);
            let hash = match algorithm {
                "rsa-sha2-256" => &RSA_PKCS1_2048_8192_SHA256,
                "rsa-sha2-512" => &RSA_PKCS1_2048_8192_SHA512,
                _ => return None,
            };
            value.len() == n.len()
                && RsaPublicKeyComponents { n, e }
                    .verify(hash, data, value)
                    .is_ok()
        }
        _ => return None,
    };
    Some(ok && k.is_empty() && s.is_empty())
}

/// Whether signatures of an RSA key can be verified, by the length of its modulus.
pub(crate) fn rsa_size_fits(key: &[u8]) -> bool {
    let mut k = Reader(key);
    let n = k.string().and_then(|_| k.mpint()).and_then(|_| k.mpint());
    // `ring` counts in whole bytes, so it takes some that are a few bits short
    n.is_some_and(|n| (256..=1024).contains(&n.len()) && (n.len() > 256 || n[0] >= 0x80))
}

fn verify(how: &'static dyn VerificationAlgorithm, key: &[u8], data: &[u8], value: &[u8]) -> bool {
    UnparsedPublicKey::new(how, key).verify(data, value).is_ok()
}

/// What a security key signs in place of the data, with the flags and the counter that follow the
/// signature (OpenSSH, PROTOCOL.u2f).
fn by_security_key(application: &[u8], s: &mut Reader<'_>, data: &[u8]) -> Option<Vec<u8>> {
    let mut v = digest(&SHA256, application).as_ref().to_vec();
    v.push(s.byte()?);
    v.extend(s.u32()?.to_be_bytes());
    v.extend(digest(&SHA256, data).as_ref());
    Some(v)
}

/// The two numbers of an ECDSA signature, each filled up to `size` bytes.
fn pair(value: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut r = Reader(value);
    let mut v = Vec::with_capacity(2 * size);
    for _ in 0..2 {
        let n = r.mpint()?;
        v.resize(v.len() + size.checked_sub(n.len())?, 0);
        v.extend(n);
    }
    r.is_empty().then_some(v)
}
