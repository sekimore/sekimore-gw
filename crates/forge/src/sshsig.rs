//! SSH signatures of commits and tags (`gpg.format=ssh`), verified here.
//!
//! The container formats are OpenSSH's PROTOCOL.sshsig and RFC 4253 strings. Keys: Ed25519,
//! ECDSA on P-256 and P-384, RSA with SHA-2.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ring::{digest, signature};

const BEGIN: &[u8] = b"-----BEGIN SSH SIGNATURE-----\n";
const END: &[u8] = b"-----END SSH SIGNATURE-----";

/// Why a signature does not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Missing,
    /// A signature is there and this reader cannot make out one signature over one content
    Malformed,
    /// It is a signature of something else
    Wrong,
    /// It holds, and its key is not one of the rules' `signers`
    UnknownKey,
    /// A kind of key or signature this version cannot verify
    Unsupported,
    /// The object is larger than what is kept to verify one
    TooLarge,
    /// The rules did not ask, so nobody looked
    Unchecked,
}

impl Fault {
    /// Reads after "commit 1234 …".
    pub fn why(&self) -> &'static str {
        match self {
            Fault::Missing => "carries no signature",
            Fault::Malformed => "carries a signature that cannot be read",
            Fault::Wrong => "carries a signature that does not match its content",
            Fault::UnknownKey => "is signed by a key that is not in the rules' signers",
            Fault::Unsupported => {
                "is signed in a way the gateway cannot verify (it verifies SSH signatures by Ed25519, ECDSA P-256 or P-384, and RSA keys)"
            }
            Fault::TooLarge => "is too large for the gateway to verify its signature",
            Fault::Unchecked => "has a signature nobody checked",
        }
    }
}

/// The keys whose signatures count, as SSH public key blobs. Empty: any key's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signers(Vec<Vec<u8>>);

impl Signers {
    /// Lines of a `.pub` file: type, base64, and an optional comment.
    pub fn parse(lines: &[String]) -> Result<Self, String> {
        let mut out = Vec::new();
        for l in lines {
            let mut f = l.split_ascii_whitespace();
            let (Some(kind), Some(b64)) = (f.next(), f.next()) else {
                return Err(format!("{l:?} is not an SSH public key"));
            };
            let blob = STANDARD
                .decode(b64)
                .map_err(|_| format!("{l:?} is not an SSH public key"))?;
            match Key::read(&blob) {
                Some(_) if string(&mut &blob[..]) == Some(kind.as_bytes()) => out.push(blob),
                _ => {
                    return Err(format!(
                        "{l:?} is not an SSH public key of a kind the gateway verifies"
                    ));
                }
            }
        }
        Ok(Signers(out))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Each as `ssh-keygen -l` shows it.
    pub fn names(&self) -> impl Iterator<Item = String> + '_ {
        let of = |k: &Vec<u8>| digest::digest(&digest::SHA256, k);
        self.0
            .iter()
            .map(move |k| format!("SHA256:{}", STANDARD_NO_PAD.encode(of(k))))
    }
}

/// Whether `armored` is a signature that counts for `payload`.
pub fn check(payload: &[u8], armored: &[u8], signers: &Signers) -> Result<(), Fault> {
    if !armored.starts_with(BEGIN) {
        let other = [
            &b"-----BEGIN PGP SIGNATURE-----\n"[..],
            b"-----BEGIN SIGNED MESSAGE-----\n",
        ];
        return match other.iter().any(|o| armored.starts_with(o)) {
            true if signers.0.is_empty() => Ok(()),
            true => Err(Fault::Unsupported),
            false => Err(Fault::Malformed),
        };
    }
    let body = armored[BEGIN.len()..]
        .strip_suffix(b"\n")
        .unwrap_or(&armored[BEGIN.len()..]);
    let b64: Vec<u8> = body
        .strip_suffix(END)
        .ok_or(Fault::Malformed)?
        .iter()
        .copied()
        .filter(|&b| b != b'\n')
        .collect();
    let blob = STANDARD.decode(b64).map_err(|_| Fault::Malformed)?;
    let sig = Sig::read(&blob).ok_or(Fault::Malformed)?;
    if sig.namespace != b"git" {
        return Err(Fault::Wrong);
    }
    let alg = match sig.hash {
        b"sha256" => &digest::SHA256,
        b"sha512" => &digest::SHA512,
        _ => return Err(Fault::Unsupported),
    };
    let mut signed = b"SSHSIG".to_vec();
    for part in [
        sig.namespace,
        sig.reserved,
        sig.hash,
        digest::digest(alg, payload).as_ref(),
    ] {
        signed.extend_from_slice(&(part.len() as u32).to_be_bytes());
        signed.extend_from_slice(part);
    }
    let key = Key::read(sig.key).ok_or(Fault::Unsupported)?;
    key.verify(&signed, sig.alg, sig.value)?;
    if signers.0.is_empty() || signers.0.iter().any(|k| k == sig.key) {
        Ok(())
    } else {
        Err(Fault::UnknownKey)
    }
}

/// An RFC 4253 string: four bytes of length, then that many bytes.
fn string<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    let s = buf.get(4..n.checked_add(4)?)?;
    *buf = &buf[4 + n..];
    Some(s)
}

/// A number: a string whose leading zeros do not count.
fn number<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    let s = string(buf)?;
    let zeros = s.iter().take_while(|&&b| b == 0).count();
    Some(&s[zeros..])
}

struct Sig<'a> {
    key: &'a [u8],
    namespace: &'a [u8],
    reserved: &'a [u8],
    hash: &'a [u8],
    alg: &'a [u8],
    value: &'a [u8],
}

impl<'a> Sig<'a> {
    fn read(blob: &'a [u8]) -> Option<Self> {
        let mut b = blob.strip_prefix(b"SSHSIG\0\0\0\x01")?;
        let (key, namespace, reserved, hash) = (
            string(&mut b)?,
            string(&mut b)?,
            string(&mut b)?,
            string(&mut b)?,
        );
        let mut s = string(&mut b)?;
        let (alg, value) = (string(&mut s)?, string(&mut s)?);
        // what follows is a security key's flags and counter, whose key type is not read here
        b.is_empty().then_some(Sig {
            key,
            namespace,
            reserved,
            hash,
            alg,
            value,
        })
    }
}

enum Key<'a> {
    Ed25519(&'a [u8]),
    /// The curve's name, the bytes of one number, the point
    Ecdsa(&'static [u8], usize, &'a [u8]),
    Rsa {
        e: &'a [u8],
        n: &'a [u8],
    },
}

impl<'a> Key<'a> {
    fn read(blob: &'a [u8]) -> Option<Self> {
        let mut b = blob;
        let key = match string(&mut b)? {
            b"ssh-ed25519" => Key::Ed25519(string(&mut b)?),
            b"ecdsa-sha2-nistp256" if string(&mut b)? == b"nistp256" => {
                Key::Ecdsa(b"ecdsa-sha2-nistp256", 32, string(&mut b)?)
            }
            b"ecdsa-sha2-nistp384" if string(&mut b)? == b"nistp384" => {
                Key::Ecdsa(b"ecdsa-sha2-nistp384", 48, string(&mut b)?)
            }
            b"ssh-rsa" => Key::Rsa {
                e: number(&mut b)?,
                n: number(&mut b)?,
            },
            _ => return None,
        };
        b.is_empty().then_some(key)
    }

    fn verify(&self, signed: &[u8], alg: &[u8], value: &[u8]) -> Result<(), Fault> {
        let ok = match self {
            Key::Ed25519(k) if alg == b"ssh-ed25519" => {
                signature::UnparsedPublicKey::new(&signature::ED25519, k).verify(signed, value)
            }
            Key::Ecdsa(name, len, point) if alg == *name => {
                // SSH writes two numbers; the verifier wants both at full length
                let mut v = value;
                let (r, s) = (
                    number(&mut v).ok_or(Fault::Malformed)?,
                    number(&mut v).ok_or(Fault::Malformed)?,
                );
                if !v.is_empty() || r.len() > *len || s.len() > *len {
                    return Err(Fault::Malformed);
                }
                let mut fixed = vec![0u8; 2 * len];
                fixed[len - r.len()..*len].copy_from_slice(r);
                fixed[2 * len - s.len()..].copy_from_slice(s);
                let alg = if *len == 32 {
                    &signature::ECDSA_P256_SHA256_FIXED
                } else {
                    &signature::ECDSA_P384_SHA384_FIXED
                };
                signature::UnparsedPublicKey::new(alg, point).verify(signed, &fixed)
            }
            Key::Rsa { e, n } => {
                let alg = match alg {
                    b"rsa-sha2-256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                    b"rsa-sha2-512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                    _ => return Err(Fault::Unsupported),
                };
                signature::RsaPublicKeyComponents { n, e }.verify(alg, signed, value)
            }
            _ => return Err(Fault::Malformed),
        };
        ok.map_err(|_| Fault::Wrong)
    }
}
