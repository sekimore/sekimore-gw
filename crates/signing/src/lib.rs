//! What a zone may ask of the ssh-agent of a person: signatures of git, with one key.
//!
//! The key stays in the agent on the host. Between the zone and that agent stands this filter,
//! which takes the messages of the ssh-agent protocol (draft-ietf-sshm-ssh-agent) and lets two
//! through:
//!
//! | Message | Answer |
//! |---|---|
//! | list the identities | the one permitted key, if the agent has it, without its comment |
//! | sign | only with that key, if its signatures can be verified here, only an SSHSIG blob of the namespace `git`, only SHA-256 or SHA-512, only flags that fit the key |
//! | anything else | `SSH_AGENT_FAILURE`; nothing reaches the agent |
//!
//! No IO and no clock: whoever moves the bytes calls [`Filter::request`] with what the zone sent,
//! [`Request::to_agent`] for what to send on, and [`Filter::reply`] for what goes back. Neither
//! direction passes a message on as it came: both are written anew from the parts that were
//! checked. So the same filter can stand twice, in the gateway and again on the host, which need
//! not trust the gateway's virtual machine.
//!
//! A signature goes back only if it verifies as one of the permitted key over this very request, so
//! the record of the request is true for it. Two kinds of key cannot be verified here and are
//! refused: ECDSA P-521, and RSA of less than 2048 or more than 8192 bits.
//!
//! The answers of the agent have no number that ties them to a request. So whoever moves the bytes
//! sends one request at a time, and closes the connection to the agent when an answer does not come
//! in time or does not fit: on the same connection the late answer would be taken for that to the
//! next request, and refused, and so would be all that follow.
//!
//! # Why this is no login
//!
//! What a client signs to log in over SSH begins with the length of the session id, four bytes. An
//! SSHSIG blob begins with the letters `SSHSIG`, as a length more than 1.3 GB. No data is both, so
//! no signature from here opens an SSH server, even one that knows the same key. The namespace is in
//! what is signed: a signature for `git` does not verify as one of a file or an e-mail.
//!
//! # What the filter cannot see
//!
//! An SSHSIG blob has the hash of what is signed, not the content. Neither this filter nor the
//! agent nor a question to the person can tell what it is: a commit or a tag, of which project,
//! with which author and date. So who controls the zone can have signed, in the name of the person:
//!
//! - any commit, also one for another repository, with any author and any date, and any tag, such as
//!   that of a release; and the certificate of a signed push (`git push --signed`)
//! - to use where the zone itself may not write: it hands the signed object to someone who may, by
//!   any way out that the zone has. A forge then shows it as verified
//! - now, for use later. A signature has no end; only taking the key off the forge or off the lists
//!   of allowed signers ends its worth, and that of the honest ones with it
//!
//! It cannot take the key, log in with it, sign once the stream is closed, or sign with another of
//! the person's keys, or learn that there are others.
//!
//! A verified signature of this key therefore says "made in a zone of this person", not "seen by
//! this person". Use a key for this alone, and do not let a signature by itself permit a release.
//!
//! What helps afterwards is a record of each signature with its hash ([`Signing::digest`]). The
//! hash of a commit or a tag can be computed again from the object without its signature, so each
//! signature in a repository can be held against the records, and a record that fits no known
//! object is one made for elsewhere. The record cannot name the kind of object, for the reason above.

mod verify;
mod wire;

use std::fmt;

use base64::Engine;
use base64::prelude::BASE64_STANDARD_NO_PAD;

use wire::{Reader, put_string};

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;

const MAGIC: &[u8] = b"SSHSIG";
const NAMESPACE: &[u8] = b"git";
const PREFIX: &str = "SHA256:";
/// Shown in place of the comment the person gave the key, often a name and a machine.
const COMMENT: &[u8] = b"signing";

/// The longest message to take from a zone. A request to sign with an RSA key of 16384 bits, the
/// longest OpenSSH makes, has 2.3 KB.
pub const MAX_REQUEST: usize = 4 * 1024;
/// The longest answer to take from the agent, as OpenSSH has it: an agent may hold many keys.
pub const MAX_REPLY: usize = 256 * 1024;

/// The answer to everything that is refused or fails. The protocol has no room for a reason.
pub const REFUSAL: &[u8] = &[FAILURE];

/// The length of the message that follows these four bytes, or `None` if it is empty or longer
/// than `max`: close the connection then, as where the next message begins is not known.
pub fn frame_len(header: [u8; 4], max: usize) -> Option<usize> {
    let n = usize::try_from(u32::from_be_bytes(header)).ok()?;
    (1..=max).contains(&n).then_some(n)
}

/// The message with its length before it, as it goes over a stream.
pub fn framed(message: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + message.len());
    put_string(&mut v, message);
    v
}

/// The fingerprint of a public key, written `SHA256:` and base64 as `ssh-keygen -l` prints it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn parse(s: &str) -> Result<Fingerprint, &'static str> {
        s.strip_prefix(PREFIX)
            .and_then(|b| BASE64_STANDARD_NO_PAD.decode(b).ok())
            .and_then(|b| b.try_into().ok())
            .map(Fingerprint)
            .ok_or("is not SHA256: and 43 characters of base64, as ssh-keygen -l prints it")
    }

    /// Of a public key as the protocol carries it.
    pub fn of(key: &[u8]) -> Fingerprint {
        let d = ring::digest::digest(&ring::digest::SHA256, key);
        let mut b = [0; 32];
        b.copy_from_slice(d.as_ref());
        Fingerprint(b)
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", BASE64_STANDARD_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The hash in an SSHSIG blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha512,
}

impl Hash {
    pub fn name(self) -> &'static str {
        match self {
            Hash::Sha256 => "sha256",
            Hash::Sha512 => "sha512",
        }
    }

    fn len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha512 => 64,
        }
    }
}

/// Why a message goes no further. The text is ours and holds nothing the zone sent but a number,
/// so it can go into a record as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Malformed,
    /// A message that neither lists nor signs, by its number in the protocol.
    NotAllowed(u8),
    OtherKey,
    KeyType,
    Flags(u32),
    /// Not an SSHSIG blob: a login, for example.
    NotSshsig,
    Namespace,
    SshsigFields,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Malformed => write!(f, "not a well-formed message"),
            Refused::NotAllowed(n) => {
                let what = match n {
                    17 | 25 => "add a key",
                    18 => "remove a key",
                    19 => "remove all keys",
                    20 | 26 => "add keys of a smartcard",
                    21 => "remove keys of a smartcard",
                    22 => "lock the agent",
                    23 => "unlock the agent",
                    27 => "an extension",
                    _ => "unknown",
                };
                write!(f, "message {n} ({what}): only listing and signing")
            }
            Refused::OtherKey => write!(f, "another key than the permitted one"),
            Refused::KeyType => write!(
                f,
                "a type of key that is not supported: use Ed25519, ECDSA P-256 or P-384, or RSA of 2048 to 8192 bits"
            ),
            Refused::Flags(n) => write!(f, "flags {n} do not fit the key"),
            Refused::NotSshsig => write!(f, "not data in the SSH signature format"),
            Refused::Namespace => write!(f, "another namespace than git"),
            Refused::SshsigFields => write!(f, "not a well-formed SSH signature request"),
        }
    }
}

/// Why there is nothing to hand on of the agent's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// The agent said no: the person declined, the agent is locked or the key is gone.
    Declined,
    /// The answer is not one to this request. Close the connection to the agent.
    Unexpected,
    /// A signature, but not of the permitted key over this request. Close the connection too.
    Signature,
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Failed::Declined => "the agent declined",
            Failed::Unexpected => "the agent's answer does not fit the request",
            Failed::Signature => "the agent's signature is not one of the key over the request",
        })
    }
}

/// A signature that was asked for and may be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signing {
    key: Vec<u8>,
    flags: u32,
    /// The name of the algorithm the signature has to have.
    algorithm: String,
    hash: Hash,
    digest: Vec<u8>,
}

impl Signing {
    pub fn hash(&self) -> Hash {
        self.hash
    }

    /// The hash of what is signed: for a commit or a tag, of the object without its signature.
    pub fn digest(&self) -> &[u8] {
        &self.digest
    }

    /// What the agent signs.
    fn data(&self) -> Vec<u8> {
        let mut v = MAGIC.to_vec();
        put_string(&mut v, NAMESPACE);
        put_string(&mut v, b"");
        put_string(&mut v, self.hash.name().as_bytes());
        put_string(&mut v, &self.digest);
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    List,
    Sign(Signing),
}

impl Request {
    /// The message for the agent (without a length before it).
    pub fn to_agent(&self) -> Vec<u8> {
        match self {
            Request::List => vec![REQUEST_IDENTITIES],
            Request::Sign(s) => {
                let mut v = vec![SIGN_REQUEST];
                put_string(&mut v, &s.key);
                put_string(&mut v, &s.data());
                v.extend(s.flags.to_be_bytes());
                v
            }
        }
    }
}

/// What to send back to the zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The message, without a length before it.
    pub message: Vec<u8>,
    /// For a list: whether the agent has the permitted key. An agent that is locked shows none.
    pub has_key: bool,
}

/// The filter for one permitted key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Filter {
    key: Fingerprint,
}

impl Filter {
    pub fn new(key: Fingerprint) -> Filter {
        Filter { key }
    }

    pub fn key(&self) -> Fingerprint {
        self.key
    }

    /// Judges a message from the zone (without its length). What is refused gets [`REFUSAL`].
    pub fn request(&self, message: &[u8]) -> Result<Request, Refused> {
        let mut r = Reader(message);
        match r.byte().ok_or(Refused::Malformed)? {
            REQUEST_IDENTITIES if r.is_empty() => Ok(Request::List),
            REQUEST_IDENTITIES => Err(Refused::Malformed),
            SIGN_REQUEST => self.sign(r).map(Request::Sign),
            n => Err(Refused::NotAllowed(n)),
        }
    }

    fn sign(&self, mut r: Reader<'_>) -> Result<Signing, Refused> {
        let (Some(key), Some(data), Some(flags), true) =
            (r.string(), r.string(), r.u32(), r.is_empty())
        else {
            return Err(Refused::Malformed);
        };
        if Fingerprint::of(key) != self.key {
            return Err(Refused::OtherKey);
        }
        let algorithm = algorithm(key, flags)?;
        let mut d = Reader(data.strip_prefix(MAGIC).ok_or(Refused::NotSshsig)?);
        let (Some(namespace), Some(reserved), Some(hash), Some(digest), true) =
            (d.string(), d.string(), d.string(), d.string(), d.is_empty())
        else {
            return Err(Refused::SshsigFields);
        };
        if namespace != NAMESPACE {
            return Err(Refused::Namespace);
        }
        let hash = match hash {
            b"sha256" => Hash::Sha256,
            b"sha512" => Hash::Sha512,
            _ => return Err(Refused::SshsigFields),
        };
        if !reserved.is_empty() || digest.len() != hash.len() {
            return Err(Refused::SshsigFields);
        }
        Ok(Signing {
            key: key.to_vec(),
            flags,
            algorithm,
            hash,
            digest: digest.to_vec(),
        })
    }

    /// Judges the agent's answer (without its length) to `request`. What failed gets [`REFUSAL`].
    pub fn reply(&self, request: &Request, message: &[u8]) -> Result<Reply, Failed> {
        let mut r = Reader(message);
        match (request, r.byte()) {
            (_, Some(FAILURE)) => Err(Failed::Declined),
            (Request::List, Some(IDENTITIES_ANSWER)) => {
                let key = self.find(r).ok_or(Failed::Unexpected)?;
                let mut message = vec![IDENTITIES_ANSWER];
                message.extend(u32::from(key.is_some()).to_be_bytes());
                if let Some(key) = key {
                    put_string(&mut message, key);
                    put_string(&mut message, COMMENT);
                }
                Ok(Reply {
                    message,
                    has_key: key.is_some(),
                })
            }
            (Request::Sign(s), Some(SIGN_RESPONSE)) => {
                let signature = r.string().filter(|_| r.is_empty());
                let signature = signature.ok_or(Failed::Unexpected)?;
                if !verify::is_of(&s.key, &s.algorithm, &s.data(), signature) {
                    return Err(Failed::Signature);
                }
                let mut message = vec![SIGN_RESPONSE];
                put_string(&mut message, signature);
                Ok(Reply {
                    message,
                    has_key: true,
                })
            }
            _ => Err(Failed::Unexpected),
        }
    }

    /// The permitted key in a list of identities, if it is a type that can sign here. `None` if
    /// the list does not read.
    fn find<'a>(&self, mut r: Reader<'a>) -> Option<Option<&'a [u8]>> {
        let mut found = None;
        for _ in 0..r.u32()? {
            let key = r.string()?;
            r.string()?;
            if Fingerprint::of(key) == self.key && key_type(key).is_some() {
                found = Some(key);
            }
        }
        r.is_empty().then_some(found)
    }
}

/// The type a key names itself as, if it is one that can sign here. Not DSA (SHA-1 only), no
/// certificate, and none whose signatures cannot be verified.
fn key_type(key: &[u8]) -> Option<&'static str> {
    let name = Reader(key).string()?;
    [
        "ssh-ed25519",
        "sk-ssh-ed25519@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-rsa",
    ]
    .into_iter()
    .find(|t| t.as_bytes() == name)
    .filter(|t| *t != "ssh-rsa" || verify::rsa_size_fits(key))
}

/// The algorithm of the signature. Flags choose the hash for RSA; without one it would be SHA-1.
fn algorithm(key: &[u8], flags: u32) -> Result<String, Refused> {
    let name = match (key_type(key).ok_or(Refused::KeyType)?, flags) {
        ("ssh-rsa", RSA_SHA2_256) => "rsa-sha2-256",
        ("ssh-rsa", RSA_SHA2_512) => "rsa-sha2-512",
        ("ssh-rsa", _) => return Err(Refused::Flags(flags)),
        (t, 0) => t,
        _ => return Err(Refused::Flags(flags)),
    };
    Ok(name.to_string())
}

#[cfg(test)]
mod tests;
