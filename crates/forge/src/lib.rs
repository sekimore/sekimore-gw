//! The forge relay's decisions: what a zone may do on a git forge with a person's authority.
//!
//! No IO here. A caller reads the zone's request, asks this crate, and sends upstream only what
//! it was given back:
//!
//! - [`rules::Forge`] holds the approved rules of one forge host. Only it makes an
//!   [`rules::Authorized`] or a [`rules::GitAuthorized`], and everything that leads upstream
//!   takes one of them, so a forgotten check does not compile.
//! - [`api::Exchange`] takes a call of the forge's API through to its answer, whatever the forge has
//!   to be asked on the way.
//! - [`git_http::GitRequest`] recognises a request of git's smart HTTP protocol.
//! - [`push::PushJudge`] takes the body of a push as it streams in and hands out the bytes that
//!   may go on. The end of the pack stays back until the verdict, and git accepts no pack without
//!   its end, so a refused push changes nothing upstream.
//!
//! Which tenant is asking is not a question for this crate: the caller picks the rules by the
//! wire a request came in on.

pub mod advert;
pub mod api;
mod asked;
pub mod git_http;
pub mod object;
pub mod oid;
pub mod pack;
pub mod permission;
pub mod pktline;
pub mod push;
pub mod relay;
pub mod rules;
pub mod sshsig;

pub use asked::Asked;
pub use oid::Oid;
pub use rules::Denied;
