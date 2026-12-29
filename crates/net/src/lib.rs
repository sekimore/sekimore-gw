//! The tenant's network namespace, its wire interface and the built-in wire guard.
//!
//! `ip` (iproute2) and `nft` (nftables) are run as programs, not linked.

pub mod guard;
pub mod netns;
pub mod sock;
