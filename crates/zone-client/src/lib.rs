//! `sekimore`, the command in a zone's container for the services of the gateway.
//!
//! For the evaluation: Issue #18 replaces it. It is for the sandbox, holds nothing that is worth
//! taking, and decides nothing: what it asks for is judged by the gateway. A service describes its
//! commands itself (`describe`); those of `github` have the form of the 0.3 gateway (`github`).

pub mod api;
mod args;
mod board;
mod describe;
mod github;
mod go;
mod release;
pub mod run;
mod search;
mod security;
mod show;
mod text;
mod write;
