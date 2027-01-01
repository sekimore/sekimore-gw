//! Tenant rules and the decisions made from them. No IO here: the DNS server and the egress
//! listener call these with what they read from the wire.

pub mod addr;
pub mod domain;
pub mod handler;
pub mod private;
pub mod proxy;
pub mod rules;

pub use addr::{AddressFilter, Standing, parse_cidr};
pub use domain::{AllowList, Pattern, PatternError, normalize_host};
pub use handler::{HandlerKind, bedrock_region};
pub use private::PrivateHost;
pub use proxy::{ProxyHost, ProxyUrl};
pub use rules::{Layer, RuleSet};
