//! The per-tenant DNS: a name in the tenant's allow list is resolved upstream from the
//! service's own namespace and answered with the IPv4 addresses that may be reached; every
//! other name gets NXDOMAIN.

pub mod answer;
pub mod cache;
pub mod upstream;
pub mod wire;
