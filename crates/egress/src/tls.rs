//! TLS for the names whose requests are judged: a CA for each tenant, the certificates it signs,
//! and the checks of the real server's certificate.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::client::Resumption;
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

/// The certificates Debian's `ca-certificates` keeps, with those the operator added to them.
pub const SYSTEM_ROOTS: &str = "/etc/ssl/certs/ca-certificates.crt";

const DAY: Duration = Duration::from_secs(24 * 3600);
/// The clock of a zone may be behind.
const BACK: Duration = DAY;
const CA_DAYS: u32 = 3650;
/// Clients refuse a server's certificate that is good for long.
const LEAF_DAYS: u32 = 90;
/// A new one is made well before the old one ends.
const RENEW: Duration = Duration::from_secs(30 * 24 * 3600);

fn other(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Deprecated in rustls for having no post-quantum key exchange. The other providers bring a C
/// library of their own.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// One tenant's CA. The keys are in memory only, there is no way to read them from it, and the
/// next making of the tenant has another CA.
pub struct Ca {
    issuer: CertifiedIssuer<'static, KeyPair>,
    /// The one key of all the certificates it signs
    key: KeyPair,
    made: Mutex<HashMap<String, (SystemTime, Arc<ServerConfig>)>>,
}

impl Ca {
    /// `tenant`: for people who look at the certificate.
    pub fn new(tenant: &str) -> Result<Ca, String> {
        let mut p = params(CA_DAYS);
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().map_err(other)?;
        // the name says which one it is where a store has several
        let id: String = p
            .key_identifier(&key)
            .iter()
            .take(4)
            .map(|b| format!("{b:02x}"))
            .collect();
        p.distinguished_name
            .push(DnType::CommonName, format!("sekimore-gw {tenant} {id}"));
        Ok(Ca {
            issuer: CertifiedIssuer::self_signed(p, key).map_err(other)?,
            key: KeyPair::generate().map_err(other)?,
            made: Mutex::default(),
        })
    }

    /// The certificate (not the key), for the zone to trust.
    pub fn pem(&self) -> String {
        let b = STANDARD.encode(self.issuer.der());
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for l in b.as_bytes().chunks(64) {
            out.push_str(&String::from_utf8_lossy(l));
            out.push('\n');
        }
        out + "-----END CERTIFICATE-----\n"
    }

    /// What answers TLS as `name`, which the rules have a handler for: so there are only as many
    /// as the rules have names.
    pub fn server(&self, name: &str) -> Result<Arc<ServerConfig>, String> {
        let now = SystemTime::now();
        let mut made = self.made.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((until, c)) = made.get(name) {
            if *until > now + RENEW {
                return Ok(c.clone());
            }
        }
        let c = Arc::new(self.make(name)?);
        made.insert(name.into(), (now + DAY * LEAF_DAYS, c.clone()));
        Ok(c)
    }

    fn make(&self, name: &str) -> Result<ServerConfig, String> {
        let mut p = params(LEAF_DAYS);
        p.subject_alt_names = vec![rcgen::SanType::DnsName(name.try_into().map_err(other)?)];
        p.use_authority_key_identifier_extension = true;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = p.signed_by(&self.key, &self.issuer).map_err(other)?;
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(self.key.serialize_der()));
        let mut c = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(other)?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .map_err(other)?;
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(c)
    }
}

fn params(days: u32) -> CertificateParams {
    let now = SystemTime::now();
    let mut p = CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.not_before = (now - BACK).into();
    p.not_after = (now + DAY * days).into();
    p
}

/// Checks a real server's certificate against the certificates in the file `roots`.
pub fn client(roots: &Path) -> Result<Arc<ClientConfig>, String> {
    client_with(roots, None)
}

/// The same, with the certificates in `more` (PEM) besides.
pub fn client_with(roots: &Path, more: Option<&[u8]>) -> Result<Arc<ClientConfig>, String> {
    let at = |e: &dyn std::fmt::Display| format!("{}: {e}", roots.display());
    let mut store = RootCertStore::empty();
    // one that this TLS library cannot use is left out, as others do
    let mut add = |pem: &[u8]| {
        let all = CertificateDer::pem_slice_iter(pem).filter_map(Result::ok);
        store.add_parsable_certificates(all).0
    };
    let own = more.map(&mut add);
    if own == Some(0) {
        return Err("no certificate in it that can be used (PEM)".into());
    }
    match std::fs::read(roots) {
        Ok(pem) if add(&pem) > 0 || own.is_some() => {}
        Ok(_) => return Err(at(&"no certificates in it")),
        Err(e) if own.is_none() => return Err(at(&e)),
        Err(_) => {}
    }
    let mut c = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(other)?
        .with_root_certificates(store)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    // it would tell a server that two tenants are behind one gateway
    c.resumption = Resumption::disabled();
    Ok(Arc::new(c))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, ServerConnection};

    /// Handshakes in memory; the error is the client's.
    fn shake(ca: &Ca, trusted: &Ca, name: &str, asks: &'static str) -> Result<(), rustls::Error> {
        let mut store = RootCertStore::empty();
        store.add(trusted.issuer.der().clone()).unwrap();
        let c = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(store)
            .with_no_client_auth();
        let mut c =
            ClientConnection::new(Arc::new(c), ServerName::try_from(asks).unwrap()).unwrap();
        let mut s = ServerConnection::new(ca.server(name).unwrap()).unwrap();
        while c.is_handshaking() {
            let mut b = Vec::new();
            c.write_tls(&mut b).unwrap();
            s.read_tls(&mut &b[..]).unwrap();
            s.process_new_packets().unwrap();
            let mut b = Vec::new();
            s.write_tls(&mut b).unwrap();
            c.read_tls(&mut &b[..]).unwrap();
            c.process_new_packets()?;
        }
        Ok(())
    }

    #[test]
    fn a_ca_is_good_for_its_own_tenant_and_the_name_asked_for() {
        let (a, b) = (Ca::new("a").unwrap(), Ca::new("b").unwrap());
        shake(&a, &a, "api.example", "api.example").unwrap();
        assert!(shake(&a, &b, "api.example", "api.example").is_err());
        assert!(shake(&a, &a, "api.example", "other.example").is_err());
        assert_ne!(a.pem(), b.pem());
    }

    #[test]
    fn one_certificate_for_each_name() {
        let a = Ca::new("a").unwrap();
        let first = a.server("api.example").unwrap();
        assert!(Arc::ptr_eq(&first, &a.server("api.example").unwrap()));
        assert!(!Arc::ptr_eq(&first, &a.server("b.example").unwrap()));
    }

    #[test]
    fn only_the_certificate_is_given_out() {
        let pem = Ca::new("a").unwrap().pem();
        assert_eq!(pem.matches("-----BEGIN ").count(), 1);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        let n = CertificateDer::pem_slice_iter(pem.as_bytes()).count();
        assert_eq!(n, 1);
    }

    #[test]
    fn roots_that_are_not_there_are_an_error() {
        assert!(client(Path::new("/nonexistent")).is_err());
        assert!(client(Path::new("/dev/null")).is_err());
    }
}
