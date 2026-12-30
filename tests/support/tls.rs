//! A test authority, client leaves, and the REAL routes on a TLS listener, so
//! a gate test receives the caller's name from a verified handshake. Shared
//! by `tests/heat.rs` (M15) and `tests/heat_targets.rs` (M27), the two verbs
//! behind the `heat-caller` gate (ADR-1834).

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use tokio_stream::wrappers::TcpListenerStream;
use yadgar_memory::serve;
use yadgar_memory::service::{self, Memory};

/// A test authority and the server certificate it issued for `localhost`.
pub struct Pki {
    ca: CertifiedIssuer<'static, KeyPair>,
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// A client leaf, PEM.
pub struct Leaf {
    pub cert_pem: String,
    pub key_pem: String,
    /// The leaf as a peer receives it in the handshake.
    pub cert_der: Vec<u8>,
}

pub const SERVED_NAME: &str = "localhost";

pub fn pki() -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-memory heat-caller test authority",
    );
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![SERVED_NAME.to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params
        .distinguished_name
        .push(DnType::CommonName, SERVED_NAME);
    let cert = params.signed_by(&key, &ca).unwrap();
    Pki {
        ca_pem: ca.pem(),
        ca,
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

impl Pki {
    /// A `clientAuth` leaf with common name `cn`, issued by this authority.
    pub fn leaf(&self, cn: &str) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.distinguished_name.push(DnType::CommonName, cn);
        let cert = params.signed_by(&key, &self.ca).unwrap();
        Leaf {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            cert_der: cert.der().to_vec(),
        }
    }
}

/// A PEM on disk that deletes itself: `ServerTls` takes paths (D80).
pub struct TempPem(pub PathBuf);

impl TempPem {
    pub fn with(contents: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "yadgar-memory-heat-{}-{}.pem",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        Self(path)
    }
}

impl Drop for TempPem {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The listener's limits at the chart defaults, through the shipped seam.
fn limits() -> serve::ServerLimits {
    let vars = [
        ("LISTEN_MAX_CONCURRENT_STREAMS", "256"),
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", "30"),
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", "10"),
        ("LISTEN_MAX_HEADER_LIST_BYTES", "16384"),
        ("LISTEN_MAX_CONNECTION_AGE_SECS", "1800"),
    ];
    serve::limits_from_lookup(|key| {
        vars.iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
    })
    .expect("the chart defaults are valid")
}

/// The real routes (`service::routes`, as the pod serves them) over `memory`,
/// on a TLS listener with client authentication `mode`, on 127.0.0.1. The
/// PEM files are returned so they outlive the server's boot.
pub async fn serve_tls(memory: Memory, p: &Pki, mode: &str) -> (u16, [TempPem; 3]) {
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&p.ca_pem);
    let vars = [
        ("LISTEN_TLS_ENABLED", "1".to_string()),
        ("LISTEN_TLS_CERT_FILE", cert.0.display().to_string()),
        ("LISTEN_TLS_KEY_FILE", key.0.display().to_string()),
        ("LISTEN_TLS_CLIENT_AUTH", mode.to_string()),
        ("LISTEN_TLS_CLIENT_CA_FILE", ca.0.display().to_string()),
    ];
    let tls = serve::from_lookup(|k| {
        vars.iter()
            .find(|(name, _)| *name == k)
            .map(|(_, v)| v.clone())
    })
    .expect("a complete configuration")
    .expect("TLS is on");
    let mut builder = serve::builder(Some(&tls), &limits()).expect("a usable identity");
    let router = service::routes(&mut builder, memory);
    let (listener, addr) = super::fake_db::loopback().await;
    tokio::spawn(async move {
        let _ = router
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    (addr.port(), [cert, key, ca])
}
