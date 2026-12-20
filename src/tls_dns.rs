use crate::{
    config::{is_blocked_domain, BoxError},
    policy::extract_validated_hostname,
    sandbox::UNBOUND_DOT_PORT,
};

use hickory_resolver::{
    config::{LookupIpStrategy, NameServerConfig, ResolverConfig, ResolverOpts, TlsClientConfig},
    name_server::TokioConnectionProvider,
    proto::xfer::Protocol,
    TokioResolver,
};
use hyper::Uri;
use rustls::{
    pki_types::{pem::PemObject, CertificateDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    ClientConfig, RootCertStore,
};
use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

#[derive(Debug)]
pub struct StaticSniCertResolver(pub HashMap<String, Arc<CertifiedKey>>);

impl ResolvesServerCert for StaticSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?.to_ascii_lowercase();
        let valid = extract_validated_hostname(&sni)?;
        self.0.get(valid).cloned()
    }
}

#[derive(Clone)]
pub struct DotDnssecResolver(pub TokioResolver);

impl tower_service::Service<Uri> for DotDnssecResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let resolver = self.0.clone();
        Box::pin(async move {
            let host = uri.host().ok_or("missing host")?;
            let port = uri.port_u16().unwrap_or(443);
            let lookup = resolver.lookup_ip(host).await?;
            Ok(lookup
                .iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect::<Vec<_>>()
                .into_iter())
        })
    }
}

pub fn build_dot_dnssec_resolver(dot_cert_path: &str) -> Result<DotDnssecResolver, BoxError> {
    let dot_ca = CertificateDer::pem_file_iter(dot_cert_path)?.collect::<Result<Vec<_>, _>>()?;
    let mut dot_roots = RootCertStore::empty();
    for c in dot_ca {
        dot_roots.add(c)?;
    }

    let mut client_cfg = ClientConfig::builder()
        .with_root_certificates(dot_roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"dot".to_vec()];
    let tls_cfg = TlsClientConfig(Arc::new(client_cfg));

    let mut r_cfg = ResolverConfig::new();
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let mut ns = NameServerConfig::new(ip, true, Protocol::Tls);
        ns.port = UNBOUND_DOT_PORT;
        ns.tls_dns_name = Some("localhost".to_string());
        ns.tls_config = Some(tls_cfg.clone());
        r_cfg.add_name_server(ns);
    }

    let mut r_opts = ResolverOpts::default();
    r_opts.validate = true;
    r_opts.authentic_data = true;
    r_opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;

    let resolver = TokioResolver::builder_with_config(r_cfg, TokioConnectionProvider::default())
        .with_options(r_opts)
        .build()?;

    Ok(DotDnssecResolver(resolver))
}

#[derive(Debug)]
pub struct StaticSniCertResolver {
    pub certs: HashMap<String, Arc<CertifiedKey>>,
    pub blocked: Arc<Vec<String>>,
}

impl ResolvesServerCert for StaticSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?.to_ascii_lowercase();
        let valid = extract_validated_hostname(&sni)?;
        if is_blocked_domain(valid, &self.blocked) {
            return None;
        }
        self.certs.get(valid).cloned()
    }
}

impl ResolvesServerCert for StaticSniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?.to_ascii_lowercase();
        let valid = extract_validated_hostname(&sni)?;
        if is_blocked_domain(valid, &self.blocked) {
            return None;
        }
        self.certs.get(valid).cloned()
    }
}
