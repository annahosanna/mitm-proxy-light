use crate::{config::BoxError, policy::extract_validated_hostname};
use hickory_resolver::TokioResolver;
use hyper::Uri;
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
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
