mod config;
mod policy;
mod sandbox;
mod server;
mod tls_dns;

use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::TokioExecutor,
};
use rustls::ServerConfig;
use std::{collections::HashSet, env, sync::Arc};
use tokio::{sync::Semaphore, task::JoinHandle};
use tokio_rustls::TlsAcceptor;

use config::{load_config_and_certs, BoxError};
use sandbox::{bind_pinned_interface, lockdown_sandbox};
use server::{run_accept_loop, UpstreamClient};
use tls_dns::{build_dot_dnssec_resolver, StaticSniCertResolver};

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| "Failed to install default rustls ring provider")?;

    let seccomp_log_only = env::var("PROXY_SECCOMP_LOG")
        .map(|v| v == "1")
        .unwrap_or(false);
    let (limits, listen_cfgs, rules_map, certs_map) =
        load_config_and_certs("/etc/proxy/providers.toml", "/etc/ssl/proxy")?;
    let rules = Arc::new(rules_map);

    let mut srv_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(StaticSniCertResolver(certs_map)));
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    let dot_resolver = build_dot_dnssec_resolver("/etc/ssl/unbound/dot.crt")?;
    let mut http = HttpConnector::new_with_resolver(dot_resolver);
    http.enforce_http(false);
    let https = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_only()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);
    let client: UpstreamClient = Client::builder(TokioExecutor::new()).build(https);

    let mut listeners = Vec::with_capacity(listen_cfgs.len());
    let mut bound_ports = HashSet::new();
    for l in &listen_cfgs {
        listeners.push(bind_pinned_interface(
            l.addr,
            &l.interface,
            limits.listen_backlog,
        )?);
        bound_ports.insert(l.addr.port());
    }
    let ports_vec: Vec<u16> = bound_ports.into_iter().collect();

    lockdown_sandbox(&ports_vec, seccomp_log_only)?;

    let conn_limit = Arc::new(Semaphore::new(limits.max_concurrent_conns));
    let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(listeners.len());
    for listener in listeners {
        handles.push(tokio::spawn(run_accept_loop(
            listener,
            acceptor.clone(),
            client.clone(),
            rules.clone(),
            conn_limit.clone(),
            limits,
        )));
    }

    for h in handles {
        let _ = h.await;
    }
    Ok(())
}
