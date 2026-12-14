mod config;
mod policy;
mod sandbox;
mod tls_dns;

use std::{
    collections::{HashMap, HashSet},
    env,
    fs::File,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use hickory_resolver::{
    config::{NameServerConfig, ResolverConfig, ResolverOpts},
    name_server::TokioConnectionProvider,
    proto::xfer::Protocol,
    TokioResolver,
};
use http_body_util::{combinators::BoxBody, BodyExt, Limited};
use hyper::{body::{Bytes, Incoming}, service::service_fn, Request, StatusCode};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinHandle, time::timeout};
use tokio_rustls::TlsAcceptor;

use config::{load_config_and_certs, BoxError, LimitsConfig, ProviderRule};
use policy::{authorize_and_rewrite, extract_validated_hostname, reject};
use sandbox::{bind_pinned_interface, lockdown_sandbox, UNBOUND_DOT_PORT};
use tls_dns::{DotDnssecResolver, StaticSniCertResolver};

type UpstreamClient = Client<HttpsConnector<HttpConnector<DotDnssecResolver>>, BoxBody<Bytes, BoxError>>;

async fn run_accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    client: UpstreamClient,
    rules: Arc<HashMap<String, ProviderRule>>,
    conn_limit: Arc<Semaphore>,
    limits: LimitsConfig,
) {
    let handshake_timeout = Duration::from_secs(limits.handshake_timeout_secs);
    let upstream_timeout = Duration::from_secs(limits.upstream_header_timeout_secs);
    let max_body_bytes = limits.max_body_bytes;

    loop {
        let Ok((stream, _)) = listener.accept().await else { continue; };
        let Ok(permit) = conn_limit.clone().try_acquire_owned() else { continue; };

        let (acceptor, client, rules) = (acceptor.clone(), client.clone(), rules.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls)) = timeout(handshake_timeout, acceptor.accept(stream)).await else { return; };

            let Some(sni_raw) = tls.get_ref().1.server_name() else { return; };
            let Some(sni_host) = extract_validated_hostname(sni_raw) else { return; };
            let negotiated_sni = sni_host.to_ascii_lowercase();

            let svc = service_fn(move |req: Request<Incoming>| {
                let (client, rules, negotiated_sni) = (client.clone(), rules.clone(), negotiated_sni.clone());
                async move {
                    let (mut parts, incoming_body) = req.into_parts();
                    if let Err(resp) = authorize_and_rewrite(&mut parts, &negotiated_sni, &rules, max_body_bytes) {
                        return Ok::<_, BoxError>(resp);
                    }

                    let bounded_body = Limited::new(incoming_body, max_body_bytes)
                        .map_err(|e| -> BoxError { e })
                        .boxed();
                    let out_req = Request::from_parts(parts, bounded_body);

                    match timeout(upstream_timeout, client.request(out_req)).await {
                        Ok(Ok(mut res)) => {
                            res.headers_mut().remove("alt-svc");
                            Ok(res.map(|b| b.map_err(|e| -> BoxError { Box::new(e) }).boxed()))
                        }
                        Ok(Err(_)) => Ok(reject(StatusCode::BAD_GATEWAY, "Upstream connection failed\n")),
                        Err(_) => Ok(reject(StatusCode::GATEWAY_TIMEOUT, "Upstream timed out\n")),
                    }
                }
            });

            let _ = Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls), svc).await;
        });
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| "Failed to install default rustls ring provider")?;

    let seccomp_log_only = env::var("PROXY_SECCOMP_LOG").map(|v| v == "1").unwrap_or(false);
    let (limits, listen_cfgs, rules_map, certs_map) = load_config_and_certs("/etc/proxy/providers.toml", "/etc/ssl/proxy")?;
    let rules = Arc::new(rules_map);

    let dot_ca = rustls_pemfile::certs(&mut BufReader::new(File::open("/etc/ssl/unbound/dot.crt")?))
        .collect::<Result<Vec<_>, _>>()?;

    let mut srv_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(StaticSniCertResolver(certs_map)));
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    let mut dot_roots = RootCertStore::empty();
    for c in dot_ca { dot_roots.add(c)?; }
    let mut ns = NameServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), UNBOUND_DOT_PORT), Protocol::Tls);
    ns.tls_dns_name = Some("localhost".to_string());
    ns.tls_config = Some(Arc::new(ClientConfig::builder().with_root_certificates(dot_roots).with_no_client_auth()));

    let mut r_cfg = ResolverConfig::new();
    r_cfg.add_name_server(ns);
    let mut r_opts = ResolverOpts::default();
    r_opts.validate = true;
    r_opts.authentic_data = true;
    let resolver = TokioResolver::builder_with_config(r_cfg, TokioConnectionProvider::default())
        .with_options(r_opts)
        .build();

    let mut http = HttpConnector::new_with_resolver(DotDnssecResolver(resolver));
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
        listeners.push(bind_pinned_interface(l.addr, &l.interface, limits.listen_backlog)?);
        bound_ports.insert(l.addr.port());
    }
    let ports_vec: Vec<u16> = bound_ports.into_iter().collect();

    lockdown_sandbox(&ports_vec, seccomp_log_only)?;

    let conn_limit = Arc::new(Semaphore::new(limits.max_concurrent_conns));
    let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(listeners.len());
    for listener in listeners {
        handles.push(tokio::spawn(run_accept_loop(
            listener, acceptor.clone(), client.clone(), rules.clone(), conn_limit.clone(), limits,
        )));
    }

    for h in handles { let _ = h.await; }
    Ok(())
}

fn bind_pinned_interface(addr: SocketAddr, iface: &str, backlog: i32) -> Result<TcpListener, BoxError> {
if addr.ip().is_unspecified() {
return Err(format!("Refusing wildcard bind address {addr}; specify a concrete IP").into());
}
if addr.port() < 1024 {
return Err(format!("Refusing privileged port {} (< 1024); use unprivileged port", addr.port()).into());
}
if iface.is_empty() || iface.len() >= libc::IFNAMSIZ {
return Err(format!("Invalid interface name: {iface}").into());
}
let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
let socket = Socket::new(domain, Type::STREAM, Some(SockProtocol::TCP))?;
socket.set_reuse_address(true)?;
socket.bind_device(Some(iface.as_bytes()))?;
socket.set_nonblocking(true)?;
socket.bind(&addr.into())?;
socket.listen(backlog)?;
Ok(TcpListener::from_std(socket.into())?)
}

fn path_matches(pattern: &str, path: &str) -> bool {
let parts: Vec<&str> = pattern.split('*').collect();
if parts.len() == 1 {
return pattern == path;
}
let mut rem = path;
for (i, part) in parts.iter().enumerate() {
if i == 0 {
if !rem.starts_with(part) {
return false;
}
rem = &rem[part.len()..];
} else if i == parts.len() - 1 {
if !rem.ends_with(part) {
return false;
}
rem = &rem[..rem.len() - part.len()];
} else if let Some(idx) = rem.find(part) {
rem = &rem[idx + part.len()..];
} else {
return false;
}
}
true
}
fn sanitize_query_for_inject(query: Option<&str>) -> String {
let Some(q) = query else {
return String::new();
};
let filtered: Vec<&str> = q
.split('&')

if filtered.is_empty() {

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
if a.len() != b.len() {
return false;
}
a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
fn reject(status: StatusCode, msg: &'static str) -> Response<BoxBody<Bytes, BoxError>> {
Response::builder()
.status(status)
.body(Full::new(Bytes::from_static(msg.as_bytes())).map_err(|e| match e {}).boxed())
.unwrap()
}
fn load_config_and_certs(
config_path: &str,
cert_dir: &str,
) -> Result<(LimitsConfig, Vec, HashMap<String, ProviderRule>, HashMap<String, Arc>), BoxError> {
let raw = fs::read_to_string(config_path)?;

let mut certs = HashMap::new();

let (canary_header, canary_token, inject_header, inject_value) = match p.auth_mode {

}
AuthMode::Passthrough => (None, None, None, None),
};
let mut extra_headers = Vec::with_capacity(p.extra_headers.len());
for (k, v) in p.extra_headers {
extra_headers.push((HeaderName::from_bytes(k.as_bytes())?, HeaderValue::from_str(&v)?));
}
rules.insert(
host,
ProviderRule {
auth_mode: p.auth_mode,
canary_header,
canary_token,
inject_header,
inject_value,
allowed_paths: p.allowed_paths,
extra_headers,
},
);
}
Ok((parsed.limits, parsed.listen, rules, certs))
}
fn lockdown_sandbox(bound_ports: &[u16], log_only: bool) -> Result<(), BoxError> {
let abi = ABI::V5;
let mut ruleset = Ruleset::default()
.handle_access(AccessFs::from_all(abi))?
.handle_access(AccessNet::BindTcp)?
.handle_access(AccessNet::ConnectTcp)?
.create()?
.add_rule(NetPort::new(UNBOUND_DOT_PORT, AccessNet::ConnectTcp))?
.add_rule(NetPort::new(443, AccessNet::ConnectTcp))?;
for &port in bound_ports {
ruleset = ruleset.add_rule(NetPort::new(port, AccessNet::BindTcp))?;
}
ruleset.restrict_self()?;
let syscalls = [
libc::SYS_read, libc::SYS_write, libc::SYS_writev, libc::SYS_close,
libc::SYS_fcntl, libc::SYS_ioctl, libc::SYS_dup, libc::SYS_dup3,
libc::SYS_epoll_create1, libc::SYS_epoll_ctl, libc::SYS_epoll_pwait,
libc::SYS_eventfd2,
libc::SYS_socket, libc::SYS_connect, libc::SYS_accept4,
libc::SYS_getsockname, libc::SYS_getpeername, libc::SYS_setsockopt, libc::SYS_getsockopt,
libc::SYS_sendto, libc::SYS_recvfrom, libc::SYS_sendmsg, libc::SYS_recvmsg,
libc::SYS_shutdown,
libc::SYS_mmap, libc::SYS_munmap, libc::SYS_mprotect, libc::SYS_mremap,
libc::SYS_madvise, libc::SYS_brk,
libc::SYS_rt_sigaction, libc::SYS_rt_sigprocmask, libc::SYS_rt_sigreturn,
libc::SYS_sigaltstack, libc::SYS_clone, libc::SYS_set_tid_address,
libc::SYS_set_robust_list, libc::SYS_futex,
libc::SYS_clock_gettime, libc::SYS_clock_nanosleep, libc::SYS_nanosleep,
libc::SYS_sched_yield, libc::SYS_getrandom,
libc::SYS_exit, libc::SYS_exit_group,

seccompiler::apply_filter_all_threads(&bpf)?;
Ok(())
}
async fn run_accept_loop(
listener: TcpListener,
acceptor: TlsAcceptor,
client: Client<hyper_rustls::HttpsConnector<HttpConnector>, BoxBody<Bytes, BoxError>>,
rules: Arc<HashMap<String, ProviderRule>>,
conn_limit: Arc,
limits: LimitsConfig,
) {
let handshake_timeout = Duration::from_secs(limits.handshake_timeout_secs);
let upstream_timeout = Duration::from_secs(limits.upstream_header_timeout_secs);
let max_body_bytes = limits.max_body_bytes;
loop {
let Ok((stream, _)) = listener.accept().await else {
continue;
};
let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
continue;
};
let (acceptor, client, rules) = (acceptor.clone(), client.clone(), rules.clone());
tokio::spawn(async move {
let _permit = permit;
let Ok(Ok(tls)) = timeout(handshake_timeout, acceptor.accept(stream)).await else {
return;
};
let Some(sni_raw) = tls.get_ref().1.server_name() else { return; };
let Some(sni_host) = extract_validated_hostname(sni_raw) else { return; };
let negotiated_sni = sni_host.to_ascii_lowercase();
let svc = service_fn(move |req: Request| {
let (client, rules, negotiated_sni) = (client.clone(), rules.clone(), negotiated_sni.clone());

}
});
let _ = Builder::new(TokioExecutor::new())
.serve_connection(TokioIo::new(tls), svc)
.await;
});
}
}
#[tokio::main]
async fn main() -> Result<(), BoxError> {
rustls::crypto::ring::default_provider()
.install_default()
.map_err(|_| "Failed to install default rustls ring provider")?;
let seccomp_log_only = env::var("PROXY_SECCOMP_LOG").map(|v| v == "1").unwrap_or(false);
let (limits, listen_cfgs, rules_map, certs_map) = load_config_and_certs("/etc/proxy/providers.toml", "/etc/ssl/proxy")?;
let rules = Arc::new(rules_map);
let dot_ca = rustls_pemfile::certs(&mut BufReader::new(File::open("/etc/ssl/unbound/dot.crt")?))
.collect::<Result<Vec<_>, _>>()?;
let mut srv_cfg = ServerConfig::builder()
.with_no_client_auth()
.with_cert_resolver(Arc::new(StaticSniCertResolver(certs_map)));
srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
let mut dot_roots = RootCertStore::empty();
for c in dot_ca {
dot_roots.add(c)?;
}
let mut ns = NameServerConfig::new(
SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), UNBOUND_DOT_PORT),
Protocol::Tls,
);
ns.tls_dns_name = Some("localhost".to_string());
ns.tls_config = Some(Arc::new(ClientConfig::builder().with_root_certificates(dot_roots).with_no_client_auth()));
let mut r_cfg = ResolverConfig::new();
r_cfg.add_name_server(ns);
let mut r_opts = ResolverOpts::default();
r_opts.validate = true;
r_opts.authentic_data = true;
let resolver = TokioResolver::builder_with_config(r_cfg, TokioConnectionProvider::default())
.with_options(r_opts)
.build();
let mut http = HttpConnector::new_with_resolver(DotDnssecResolver(resolver));
http.enforce_http(false);
let https = HttpsConnectorBuilder::new()
.with_webpki_roots()
.https_only()
.enable_http1()
.enable_http2()
.wrap_connector(http);
let client: Client<_, BoxBody<Bytes, BoxError>> = Client::builder(TokioExecutor::new()).build(https);
let mut listeners = Vec::with_capacity(listen_cfgs.len());
let mut bound_ports = HashSet::new();
for l in &listen_cfgs {
listeners.push(bind_pinned_interface(l.addr, &l.interface, limits.listen_backlog)?);
bound_ports.insert(l.addr.port());
}
let ports_vec: Vec = bound_ports.into_iter().collect();
lockdown_sandbox(&ports_vec, seccomp_log_only)?;
let conn_limit = Arc::new(Semaphore::new(limits.max_concurrent_conns));
let mut handles = Vec::with_capacity(listeners.len());
for listener in listeners {

}
for h in handles {
let _ = h.await;
}
Ok(())
}
