use std::{
collections::{HashMap, HashSet},
env,
fs::{self, File},
future::Future,
io::BufReader,
net::{IpAddr, Ipv4Addr, SocketAddr},
pin::Pin,
sync::Arc,
task::{Context, Poll},
time::Duration,
};
use hickory_resolver::{
config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts},
TokioAsyncResolver,
};
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::{
body::{Bytes, Incoming},
header::{HeaderName, HeaderValue},
service::service_fn,
Request, Response, StatusCode, Uri,
};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{
client::legacy::{connect::HttpConnector, Client},
rt::{TokioExecutor, TokioIo},
server::conn::auto::Builder,
};
use landlock::{Access, AccessFs, AccessNet, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr, ABI};
use rustls::{
server::{ClientHello, ResolvesServerCert},
sign::CertifiedKey,
ClientConfig, RootCertStore, ServerConfig,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
use serde::Deserialize;
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;
type BoxError = Box<dyn std::error::Error + Send + Sync>;
const UNBOUND_DOT_PORT: u16 = 1853;
#[derive(Deserialize, Clone, Copy)]
struct LimitsConfig {
#[serde(default = "default_max_conns")]
max_concurrent_conns: usize,
#[serde(default = "default_backlog")]
listen_backlog: i32,
#[serde(default = "default_handshake_secs")]
handshake_timeout_secs: u64,
#[serde(default = "default_upstream_secs")]
upstream_header_timeout_secs: u64,
#[serde(default = "default_max_body")]
max_body_bytes: usize,
}
impl Default for LimitsConfig {
fn default() -> Self {
Self {
max_concurrent_conns: default_max_conns(),
listen_backlog: default_backlog(),
handshake_timeout_secs: default_handshake_secs(),
upstream_header_timeout_secs: default_upstream_secs(),
max_body_bytes: default_max_body(),
}
}
}
fn default_max_conns() -> usize { 49_151 }
fn default_backlog() -> i32 { 4096 }
fn default_handshake_secs() -> u64 { 5 }
fn default_upstream_secs() -> u64 { 30 }
fn default_max_body() -> usize { 10 * 1024 * 1024 }
#[derive(Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum AuthMode {
Inject,
Passthrough,
}
fn default_auth_mode() -> AuthMode {
AuthMode::Inject
}
#[derive(Deserialize)]
struct ListenConfig {
interface: String,
addr: SocketAddr,
}
#[derive(Deserialize)]
struct ConfigFile {
#[serde(default)]
limits: LimitsConfig,
listen: Vec,
provider: Vec,
}
#[derive(Deserialize)]
struct ProviderConfig {
host: String,
#[serde(default = "default_auth_mode")]
auth_mode: AuthMode,
canary_header: Option,
canary_token: Option,
inject_header: Option,
inject_value: Option,
allowed_paths: Vec,
#[serde(default)]
extra_headers: HashMap<String, String>,
}
struct ProviderRule {
auth_mode: AuthMode,
canary_header: Option,
canary_token: Option<Zeroizing>,
inject_header: Option,
inject_value: Option<Zeroizing>,
allowed_paths: Vec,
extra_headers: Vec<(HeaderName, HeaderValue)>,
}
#[derive(Debug)]
struct StaticSniCertResolver(HashMap<String, Arc>);
impl ResolvesServerCert for StaticSniCertResolver {
fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc> {
let sni = client_hello.server_name()?.to_ascii_lowercase();
let valid = extract_validated_hostname(&sni)?;
self.0.get(valid).cloned()
}
}
#[derive(Clone)]
struct DotDnssecResolver(TokioAsyncResolver);
impl tower_service::Service for DotDnssecResolver {
type Response = std::vec::IntoIter;
type Error = BoxError;
type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
fn poll_ready(&mut self, cx: &mut Context<'>) -> Poll<Result<(), Self::Error>> {
Poll::Ready(Ok(()))
}
fn call(&mut self, uri: Uri) -> Self::Future {
let resolver = self.0.clone();
Box::pin(async move {
let host = uri.host().ok_or("missing host")?;
let port = uri.port_u16().unwrap_or(443);
let lookup = resolver.lookup_ip(host).await?;
Ok(lookup.iter().map(|ip| SocketAddr::new(ip, port)).collect::<Vec<_>>().into_iter())
})
}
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
fn extract_validated_hostname(raw_authority: &str) -> Option<&str> {
if raw_authority.starts_with('[') {
return None;
}
let host_only = raw_authority.split_once(':').map(|(h, _)| h).unwrap_or(raw_authority);
if host_only.is_empty() || host_only.parse::().is_ok() {
return None;
}
if !host_only.contains('.') || host_only.ends_with('.') || host_only.starts_with('.') {
return None;
}
Some(host_only)
}
fn is_clean_path(path: &str) -> bool {
if !path.starts_with('/') || path.contains("//") {
return false;
}
let lower = path.to_ascii_lowercase();
!lower.contains("..") && !lower.contains("%2e") && !lower.contains("%2f") && !lower.contains('\')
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
.filter(|kv| {
let k = kv.split_once('=').map(|(k, _)| k).unwrap_or(kv).to_ascii_lowercase();
!matches!(k.as_str(), "key" | "api_key" | "apikey" | "access_token" | "token")
})
.collect();
if filtered.is_empty() {
String::new()
} else {
format!("?{}", filtered.join("&"))
}
}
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
let parsed: ConfigFile = toml::from_str(&raw)?;
if parsed.limits.max_concurrent_conns == 0 || parsed.limits.listen_backlog <= 0 {
return Err("Invalid [limits]: max_concurrent_conns and listen_backlog must be > 0".into());
}
if parsed.listen.is_empty() || parsed.provider.is_empty() {
return Err("providers.toml must define at least one [[listen]] and [[provider]]".into());
}
let mut rules = HashMap::new();
let mut certs = HashMap::new();
for p in parsed.provider {
let host = extract_validated_hostname(&p.host)
.ok_or_else(|| format!("Invalid provider host: {}", p.host))?
.to_ascii_lowercase();
let crt_path = format!("{cert_dir}/{host}.crt");
let key_path = format!("{cert_dir}/{host}.key");
let cert_chain = rustls_pemfile::certs(&mut BufReader::new(File::open(&crt_path)?))
.collect::<Result<Vec<_>, _>>()?;
let priv_key = rustls_pemfile::private_key(&mut BufReader::new(File::open(&key_path)?))?
.ok_or_else(|| format!("Missing private key in {key_path}"))?;
let signing_key = rustls::crypto::ring::sign::any_supported_type(&priv_key)?;
certs.insert(host.clone(), Arc::new(CertifiedKey::new(cert_chain, signing_key)));
let (canary_header, canary_token, inject_header, inject_value) = match p.auth_mode {
AuthMode::Inject => {
let ch = p.canary_header
.ok_or_else(|| format!("{host}: missing canary_header"))?
.to_ascii_lowercase();
let ct = Zeroizing::new(
p.canary_token.ok_or_else(|| format!("{host}: missing canary_token"))?
);
let ih_raw = p.inject_header
.ok_or_else(|| format!("{host}: missing inject_header"))?
.to_ascii_lowercase();
let ih = HeaderName::from_bytes(ih_raw.as_bytes())?;
let iv = Zeroizing::new(
p.inject_value.ok_or_else(|| format!("{host}: missing inject_value"))?
);
(Some(ch), Some(ct), Some(ih), Some(iv))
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
];
let rules = syscalls.into_iter().map(|s| (s, vec![])).collect();
let arch = if cfg!(target_arch = "aarch64") { TargetArch::aarch64 } else { TargetArch::x86_64 };
let default_action = if log_only { SeccompAction::Log } else { SeccompAction::KillProcess };
let bpf: BpfProgram = SeccompFilter::new(rules, default_action, SeccompAction::Allow, arch)?.try_into()?;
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
async move {
let raw_auth = req.uri().authority()
.map(|a| a.as_str())
.or_else(|| req.headers().get("host").and_then(|h| h.to_str().ok()))
.unwrap_or("");
let Some(http_host) = extract_validated_hostname(raw_auth) else {
return Ok::<_, BoxError>(
reject(StatusCode::FORBIDDEN, "IP literals and invalid hosts are forbidden\n"),
);
};
if !http_host.eq_ignore_ascii_case(&negotiated_sni) {
return Ok(reject(StatusCode::MISDIRECTED_REQUEST, "HTTP Host does not match TLS SNI\n"));
}
let Some(rule) = rules.get(&negotiated_sni) else {
return Ok(reject(StatusCode::FORBIDDEN, "Unconfigured provider host\n"));
};
let req_path = req.uri().path().to_string();
if !is_clean_path(&req_path) || !rule.allowed_paths.iter().any(|pat| path_matches(pat, &req_path)) {
return Ok(reject(StatusCode::FORBIDDEN, "Endpoint path not permitted\n"));
}
if let Some(len) = req.headers().get("content-length")
.and_then(|v| v.to_str().ok())
.and_then(|s| s.parse::().ok())
{
if len > max_body_bytes {
return Ok(reject(StatusCode::PAYLOAD_TOO_LARGE, "Payload exceeds limit\n"));
}
}
let (mut parts, incoming_body) = req.into_parts();
let bounded_body = Limited::new(incoming_body, max_body_bytes)
.map_err(|e| -> BoxError { e })
.boxed();
for hdr in ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te"] {
parts.headers.remove(hdr);
}
match rule.auth_mode {
AuthMode::Inject => {
let ch = rule.canary_header.as_ref().unwrap();
let ct = rule.canary_token.as_ref().unwrap();
let incoming_canary = parts.headers.get(ch).and_then(|v| v.to_str().ok()).unwrap_or("");
if !constant_time_eq(incoming_canary.as_bytes(), ct.as_bytes()) {
return Ok(reject(StatusCode::FORBIDDEN, "Invalid or missing provider sentinel\n"));
}
for hdr in ["x-api-key", "x-goog-api-key", "authorization", "x-forwarded-for", "forwarded"] {
parts.headers.remove(hdr);
}
if let (Some(ih), Some(iv)) = (&rule.inject_header, &rule.inject_value) {
if let Ok(val) = HeaderValue::from_str(iv) {
parts.headers.insert(ih.clone(), val);
}
}
for (k, v) in &rule.extra_headers {
parts.headers.insert(k.clone(), v.clone());
}
let clean_q = sanitize_query_for_inject(parts.uri.query());
parts.uri = format!("https://{negotiated_sni}{req_path}{clean_q}").parse().unwrap();
}
AuthMode::Passthrough => {
if !parts.headers.contains_key("authorization") {
return Ok(reject(StatusCode::UNAUTHORIZED, "Missing Authorization header\n"));
}
let pq = parts.uri.path_and_query().map(|x| x.as_str()).unwrap_or("/");
parts.uri = format!("https://{negotiated_sni}{pq}").parse().unwrap();
}
}
let out_req = Request::from_parts(parts, bounded_body);
match timeout(upstream_timeout, client.request(out_req)).await {
Ok(Ok(mut res)) => {
res.headers_mut().remove("alt-svc");
Ok(res.map(|b| b.map_err(|e| -> BoxError { Box::new(e) }).boxed()))
}
Ok(Err()) => Ok(reject(StatusCode::BAD_GATEWAY, "Upstream connection failed\n")),
Err() => Ok(reject(StatusCode::GATEWAY_TIMEOUT, "Upstream timed out\n")),
}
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
let resolver = TokioAsyncResolver::tokio(r_cfg, r_opts);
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
