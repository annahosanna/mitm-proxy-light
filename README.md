# A Lightweight MITM Proxy To Prevent Exfiltration

### Status

- This is an idea insipred by the recent securtity incidents.
- If it breaks, you get to keep both pieces.

### Inspiration

This was originally inspired by OpenBSD pf, OpenBSD proxies, unveil()/pledge(), and privilage seperation - however Seoul does not support ACPI sufficently to boot OpenBSD and thus the project was moved to Alpine.
To keep the TCB small, s6 is used for the init system.

### Why is it special

There are already proxies out there such a as general purpose MITM proxies, as well as LLM targetted proxies (such as counting token use); however, this MITM proxy serves a different role in that it specialises in anti-exfiltration and C2 containment for isolated VMs, and is granularly targeted at per developer VMs. Since there are already good solutions for the other functionality - this tries to avoid reinventing them.

### Purpose

There have been many supply chain attacks recently wherein trusted software would download poisoned updates.
The features of this proxy are:

- Proxy features
  - Deny everything by default (Prevents dead drops)
  - Deny unencrypted HTTP period.
  - Act as a bump in the line MITM proxy for selected sights (Like those hosting an llm)
  - Becuase the allow list is small it is practical to pregenerate the certificates for the small number of allowed sites.
  - Runs as an unprivilaged user on high numbered ports. Uses firewall redirects to this proxy on localhost.
  - Still Work with API keys, like SigV4, that are dynamic
  - Still funtion with OIDC, OAuth2 etc.
  - Uses canary API keys instead which are replaced in the proxy, so that real static API keys are not needed on the end user's workstation or as environment variables.
  - Even if a canary API key was exfiltrated it would be useless
  - The canary API key must have a specific value, so that a random value is not substituted with a valid value at the proxy.
  - Strips extra headers.
  - Do not put a root key for decryption in the proxy process, but rather use leaf certificates.
- DNS
  - Prevent exfiltration via DNS by intercepting port 53, and 853.
  - Uses Unbound for DNS sinkhole configuration.
- General Design
  - Make it difficult to insert arbitrary code into the process. Thus why it is Rust rather than Java or Python.
  - Use Landlock/Seccomp to lock down the process.
- General sytem configuration
- - Use a minimal Linux distribution (Alpine).
- - Use S6 for init system
  - Reduce software for Living Off Of The Land (Python, curl and so forth), by building a minimal busybox.
  - Do not use glibc in order to keep the TCB small(er) (and avoid glibc bugs)
  - This repository contains hardening scripts and configuration examples

### Issues to fix

- Add an allowed_methods: Vec<Method> field to ProviderConfig / ProviderRule and check parts.method inside authorize_and_rewrite before forwarding.
- Downcast the error from client.request to check if it originated from http_body_util::LengthLimitError, and return 413 Payload Too Large cleanly.
- URL-Encoded Path Bypass & Double-Encoding Edge Cases (policy.rs) is_clean_path blocks .., %2e, %2f, and \. However, it does not block:Null bytes (%00) or control characters.
- Case-Sensitivity Bug in extra_headers (config.rs)
  In load_config_and_certs, inject_header is explicitly lowercased before calling HeaderName::from_bytes, whereas extra_headers passes k.as_bytes() directly.
- Silent Connection Drops on Limit Exhaustion (server.rs): When conn_limit.clone().try_acquire_owned() fails or acceptor.accept(stream) times out, the loop simply continues or returns, dropping the TCP socket without logging.
- Missing HTTP/1.1 & HTTP/2 Connection Timeouts (server.rs)
- No Graceful Shutdown (main.rs): main.rs awaits JoinHandles in an infinite accept loop without listening for SIGTERM or SIGINT.
- DNS Resolver Failover. If Unbound is only listening on IPv4 127.0.0.1 and Hickory queries ::1 first, every lookup will incur a connection refusal delay before falling back.
- Adding HTTP Method Filtering
- Support wildcard blocks (like *.github.com or *.gitlab.com)

### Environmment

This is meant to be run on a SculptOS Seoul VMM, per developer, and not as a network firewall proxy. This allows per user canary values, even if the actual API key on the proxy is the same.
The overall architecture is meant to be:

- A development workstation with the GUI
- The actual agents, builds and local repositories are in many other Seoul VMMs.
- A yubikey or secure enclave is used to store the ssh private key (touch required).
- The IDE is assumed to be Zed.

### Things To Add (Note this proxy does not deal with the content. There are many other proxies for that.)

- Refuse compressed (gzip) data. That way I do not need to worry about a larger TCB, or memory issues it might cause
- Validate (non body) content to remove invisible unicode characters. This deals with headers not content.
- Add jitter to prevent exfiltration by inter packet delay, or send on constant wall clock modulas - but not just for certificate negotiation, rather every sse communication.
- Method allow/deny per site or url
- Path filtering (allowed paths, should parameters be passed in a URL, character normalization, strip invalid character). Potentially : multiple `method:content-type:path` tuples to specifically limit access.
- Byte rate limit per canary
- Byte limit for a single request (max and min). (Prevent trickling data or huge data dumps)
- Normalise characters in headers, case, order etc. to prevent exfiltration.
- Prevent long lived idle requests, potentially for C2. Keep-Alive / Idle Short bursts; drops after idle timeout (15–60s). VS.Held open for hours/days via TCP keep-alives or HTTP/2 PINGs; SSE / Streaming Bound to web apps; predictable media/API payloads. VS. long periods of silence punctuated by small command bursts; HTTP Framing Standard SETTINGS, flow control, and clean END_STREAM VS. Missing WINDOW_UPDATE, rhythmic 1-byte chunks, or PING abuse.
- Explicit TLS ALPN Enforcement: Force ALPN negotiation strictly to http/1.1 or h2
- Reject unknown protocols or raw TCP upgrades (Connection: Upgrade, WebSockets) to prevent tunnel smuggling over allowed ports.
- Block hard coded IP as hostname
- Outbound Request-Response Correlation (Anti-Tunneling): Enforce a strict 1:1 request-to-response state machine per stream (if you have multiple programs to send and receive how to you keep them straight)
- Block unsolicited server-pushed frames (PUSH_PROMISE in HTTP/2) or unexpected asynchronous downstream payloads.
- Egress Domain & MIME-Type Allowlisting
- Ignore old resume streams using Last-Event-ID headers
- Filter content type, like not application/grpc (or allow only certain content types)
- Restrict cypher suites
- Check that the SNI matches A/AAAA record
- sse is allowed to select sites
- sse X-Accel-Buffering: no, while buffering only up to the \n\n boundary per frame.
- Raw byte count logging (for anomaly detection).
- Reconstruct headers to a constant order to prevent data exfiltration by headers (Ordered header allow list).
- Chained event log (each entry contains its own hash and a hash of the previous entry), which includes basic connection information.
- One process per connection; or - seperate processes for decryption, apply filtering (and whatnot), and re-encryption. This allows landlock to be applied seperately to each. And finally a forth process that reads key or configuration information from the vm-vault. That enables another process to request information for a specific destination host, without exposing the entire configuration file.
- Transfer-Encoding vs. Content-Length Rejection: Explicitly reject any request containing both headers, multiple Content-Length headers, or obfuscated Transfer-Encoding variants (chunked, identity, whitespace before colon) to prevent request smuggling.
- HTTP/2 (CVE-2023-44487 / Rapid Reset): Cap concurrent active streams per connection (SETTINGS_MAX_CONCURRENT_STREAMS), cap RST_STREAM rate per second, and limit empty DATA frames and SETTINGS updates to prevent resource exhaustion and covert signaling via frame-flooding.
- HTTP/2 :authority vs. Host Header Mismatch: Enforce exact byte-for-byte equality between the HTTP/2 :authority pseudo-header, the HTTP/1.1 Host header (if present), and the verified TLS SNI. Reject requests with userinfo (user@host) in :authority.
- HTTP Trailers Stripping/Rejection: Reject or strip TE: trailers and trailing headers (Trailer:) on both HTTP/1.1 chunked transfers and HTTP/2 streams, as attackers frequently smuggle metadata or bypass header allowlists in trailers.
- Strict DNS-to-Socket Pinning (Anti-DNS Rebinding): Do not re-resolve the hostname when opening the upstream TCP connection. The exact IP address validated against your SNI/A/AAAA check must be passed directly to the outbound connect() call.
- Bogon / Private / Loopback / Link-Local IP Blocking: Block upstream connections to RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10), and cloud metadata endpoints even if an external DNS record resolves to them.
- HTTP Redirect (301/302/307/308) Policy: Decide whether the proxy strips Location headers pointing to non-allowlisted domains or re-validates redirects. Never allow the proxy itself to follow redirects automatically without re-running SNI/IP/domain policy checks. (The proxy should send the response back to the client rather than making the choice on behalf of the client)
- TLS Session Resumption / 0-RTT (Early Data) Disablement: Disable TLS 1.3 0-RTT (early_data) to prevent replay attacks, and disable session tickets across different destination SNIs so a session cannot be resumed against an unverified host.
- Client Certificate / mTLS Strip: Ensure downstream client certificates aren't unexpectedly forwarded, and strip inbound Proxy-Authorization or downstream auth headers before injecting the real credential from the vm-vault process.
- TCP Half-Close (FIN) & RST Propagation: Enforce deterministic teardown. If one side sends FIN (half-close), apply a strict short timer (e.g., 2–5 seconds) for the other side to finish draining before forcing a hard RST, preventing zombie half-open C2 channels.
- SSE Heartbeat / Comment (:) Frame Filtering & Rate Limiting: SSE allows comment lines starting with : (keep-alives). Attackers use variable-length comments or irregular comment intervals as a covert downstream C2 channel. Enforce a max byte length on : lines and drop streams with anomalous comment frequency.
- SSE retry: Field Clamping: Strip or clamp the server-sent retry: <ms> directive so a compromised upstream cannot force the client into rapid reconnection polling (C2 beaconing) or suppress reconnection indefinitely.
- Minimum Throughput / Slowloris Floor: Alongside idle timeouts, enforce a minimum bytes-per-second floor during active request/response body transmission so a client cannot trickle 1 byte every 14 seconds to bypass a 15-second idle timeout.
- Strict IPC Message Framing & FD Passing (SCM_RIGHTS): In your 4-process split (TLS decrypt → filter → TLS encrypt + vm-vault broker), use fixed-size binary IPC headers over Unix domain sockets (SOCK_SEQPACKET) with SCM_RIGHTS file-descriptor passing rather than serialization formats (like JSON/XML) to keep the IPC parser tiny and immune to memory exhaustion. (Maybe less proccesses would be better)
- Zeroized Shared Memory / mlock for Vault Lookups: When the filter/encrypt process requests host credentials from the vm-vault process, pass secrets over an anonymous pipe or memfd locked in RAM (mlock), zeroize buffers immediately after header injection, and apply Landlock + Seccomp (pledge/unveil style) so the decryption process has zero access to the vault socket.
- Out-of-Band Canary Leak Tripwire & Kill Switch: If a canary token appears in an unauthorized header, path, or SNI—or if the vm-vault receives a lookup for a non-allowlisted host—trigger an immediate fail-closed action (e.g., severing the VMM network interface or revoking the canary in the vault) in addition to writing to the hash-chained log.
- HTTP 100 Continue & 1xx Informational Responses: Attackers can use multiple 103 Early Hints or unsolicited 100 Continue responses to smuggle downstream metadata or stall state machines before the final status code arrives. Cap 1xx responses (e.g., max 1 100 Continue only when Expect: 100-continue was sent; strip/reject 103 Early Hints).
- HTTP Range & Content-Range Abuse: Block or strictly bound Range / If-Range headers. Partial byte-range requests allow a client to exfiltrate data via requested byte offsets (Range: bytes=65-65 = 'A') without ever triggering payload inspection or high byte-rate limits.
- CONNECT Method Hard Block: Explicitly deny HTTP CONNECT at the parser entry point (before method allowlists are even evaluated) so the proxy can never be tricked into acting as an open TCP tunnel.
- URL Path Traversal & Double-Encoding: Beyond character normalization, explicitly reject %2e / .., %2f / /, %5c / \, and null bytes (%00) in raw request targets before decoding, rather than normalizing them away, to prevent path-based ACL bypasses between your filter and the upstream server.
- HTTP Cache-Control / Conditional Headers: Strip or ignore ETag, If-None-Match, and If-Modified-Since if you want to prevent an upstream server from tagging clients via unique ETag identifiers across sessions (covert tracking/signaling).
- Packet & Frame Padding (Length Normalization): Even with jitter/wall-clock modulus timing, packet sizes leak information (e.g., command length or token size). Pad outbound HTTP/2 DATA frames (using native HTTP/2 PADDING flags) or SSE frames (using fixed-length : comment padding) to fixed bucket sizes (e.g., 256B, 1024B, 4096B) for high-sensitivity routes.
- Deterministic TCP TCP_NODELAY & Corking (TCP_CORK / MSG_MORE): Disable Nagle's algorithm (TCP_NODELAY) and explicitly flush on your wall-clock modulus boundaries. Otherwise, the OS kernel's TCP stack will coalesce or delay segments unpredictably, re-introducing timing variance that leaks internal processing latency.
- Upstream Error Normalization (Oracle Prevention): Never forward raw upstream TLS alerts, DNS failure codes, or proxy-generated 502/504 error bodies with distinct lengths or timings back to the isolated workload. Normalize all proxy-level rejections into a single constant-size 502 Bad Gateway response with identical headers and timing.
- Strict Certificate Validation & Pinning on Upstream: Since you are terminating TLS, enforce strict X.509 validation on the upstream server: reject SHA-1, require EKU: serverAuth, check BasicConstraints (CA:FALSE on leaf), enforce short certificate lifetimes, and optionally pin the expected Root/Intermediate CA SPKI hash per allowlisted domain in your vm-vault config.
- Leaf Minting Serial Number & Validity Clamping: When your proxy mints synthetic leaf certificates for the local workload, use cryptographically random 128-bit serial numbers (never sequential counters, which leak connection counts) and clamp validity windows to short durations (e.g., ±1 hour around current time) with no SubjectAlternativeName wildcards.
- TLS Grease & Extension Stripping: Strip unknown TLS extensions and GREASE values during handshake translation so a compromised client cannot covertly signal data to an upstream server inside TLS ClientHello extension payloads or padding.
- Monotonic Clock Enforcement (CLOCK_MONOTONIC / CLOCK_BOOTTIME): Use a monotonic clock—never CLOCK_REALTIME—for all timeouts, rate-limit windows, and wall-clock modulus scheduling so NTP adjustments or VMM clock skew cannot stall timeouts or corrupt rate limits.
- File Descriptor & Memory Hard Limits (setrlimit / RLIMIT_NOFILE / RLIMIT_AS): In your 4-process model, tightly cap RLIMIT_AS (virtual address space), RLIMIT_DATA, and RLIMIT_NOFILE per worker process, and set RLIMIT_CORE = 0 (PR_SET_DUMPABLE = 0) so a crashed worker never dumps decrypted memory or canary/vault secrets to disk.
- Log Chaining Anchor & Rate/Disk Exhaustion Protection:
- Sign or anchor the chain head (or periodically seal every N log entries with an HMAC key held only by the vm-vault or an append-only VMM console) so an attacker who compromises the logger cannot rewrite the entire hash chain from genesis.
- Enforce a ring-buffer or fail-closed policy when the log sink blocks/fills—if the audit log
- TCP Urgent Data (MSG_OOB / URG Pointer): Drop or reject packets with the TCP URG flag set (SO_OOBINLINE disabled + explicit check). Out-of-band urgent bytes are handled inconsistently across OS network stacks and can be used to desynchronize stream framing or covertly signal 1-byte triggers.
- TCP SO_LINGER = 0 on Policy Violations: When terminating a connection due to a security or framing violation, set SO_LINGER with l_onoff = 1, l_linger = 0 before close() so the kernel sends an immediate TCP RST instead of a graceful FIN handshake, preventing the client from draining buffered data or stalling sockets in FIN_WAIT_2.
- IPv4-Mapped IPv6 Addresses (::ffff:0:0/96): Explicitly normalize or block IPv4-mapped IPv6 addresses during destination validation. Otherwise, an attacker can bypass IPv4 bogon/loopback blocklists (127.0.0.1 or 169.254.169.254) by passing ::ffff:127.0.0.1 or ::ffff:169.254.169.254 to an IPv6-capable socket.
- Socket Buffer Clamping (SO_SNDBUF / SO_RCVBUF): Explicitly clamp kernel send and receive buffer sizes to small, fixed values (e.g., 16KB–32KB) rather than letting Linux auto-tune them up to several megabytes. Huge kernel buffers allow a malicious client to queue megabytes of uninspected data in kernel memory before your rate limiter or byte cap triggers.
- WINDOW_UPDATE Manipulation (Window Starvation / Covert Signaling): In HTTP/2, a client can send thousands of tiny WINDOW_UPDATE increments (e.g., +1 byte at a time) to stall upstream delivery or modulate bandwidth as a covert channel. Enforce a minimum WINDOW_UPDATE increment threshold (e.g., ≥ 4096 bytes) and cap total WINDOW_UPDATE frames per stream.
- HTTP/2 PRIORITY Frame & Dependency Tree Bombing: Ignore or reject HTTP/2 PRIORITY frames (deprecated in RFC 9113) and HEADERS priority flags. Malicious clients use deep priority dependency trees to trigger CPU exhaustion (CVE-2019-9513) or encode covert bits in stream weight/dependency IDs.
- Pseudo-Header Ordering & Duplication: Strictly enforce RFC 9113 pseudo-header rules: :method, :scheme, :authority, and :path must appear before all regular headers, appear at most once, and :scheme must strictly equal https.
- Trailing Dot FQDN Normalization (example.com. vs example.com): Strip or strictly normalize trailing dots on both TLS SNI and HTTP Host/:authority headers before allowlist comparison, and reject multi-dot anomalies (example.com..) so a trailing dot cannot bypass exact-match string rules.
- Internationalized Domain Names (IDN / Punycode xn--) Blocking: Reject xn-- Punycode labels in SNI and Host headers unless explicitly allowlisted, eliminating homograph spoofing against allowed domains without needing complex Unicode confusable tables in your TCB.
- DNS TTL Clamping & Negative Caching: Clamp upstream DNS TTLs to a strict [min, max] window (e.g., 30s–300s) and cache NXDOMAIN responses briefly so a compromised workload cannot trigger continuous outbound DNS query floods (DNS cache-busting C2).
- Inherited File Descriptor & Environment Scrubbing: On startup (and before exec/fork of your 4 worker processes), close all inherited FDs above stderr (close_range()), scrub envp, set umask(0077), and clear LD_PRELOAD / dynamic linker variables—or compile fully static (musl / static PIE) so there is no runtime dynamic linker in the TCB.
- Seccomp SECCOMP_RET_KILL_PROCESS (Fail-Hard): Configure your Seccomp-BPF filters on each of the 4 processes to return SECCOMP_RET_KILL_PROCESS—not EPERM or ENOSYS—on any unexpected syscall so an exploit attempt immediately terminates the entire process group rather than probing for fallback syscalls.
- Read-Only Executable Memory (W^X / MDWE): Enable prctl(PR_SET_MDWE, ...) (Memory-Deny-Write-Execute) on Linux so no worker process can map writable+executable memory (mmap / mprotect with PROT_WRITE | PROT_EXEC), neutralizing shellcode/JIT injection even if a memory bug were ever found.
- Deterministic Startup Self-Test (KATs): Run fast Known-Answer Tests (KATs) at boot before opening listening sockets—verifying that canary replacement, SNI mismatch rejection, bogon blocking, and log hash-chaining all fail closed as expected—and abort startup if any assertion fails.
- HTTP Expect Header Stripping (Expect: 100-continue): Beyond capping 100 Continue responses, strip or reject Expect headers from incoming client requests unless explicitly needed, and reject any non-100-continue expectation (417 Expectation Failed), preventing state-machine stalls across your 4-process pipeline.
- HTTP Max-Forwards & Loop Detection (Via Header): Inject a static Via header and reject requests that already contain your proxy's Via token or Max-Forwards: 0 so a compromised workload cannot bounce traffic through your proxy into a routing loop.
- HTTP/2 PING Frame Flood & Payload Enforcement: Cap PING frames per minute (e.g., max 1–2/min) and reject PING frames with ACK set that do not match a PING opaque 8-byte nonce the proxy itself generated—preventing an upstream C2 from using unsolicited PING ACK 8-byte payloads to beacon commands downstream.
- Query String & Fragment (#) Handling: Strip URL fragments (#...) immediately at the parser boundary (clients shouldn't transmit fragments over the wire, and parsers disagree on how to route them), and enforce strict max query-parameter count and key/value length caps if query strings are permitted at all on a route.
- Transparent Proxy (SO_ORIGINAL_DST / TPROXY) Loop & Direct-IP Spoofing Guard: If running as a bump-in-the-line transparent proxy, verify that the intercepted destination IP is not one of the proxy's own local interface IPs (getsockname != SO_ORIGINAL_DST), preventing a workload from connecting directly to the proxy's listener port to trigger infinite socket recursion or bypass SNI routing.
- IPv6 Extension Header & Fragmentation Drop: At the host firewall (nftables/pf) or socket level, drop fragmented IPv4/IPv6 packets and IPv6 Hop-by-Hop / Routing extension headers (nexthdr filtering) before packets reach the proxy, eliminating fragment-overlap evasion and covert 8-byte extension-header channels.
- TCP Timestamp (TCP_TIMESTAMP) & Window Scaling Normalization: Disable TCP timestamps (net.ipv4.tcp_timestamps = 0 or scrub via packet filter) if strict timing/uptime isolation is required, as raw TCP TSval fields leak host uptime and exact millisecond scheduling cadence across connections.
- CSPRNG Separation (getrandom() / Reseeding): Ensure each worker process reseeds its local CSPRNG (getrandom(GRND_NONBLOCK) after fork(), never sharing userspace PRNG state across forked children) so leaf certificate nonces, HTTP/2 padding bytes, and jitter intervals cannot be predicted across connections.
- Constant-Time Policy & Canary Lookup: Use constant-time comparison (subtle::ConstantTimeEq) not only when validating canary tokens, but also when matching hostnames/paths against sensitive allowlists if timing side channels between the isolated VM and the proxy are within your threat model.
- Ephemeral Key Zeroization on Drop (zeroize::ZeroizeOnDrop): Ensure ephemeral ECDHE private keys, leaf-signing keys in memory, and swapped real API credentials implement ZeroizeOnDrop and are never cloned into String or Vec buffers that reallocate without wiping old heap pages.
- Bounded IPC Queues & Backpressure (No Unbounded Channels): Every IPC pipe/socket between your 4 processes (decrypt → filter → encrypt and filter ↔ vm-vault) must have a strict, small bounded capacity. If encrypt stalls because an upstream server stops reading (TCP ZeroWindow), filter and decrypt must immediately stop reading from the client (TCP ZeroWindow propagation) rather than buffering unbounded data in userspace RAM.
- Global Connection & Canary Concurrency Caps: Alongside per-connection limits, enforce a hard global cap on active concurrent worker processes (MaxWorkers) and active streams per canary ID so a compromised workload cannot fork-bomb your 1-process-per-connection supervisor or exhaust file descriptors.
- Watchdog / Parent-Death Signal (PR_SET_PDEATHSIG): Set prctl(PR_SET_PDEATHSIG, SIGKILL) immediately after fork() in every child process (decrypt, filter, encrypt, vm-vault) so that if the supervisor or any sibling stage crashes or is killed, the remaining pipeline processes die instantaneously rather than lingering as orphaned processes holding open FDs or memory.
- Nix a body Content-Length and Transfer-Encoding for every method but PUT and POST
- Strip unicode and escaped characters from URL. They might be legal and if I ever find a site using the functionality I'll add it.
- Do not allow external sites to redirect to internal sites (ssrf)
- Do not allow external location headers to point to internal sites
- Verifying that upstream servers present valid Signed Certificate Timestamps (SCTs) or valid OCSP stapled responses prevents a compromised CA from issuing rogue certificates for allowlisted domains.
- Enforce consistent policy across both address families—or allowing IPv4-mapped IPv6 addresses, so you do not end up with something like `::ffff:127.0.0.1` bypassing an acl
- Cron generated canaries are important in case one gets compromised, but it is also important to invalidate a suspected canary and wait for the next rotation on violation
- An subsituted API key must be scrubbed from a response (like a 401) so that it does not leak
- rate limiting
- be able to set violation action - for instance if rate limiting simply blocks until the issue backs off, it would have been better to cut the network stack completely.
- TCP MSS / Window Clamping & Packet-Size Normalization: Even with HTTP/2 WINDOW_UPDATE enforcement, a malicious client can manipulate TCP receive windows or Maximum Segment Size (MSS) options to modulate packet bursts as a covert timing/size channel. Clamping socket SO_RCVBUF/SO_SNDBUF and disabling Nagle's algorithm (TCP_NODELAY) keeps framing deterministic.
- Do not allow TLS downgrades
- `ZeroizeOnDrop` so secrets never linger in heap
- In HTTP/2, DATA frames with the PADDED flag can still be sent on GET, DELETE, or HEAD streams if a client sends a zero-length DATA frame padded with 255 bytes of zeros. Make sure your parser explicitly rejects any DATA frame (even 0-byte or pad-only frames) on methods outside PUT and POST—and note that some legitimate APIs (like PATCH for GitHub/REST APIs or DELETE with JSON bodies) may break unless configurable per route.
- Fix if an upstream server returns a relative redirect (Location: /../admin or Location: https://evil.com), a client resolving it against the current origin can be tricked into protocol-relative cross-domain redirects (//evil.com). Enforce that Location headers must either be strictly https://<allowlisted-host>/... or a normalized single-slash relative path (/foo) without // or traversal sequences.
- SOCK_SEQPACKET + SCM_RIGHTS vs. HTTP/2 Multiplexing in a 4-Process Split results in passing a socket FD via SCM_RIGHTS works cleanly when 1 TCP connection = 1 upstream stream (HTTP/1.1). However, if the client negotiates HTTP/2 (h2) and multiplexes 10 concurrent streams over one TLS connection, the decrypt process holds the single client TLS state, while the encrypt process holds the upstream TLS state. If decrypt and encrypt are separate processes, you cannot simply hand off the raw socket FD per stream—they must pass framed stream chunks over SOCK_SEQPACKET (or splice() pipes) with a stream-ID multiplexer header, which increases IPC state complexity.
- Even if you strictly validate client requests, a compromised or malicious upstream server could send malformed HTTP/1.1 response framing (e.g., Transfer-Encoding: chunked alongside Content-Length, or extra bytes after Content-Length) to poison the connection pool for the next request. Enforce single-use upstream connections (close upstream TCP after every response) or apply the exact same strict framing validation to upstream responses as you do to client requests. (apply the same normalization inbound and outbound)
- Strip Cookie and Set-Cookie unless explicitly required.
- Never fall back to /etc/hosts or unvalidated system resolvers.
- Ensure seccomp-bpf allowlist explicitly blocks io_uring_setup, io_uring_enter, and io_uring_register
- Avoid HTTP/2 CONTINUATION Flood (CVE-2024-27316) Set max header list size
- SETTINGS_HEADER_TABLE_SIZE = 0 on both client-facing and upstream connections to disable dynamic header compression completely
- Ensure that if a client sends Expect: 100-continue on a GET, HEAD, or DELETE (or with Content-Length: 0), the proxy immediately rejects it rather than waiting for a body frame that will never arrive.
- Set Unbound configure with EDNS0 PADDING (RFC 7830)
- Enable sysctls net.ipv4.ip_local_port_range, net.ipv4.tcp_syncookies, and RFC 6528 cryptographic ISN generation
- Set net.ipv6.conf.all.addr_gen_mode = 2
- Ensure all downstream rejections close via TCP RST (SO_LINGER = 0) after sending your constant-size normalized 502 response
- HEAD responses may include a Content-Length header indicating the size of the representation, but must never transmit a message body. (If an upstream server - or MITM bug - sends bytes after the \r\n\r\n of a HEAD response, those bytes will sit in the socket buffer and be interpreted as the next HTTP response)
- HTTP/2 GOAWAY frames carry an optional variable-length Additional Debug Data field. Strip or zero-out GOAWAY debug payloads in both directions so neither the workload nor an upstream endpoint can use GOAWAY debug strings as an out-of-band signaling channel.

### Things To Maybe add

- Policy violations and block source (not by modifying firewall rules) Potentially this could mean disabling the VMM network stack via out of band signalling. Canaries created via a cron job on an end user workstation that is a hash of a canary seed and moduls a time window T+1 to T-1.
- Put Honeypots/Tarpits on VMM virtual network segment to detect lateral movment attempts. Use out of band signalling to disable VMM network stack.
- If OOM errors link mimalloc or jemalloc (compiled statically without background threads) or bounding buffer pools upfront.

### Things NOT To Add

- Token counting and billing (Other proxies already do this)
- Decompression expands the TCB as well as uses an unknown amount of memory.
- JSON parser. While it could be useful for normalization (removing white space), its complexity increase risk to much.
- JSON secret exfiltration via malformed json or sse. (other proxies exist for this). JSON normalization could use libraries such as: for json `canonprims-json`, `prek_json`, `serde_with + serde_json_canonicalizer`, `jsonschema`. For sse `sse-stream`, `sse-core`. For frame sanitazation `hyper + http-body-util`, `hyper`, `h2`
- Detection of partial key words, either raw, based64 encoded, or base64 + url escape. And detect it broken across DATA frames.
- Use of reverse SSH socket to yubikey for touch autorization of data through proxy
- User AFK detection, wherein nothing should be being sent if user is AFK.
- TLS stack fingerprinting - by re-encrypting this already acts like a data diode.
- DLP (Detect private IPs, propriatry, or confidental information leaving in a payload). There is software for DLP already.
- Igress poison response detection. (This is an egress proxy and parsing and figuring out what represents [poison](poison.md) is beyond the scope of this proxy). This does not contain the logic to parse responses from the LLM and determine if the response matches an mcp tool or an agent tool.
- Normally data to an LLM is repeated. Detect patterns which do not repeat data.
- Chaining exfiltation. The detection complexity seems too high. This is when data is recived from one source, and relayed to an LLM with instructions to send the data somewhere else. See [poison.md](poison.md)
- Pcap logging

### Defect?

- If a piece of software pins a certificate, the certificate returned by the MITM proxy will not work (as with any MITM proxy).
- Why not a regular proxy using CONNECT? A normal proxy can still filter by hostname, as well as log size for anomaly detection (the software already exists); however, it cannot do header substitution and scrub headers, and proxy DNS - thus this proxy is more effective at preventing C2 and exfiltration.

### Functionality covered by other software

- Attacks which use attempt lateral movement or privilege escalation. That is addressed via the Genode SculptOS network component.
- Zero Trust and OS hardening of the developer workstation. Such as Crowdstrike Falcon, MDM, LuLu, BlockBlock. (Assumes developer workstation running MacOS)
- This is specific to the Seoul instance hosting the agent filtering egress from the agent. Add another Seoul instance with the CICD setup (and proxy) for the build environment.
- Honeypots and Tarpits (Traditional or tailored to LLMs). Although you can check out my other projects for tarpits.

### Overview of other Seoul VMMs

- vm-editor (Air-Gapped Zed Backend):
  - Boots a read-only Alpine rootfs (ro) supervised by s6.
  - Runs zed-remote-server as UID 1000 and language servers (pyright, tsserver) under an unprivileged UID 3000 (lsp-worker) with emptyenv and read-only access to stripped /workspace/deps.
  - Zed's AI settings exclude /workspace/deps from context indexing to block hidden prompt injections.
- vm-builder (Ephemeral Dependency & Compiler Sandbox):
  - Boots a read-only Alpine rootfs with a RAM-backed tmpfs workspace.
  - Receives /workspace/src as a one-way tar stream, enforces ignore-scripts=true and --only-binary=:all:
  - fetches dependencies via vm-proxy
  - strips executable bits (chmod -R a-x) and symlinks from /workspace/deps
  - emits a return tar plus a lockfile.patch.
- vm-git (Minimal Hardware Key Bridge):
  - Contains only Alpine, s6, openssh-client, and git (zero Python, Node, or Rust runtimes).
  - Applies verified lockfile patches
  - disables repo-level hooks (core.hooksPath=/dev/null)
  - uses your forwarded YubiKey socket to push signed commits exclusively to your GitHub organization.
- vm-proxy (Layer-7 TLS Inspection):
  - Terminates TLS for outbound requests using an internal CA
  - injects API/registry credentials
  - blocks POST/PUT requests to selected sites (preventing Hades-style public repo dead-drops)
- vm-runner (Disposable Execution Sandbox):
  - Receives compiled binaries via one-way tar,
  - runs tests inside an ephemeral tmpfs with zero access to source code or credentials,
  - and is destroyed immediately after execution.
- vm-vault (Air gapped vault):
  - Stores credential files shared via VFS
- vm-browser:
  - Local heavy VMM hosting a web browser which can be detroyed
- vm-tarpit (honeypot/tarpit):
  - LLM tarpit
- Other things to consider
  - A local Artifactory or Nexus repository
  - A policy to prevent publishing for new artifacts for 72 hours, and after that period of time ensure the artifact still exsits on the source server before allowing distribution (in case an unauthoized update was published and removed)
  - A seperate Seoul VMM for pushing packages.
  - Script to scan for credentials in (TODO: Break down how each proxy and VMMs protect these):
    - Git Credential Helpers:
      - ~/.git-credentials (plaintext tokens)
      - ~/.config/git/credentials
      - ~/.git/config files often contain embedded personal access tokens directly inside url = https://oauth2:<token>@github.com/
    - GitHub CLI (gh):
      - ~/.config/gh/hosts.yml (stores OAuth tokens in plaintext unless configured to use the OS keyring).
    - GitLab CLI (glab):
      - ~/.config/glab-cli/config.yml
    - SSH Keys & Agent:
      - ~/.ssh/ (id_rsa, id_ed25519, config, known_hosts)
      - Cached keys loaded into the running ssh-agent socket ($SSH_AUTH_SOCK)
    - Python / PyPI:
      - ~/.pypirc (contains upload API tokens in plaintext)
      - ~/.config/pip/pip.conf (often embeds private index URLs with credentials).
    - Node.js / npm & Yarn:
      - ~/.npmrc (stores _authToken values)
      - ~/.yarnrc.yml.
    - Java / Maven & Gradle:
      - ~/.m2/settings.xml (Sonatype/Maven Central tokens)
      - ~/.gradle/gradle.properties.
    - Rust / Cargo & Go:
      - ~/.cargo/credentials.toml
      - ~/.netrc (frequently used by Go modules for private Git authentication).
    - Docker & Container Registries:
      - ~/.docker/config.json (stores Base64-encoded registry credentials or links to credential helpers).
    - AWS:
      - ~/.aws/credentials
      - ~/.aws/config (including cached SSO tokens in ~/.aws/sso/cache/).
    - Google Cloud (GCP):
      - ~/.config/gcloud/ (specifically credentials.db, access_tokens.db, and application_default_credentials.json).
    - Microsoft Azure:
      - ~/.azure/ (accessTokens.json and msal_token_cache.json).
    - Kubernetes:
      - ~/.kube/config (cluster certificates and bearer tokens)
    - Terraform:
      - ~/.terraform.d/credentials.tfrc.json.
      -     • Go: go env / ~/.config/go/env (GOPRIVATE, GONOSUMDB, or custom NETRC paths).
      - PHP / Composer: ~/.composer/auth.json or ~/.config/composer/auth.json.
      - Ruby: ~/.gem/credentials and ~/.bundle/config.
      - Helm / OCI: ~/.config/helm/registry/config.json.
    - System & Hardware Auth:
      - Kerberos Tickets: /tmp/krb5cc_* or keyring-backed credential caches (klist).
      - Age / SOPS / WireGuard: ~/.config/sops/age/keys.txt and /etc/wireguard/_.conf (PrivateKey).
      - Tailscale / Cloudflared: /var/lib/tailscale/tailscaled.state and ~/.cloudflared/_.json.
    - Environment Variables:
      - GitHub:
        - GITHUB_TOKEN, GH_TOKEN, GITHUB_PAT, GITHUB_ACTOR, ACTIONS_ID_TOKEN_REQUEST_TOKEN, ACTIONS_RUNTIME_TOKEN
      - GitLab:
        - GITLAB_TOKEN, GL_TOKEN, CI_JOB_TOKEN, CI_REGISTRY_PASSWORD, CI_DEPLOY_PASSWORD
      - Bitbucket / CircleCI / Travis:
        - BITBUCKET_TOKEN, CIRCLE_TOKEN, TRAVIS_API_TOKEN
      - Python / PyPI:
        - TWINE_PASSWORD, TWINE_USERNAME, UV_PUBLISH_TOKEN, POETRY_PYPI_TOKEN_PYPI, PIP_INDEX_URL (often embeds https://user:token@...)
      - Node.js / npm / Yarn:
        - NPM_TOKEN, NODE_AUTH_TOKEN, YARN_NPM_AUTH_TOKEN
      - Cargo / NuGet / RubyGems:
        - CARGO_REGISTRY_TOKEN, NUGET_API_KEY, GEM_HOST_API_KEY
      - AWS:
        - AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, AWS_SECURITY_TOKEN, AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
      - Google Cloud (GCP):
        - GOOGLE_APPLICATION_CREDENTIALS (points to the key file), CLOUDSDK_AUTH_ACCESS_TOKEN, GOOGLE_OAUTH_ACCESS_TOKEN
      - Microsoft Azure:
        - AZURE_CLIENT_SECRET, AZURE_CLIENT_ID, AZURE_TENANT_ID, ARM_CLIENT_SECRET, ARM_ACCESS_KEY
      - HashiCorp / Terraform / Vault:
        - VAULT_TOKEN, TF_TOKEN_app_terraform_io, CONSUL_HTTP_TOKEN
      - DigitalOcean / Cloudflare / Vercel / Fly.io:
        - DIGITALOCEAN_ACCESS_TOKEN, CLOUDFLARE_API_TOKEN, VERCEL_TOKEN, FLY_API_TOKEN
      - AI Providers:
        - OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY, HF_TOKEN (Hugging Face), REPLICATE_API_TOKEN
      - Messaging & Monitoring:
        - SLACK_BOT_TOKEN, SLACK_WEBHOOK_URL, DISCORD_TOKEN, DATADOG_API_KEY, SENTRY_AUTH_TOKEN
      - Databases & Auth:
        - DATABASE_URL, POSTGRES_PASSWORD, REDIS_URL, STRIPE_SECRET_KEY, JWT_SECRET, SECRET_KEY
    - Environment variables stored in another proccess: `tr '\0' '\n' < /proc/<PID>/environ`
    - Ptrace process memory `/proc/<PID>/mem`
    - Read dirty file descriptors above stderr
    - Local .env Files & Shell History:
      - .env files across your ~/projects or ~/dev folders
      - ~/.bash_history or ~/.zsh_history (if tokens were ever pasted into a command).
    - Browser Session & Cookie Databases:
      - Local SQLite databases for Chrome, Firefox, Edge, or Brave (e.g., ~/.config/google-chrome/Default/Cookies or Login Data) containing active session cookies for GitHub, AWS Console, or PyPI—allowing attackers to bypass 2FA if they extract the session token.
    - OS Keyrings:
      - macOS Keychain, Windows Credential Manager, and Linux Secret Service (gnome-keyring / kwallet), which malware can query if unlocked during your active desktop session.
    - Cloud Metadata Endpoints:
      - AWS (EC2): Uses the link-local IP 169.254.169.254.
        - Malware sends a GET request to the path /latest/meta-data/iam/security-credentials/ to list the attached role name dynamically, then appends that role name to fetch the temporary AccessKeyId, SecretAccessKey, and Token. Under IMDSv2, it must first send a PUT request to /latest/api/token with the header X-aws-ec2-metadata-token-ttl-seconds to obtain a session token.
      - AWS (ECS / Fargate): Uses the task metadata IP 169.254.170.2 combined with the relative path stored in the $AWS_CONTAINER_CREDENTIALS_RELATIVE_URI environment variable.
      - Google Cloud (GCE / GKE): Uses 169.254.169.254 at the path /computeMetadata/v1/instance/service-accounts/default/token with the mandatory header Metadata-Flavor: Google to obtain a short-lived OAuth2 bearer token (and checks /computeMetadata/v1/instance/attributes/startup-script for bootstrap secrets).
      - Microsoft Azure: Uses 169.254.169.254 at the path /metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://azure.com with the header Metadata: true to extract a Managed Identity access token.
      - DigitalOcean: Uses 169.254.169.254 at /metadata/v1.json with no custom headers required, exposing droplet metadata, SSH keys, and user-data scripts.
      - Oracle Cloud (OCI): Uses 169.254.169.254 at /opc/v2/instance/ with the header Authorization: Bearer Oracle (whereas older v1 endpoints used /opc/v1/instance/ without the header).
      - Alibaba Cloud: Uses the link-local IP 100.100.100.200 at /latest/meta-data/ram/security-credentials/—querying that base path returns the RAM role name, and appending it retrieves STS credentials.
      - Kubernetes (Pod Service Account): Does not use an IP endpoint; it mounts the JWT token directly on disk at /var/run/secrets/kubernetes.io/serviceaccount/token unless automountServiceAccountToken: false is set.
    - Local Daemons, Sockets, & IPC Interfaces
      - SSH Agent Socket ($SSH_AUTH_SOCK): Malware doesn't need to crack a passphrase-protected private key if it can connect to the running ssh-agent Unix socket and ask the agent to sign authentication challenges directly (including SSH commit signing).
      - GPG Agent (~/.gnupg/): Similar to ssh-agent, if a GPG passphrase is cached in gpg-agent, malware can invoke gpg --decrypt on encrypted files (like pass password store entries) or sign malicious Git commits/tags.
      - Docker & Containerd Sockets (/var/run/docker.sock): Any process with access to the Docker socket can mount the host root filesystem (-v /:/host) to read root-owned secrets or inspect environment variables of every running container (docker inspect).
      - D-Bus / Secret Service API (Linux): On Linux desktop sessions, any process running under your user ID can query org.freedesktop.secrets via D-Bus to read unlocked passwords from GNOME Keyring or KWallet without needing a master password prompt.
    - Databases, Caches, & Data Engineering Tools
      - PostgreSQL Password File: ~/.pgpass (plaintext hostname:port:database:username:password entries).
      - MySQL / MariaDB: ~/.my.cnf ([client] password blocks) and ~/.mysql_history.
      - Redis & MongoDB: ~/.rediscli_history and ~/.mongosh/ history files (often contain connection strings with embedded credentials).
      - Snowflake / dbt / Databricks: ~/.snowsql/config, ~/.dbt/profiles.yml, and ~/.databrickscfg (store long-lived warehouse passwords, private keys, and personal access tokens).
    - Messaging, Collaboration, & SaaS CLIs
      - Slack / Discord / Teams: Local Electron app storage (~/.config/Slack/Local Storage/leveldb/) containing session tokens (xoxc- / xoxd- cookies) that bypass MFA.
      - Stripe / Twilio / Heroku / Netlify: ~/.config/stripe/config.toml, ~/.twilio-cli/, ~/.netrc (Heroku CLI), and ~/.config/netlify/config.json.
      - Atlassian (Jira / Confluence) & Linear: ~/.config/.jira/.config.yml and local CLI credential caches.
      - 1Password / Bitwarden CLI Sessions: Active session tokens in environment variables (OP_SESSION_*, BW_SESSION) or unlocked biometric IPC sockets if the desktop app is currently unlocked.
    - IDE, AI Coding Assistant, & Local Dev Stores
      - VS Code / Cursor / Windsurf Extensions: Extension global storage (~/.config/Code/User/globalStorage/) and OS-keychain-backed SecretStorage entries used by Copilot, AWS Toolkit, GitLens, and database extensions.
      - Local AI & MCP Configs: ~/.claude.json, ~/.cursor/mcp.json, or ~/.config/cline/ files where developers frequently hardcode API keys (ANTHROPIC_API_KEY, GITHUB_TOKEN, database URLs) for Model Context Protocol (MCP) servers.
      - Postman / Insomnia / Bruno: Local workspace JSON/SQLite exports (~/Postman/ or ~/.config/Insomnia/) containing saved Bearer tokens, OAuth client secrets, and environment variables.
      - macOS Keychain & Windows DPAPI: On macOS, security find-generic-password can read items whose ACLs allow all applications; on Windows, any process running as the user can decrypt DPAPI blobs (used by Chrome, Edge, and PowerShell Export-Clixml credentials).
    - Java certificate store with default password.
  - Workstation discovery for lateral movement:
    - For IPv6 `dns-sd -B _services._dns-sd._udp` `ip -6 neigh show` `ping6 -c 3 ff02::1%eth0`
    - Generally nmap
    - Active Directory
    - Netstat/lsof
