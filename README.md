# A Lightweight MITM Proxy To Prevent Exfiltration

### Status

- This is an idea insipred by the recent securtity incidents.
- If it breaks, you get to keep both pieces.

### Inspiration

This was originally inspired by OpenBSD pf, OpenBSD proxies, unveil()/pledge(), and privilage seperation - however Seoul does not support ACPI sufficently to boot OpenBSD and thus the project was moved to Alpine.
To keep the TCB small, s6 is used for the init system.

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

### Things To Add

- Refuse compressed (gzip) data. That way I do not need to worry about a larger TCB, or memory issues it might cause
- Validate content to remove invisible unicode characters. Add this as a configuration option to specific sites. (Again a full on json parser would increase TCB)
- Add jitter to prevent exfiltration by inter packet delay, or send on constant wall clock modulas
- Method allow/deny
- Path filtering (allowed paths, should parameters be passed in a URL, character normalization, strip invalid character). Potentially : multiple method:content type:path tuples to specifically limit access.
- Byte rate limit per canary
- Byte limit for a single request.
- Normalise characters in headers, case etc. to prevent exfiltration.
- Prevent long lived idle requests, potentially for C2. Keep-Alive / Idle Short bursts; drops after idle timeout (15–60s). VS.Held open for hours/days via TCP keep-alives or HTTP/2 PINGs; SSE / Streaming Bound to web apps; predictable media/API payloads. VS. long periods of silence punctuated by small command bursts; HTTP Framing Standard SETTINGS, flow control, and clean END_STREAM VS. Missing WINDOW_UPDATE, rhythmic 1-byte chunks, or PING abuse.
- Explicit TLS ALPN Enforcement: Force ALPN negotiation strictly to http/1.1 or h2
- Reject unknown protocols or raw TCP upgrades (Connection: Upgrade, WebSockets) to prevent tunnel smuggling over allowed ports.
- Block hard coded IP as hostname
- Outbound Request-Response Correlation (Anti-Tunneling): Enforce a strict 1:1 request-to-response state machine per stream
- Block unsolicited server-pushed frames (PUSH_PROMISE in HTTP/2) or unexpected asynchronous downstream payloads.

### Things To Maybe add

- Raw byte count logging (for anomaly detection).
- Reconstruct headers to a constant order to prevent data exfiltration by headers (Ordered header allow list).
- Detect poison canary or other policy violations and block source (not by modifying firewall rules) Potentially this could mean disabling the VMM network stack via out of band signalling. Canaries created via a cron job on an end user workstation that is a hash of a canary seed and moduls a time window T+1 to T-1.
- Put Honeypots/Tarpits on VMM virtual network segment to detect lateral movment attempts. Use out of band signalling to disable VMM network stack.
- Chained event log (each entry contains its own hash and a hash of the previous entry), which includes basic connection information.
- One process per connection; or - seperate processes for decryption, apply filtering (and whatnot), and re-encryption. This allows landlock to be applied seperately to each. And finally a forth process that reads key or configuration information from the vm-vault. That enables another process to request information for a specific destination host, without exposing the entire configuration file.
- Ingress text normalization.
- Streaming JSON structural scanner/validator (which counts `{`/`}` and `[`/`]`) without parsing json
- Check that first few bytes for content-type look correct.

### Things NOT To Add

- Token counting and billing (Other proxies already do this)
- Decompression expands the TCB as well as uses an unknown amount of memory.
- JSON parser. While it could be useful for normalization (removing white space), its complexity increase risk to much.
- Reverse SSH socket to yubikey for touch autorization of data through proxy; or AFK detection, wherein nothing should be being sent if user is AFK.
- TLS stack fingerprinting - by re-encrypting this already acts like a data diode.
- DLP (Detect private IPs, propriatry, or confidental information leaving in a payload). There is software for DLP already.
- Igress poison response detection. (This is an egress proxy and parsing and figuring out what represents poison is beyond the scope of this proxy)
- Normally data to an LLM is repeated. Detect patterns of not repeated data.
- Chaining exfiltation. The detection complexity seems too high. This is when data is recived from one source, and relayed to an LLM with instructions to send the data somewhere else.
- Canary and whatever else are likely base64 encoded, so it would not be easy to search for exfiltration of it.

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
