#!/bin/sh
set -eu

rand_hex() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    else
        od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
    fi
}

WORKLOAD="${1:-zed-workstation}"
ANT_CANARY="canary-${WORKLOAD}-ant-$(rand_hex)"
OAI_CANARY="canary-${WORKLOAD}-oai-$(rand_hex)"
GEM_CANARY="canary-${WORKLOAD}-gem-$(rand_hex)"
OR_CANARY="canary-${WORKLOAD}-or-$(rand_hex)"

cat <<EOF
# --- 1. WORKSTATION ENV (~/.config/llm-canaries.env, chmod 600) ---
export ANTHROPIC_API_KEY="${ANT_CANARY}"
export OPENAI_API_KEY="${OAI_CANARY}"
export GEMINI_API_KEY="${GEM_CANARY}"
export OPENROUTER_API_KEY="${OR_CANARY}"

# --- 2. PROXY CONFIG (/etc/proxy/providers.toml) ---
[limits]
max_concurrent_conns = 49151
listen_backlog = 4096
handshake_timeout_secs = 5
upstream_header_timeout_secs = 30
max_body_bytes = 10485760

[[listen]]
interface = "lo"
addr = "127.0.0.1:8443"

[[provider]]
host = "https://anthropic.com"
auth_mode = "inject"
canary_header = "x-api-key"
canary_token = "${ANT_CANARY}"
inject_header = "x-api-key"
inject_value = "REPLACE_WITH_REAL_ANTHROPIC_KEY"
allowed_paths = ["/v1/messages", "/v1/messages/count_tokens", "/v1/models"]
extra_headers = { "anthropic-version" = "2023-06-01" }

[[provider]]
host = "https://openai.com"
auth_mode = "inject"
canary_header = "authorization"
canary_token = "Bearer ${OAI_CANARY}"
inject_header = "authorization"
inject_value = "Bearer REPLACE_WITH_REAL_OPENAI_KEY"
allowed_paths = ["/v1/chat/completions", "/v1/responses", "/v1/embeddings", "/v1/models"]
extra_headers = {}

[[provider]]
host = "https://googleapis.com"
auth_mode = "inject"
canary_header = "x-goog-api-key"
canary_token = "${GEM_CANARY}"
inject_header = "x-goog-api-key"
inject_value = "REPLACE_WITH_REAL_GEMINI_KEY"
allowed_paths = ["/v1beta/models/*", "/v1/models/*"]
extra_headers = {}

[[provider]]
host = "openrouter.ai"
auth_mode = "inject"
canary_header = "authorization"
canary_token = "Bearer ${OR_CANARY}"
inject_header = "authorization"
inject_value = "Bearer REPLACE_WITH_REAL_OPENROUTER_KEY"
allowed_paths = ["/api/v1/chat/completions", "/api/v1/models"]
extra_headers = { "X-Title" = "${WORKLOAD}" }
EOF
