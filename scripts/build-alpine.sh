#!/bin/sh
set -eu

apk add --no-cache rust cargo musl-dev linux-headers file

RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --target x86_64-unknown-linux-musl

BIN="target/x86_64-unknown-linux-musl/release/llm-mitm-proxy"
file "$BIN"
ldd "$BIN" 2>&1 || true

install -m 755 "$BIN" /usr/local/bin/llm-mitm-proxy
