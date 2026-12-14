#!/bin/sh
set -eu

CFG="${CFG:-/etc/proxy/providers.toml}"
HOSTS=$(awk -F'"' '/^host[[:space:]]*=/ {print $2}' "$CFG")

for h in $HOSTS; do
    for ip in $(dig @127.0.0.1 -p 1053 +short "$h" | grep -E '^[0-9.]+$'); do
        nft add element inet mitm_proxy llm_ips "{ $ip }" 2>/dev/null || true
    done
done
