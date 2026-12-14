#!/bin/sh
set -eu

CA_CRT="${CA_CRT:-/etc/ssl/ca/ca.crt}"
CA_KEY="${CA_KEY:-/etc/ssl/ca/ca.key}"
CFG="${CFG:-/etc/proxy/providers.toml}"

mkdir -p /etc/ssl/proxy /etc/ssl/unbound
chmod 750 /etc/ssl/proxy /etc/ssl/unbound

HOSTS=$(awk -F'"' '/^host[[:space:]]*=/ {print $2}' "$CFG")

for HOST in $HOSTS; do
    openssl req -newkey rsa:2048 -nodes \
        -keyout "/etc/ssl/proxy/${HOST}.key" \
        -out "/tmp/${HOST}.csr" \
        -subj "/CN=${HOST}"

    openssl x509 -req -in "/tmp/${HOST}.csr" \
        -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
        -out "/etc/ssl/proxy/${HOST}.crt" -days 90 -sha256 \
        -extfile <(printf "subjectAltName=DNS:%s" "$HOST")

    rm -f "/tmp/${HOST}.csr"
    chown root:proxyuser "/etc/ssl/proxy/${HOST}.key" "/etc/ssl/proxy/${HOST}.crt"
    chmod 640 "/etc/ssl/proxy/${HOST}.key"
    chmod 644 "/etc/ssl/proxy/${HOST}.crt"
done

openssl req -newkey rsa:2048 -nodes \
    -keyout /etc/ssl/unbound/dot.key \
    -out /tmp/dot.csr \
    -subj "/CN=localhost"

openssl x509 -req -in /tmp/dot.csr \
    -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
    -out /etc/ssl/unbound/dot.crt -days 365 -sha256 \
    -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:10.0.1.2")

rm -f /tmp/dot.csr
chown root:unbound /etc/ssl/unbound/dot.key /etc/ssl/unbound/dot.crt
chmod 640 /etc/ssl/unbound/dot.key
chmod 644 /etc/ssl/unbound/dot.crt
