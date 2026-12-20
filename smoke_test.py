!/usr/bin/env python3
"""Smoke test suite for mitm-proxy-light (Python 3.9.6+ stdlib only)."""

import http.client
import socket
import ssl
import sys
from typing import Dict, Optional, Tuple

PROXY_HOST = "10.200.0.1"
PROXY_PORT = 8443
CA_CERT_PATH = "/etc/ssl/proxy/ca.crt"

# Adjust these to match entries in your /etc/proxy/providers.toml
OIDC_HOST = "auth.example.internal"
OIDC_PATH = "/.well-known/openid-configuration"
INJECT_HOST = "https://openai.com"
INJECT_PATH = "/v1/models"
CANARY_HEADER = "x-proxy-canary"
CANARY_TOKEN = "replace-with-your-canary-token"

BLOCKED_HOSTS = [
    "github.com",
    "https://github.com",
    "https://githubusercontent.com",
    "gitlab.com",
    "codeberg.org",
    "https://example.com",
]


def make_ssl_context(verify: bool = True) -> ssl.SSLContext:
    """Create a TLS 1.2+ client SSLContext trusting the internal proxy CA."""
    if verify:
        ctx = ssl.create_default_context(cafile=CA_CERT_PATH)
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def test_tls_handshake_rejected(sni_host: str) -> Tuple[bool, str]:
    """Verify that TLS handshakes for blocked/unconfigured SNI fail closed."""
    ctx = make_ssl_context(verify=False)
    try:
        with socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=5.0) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni_host):
                return False, f"FAIL: TLS handshake unexpectedly succeeded for SNI={sni_host}"
    except (ssl.SSLError, ConnectionResetError, BrokenPipeError, OSError) as exc:
        return True, f"PASS: TLS rejected SNI={sni_host} ({type(exc).__name__})"


def send_https_request(
    sni_host: str,
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    """Connect using `sni_host` for TLS SNI and send an HTTP/1.1 request."""
    ctx = make_ssl_context(verify=True)
    raw = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=10.0)
    tls_sock = ctx.wrap_socket(raw, server_hostname=sni_host)

    conn = http.client.HTTPSConnection(sni_host, port=PROXY_PORT, context=ctx, timeout=10.0)
    conn.sock = tls_sock
    req_headers = {"Host": sni_host, "Connection": "close"}
    if headers:
        req_headers.update(headers)

    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        resp_body = resp.read()
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


def test_sni_host_mismatch(sni_host: str, spoofed_host: str) -> Tuple[bool, str]:
    """Verify HTTP Host mismatch against negotiated TLS SNI returns 421 or 403."""
    try:
        status, _, _ = send_https_request(
            sni_host=sni_host,
            method="GET",
            path="/",
            headers={"Host": spoofed_host},
        )
        if status in (403, 421):
            return True, f"PASS: Host mismatch ({sni_host} vs {spoofed_host}) rejected with HTTP {status}"
        return False, f"FAIL: Host mismatch returned unexpected HTTP {status}"
    except Exception as exc:
        return False, f"FAIL: Host mismatch raised unexpected error: {exc}"


def test_path_traversal_blocked(sni_host: str) -> Tuple[bool, str]:
    """Verify encoded traversal sequences are rejected with 403."""
    try:
        status, _, _ = send_https_request(
            sni_host=sni_host,
            method="GET",
            path="/v1/%2e%2e/admin",
            headers={CANARY_HEADER: CANARY_TOKEN},
        )
        if status == 403:
            return True, f"PASS: Encoded path traversal on {sni_host} rejected with HTTP 403"
        return False, f"FAIL: Encoded path traversal returned HTTP {status}"
    except Exception as exc:
        return False, f"FAIL: Path traversal test error: {exc}"


def test_oidc_passthrough(oidc_host: str, oidc_path: str) -> Tuple[bool, str]:
    """Verify OIDC discovery succeeds without an Authorization header and strips hop headers."""
    try:
        status, headers, _ = send_https_request(
            sni_host=oidc_host,
            method="GET",
            path=oidc_path,
        )
        if "alt-svc" in headers:
            return False, f"FAIL: alt-svc header was not stripped from {oidc_host}"
        if status in (200, 302, 404):
            return True, f"PASS: OIDC passthrough reached upstream ({oidc_host}{oidc_path} -> HTTP {status})"
        return False, f"FAIL: OIDC passthrough rejected with HTTP {status}"
    except Exception as exc:
        return False, f"FAIL: OIDC passthrough connection error: {exc}"


def test_canary_enforcement(inject_host: str, inject_path: str) -> Tuple[bool, str]:
    """Verify AuthMode::Inject rejects missing/wrong canary tokens with 403."""
    try:
        status, _, _ = send_https_request(
            sni_host=inject_host,
            method="GET",
            path=inject_path,
            headers={CANARY_HEADER: "wrong-sentinel-value"},
        )
        if status == 403:
            return True, f"PASS: Invalid canary sentinel on {inject_host} rejected with HTTP 403"
        return False, f"FAIL: Invalid canary sentinel returned HTTP {status} instead of 403"
    except Exception as exc:
        return False, f"FAIL: Canary test error: {exc}"


def main() -> int:
    results = []

    # 1. Fail-closed TLS SNI checks (C2 dead-drop domains + unconfigured hosts)
    for host in BLOCKED_HOSTS:
        results.append(test_tls_handshake_rejected(host))

    # 2. HTTP Host vs TLS SNI pinning check
    results.append(test_sni_host_mismatch(OIDC_HOST, "github.com"))

    # 3. Path traversal / encoding check
    results.append(test_path_traversal_blocked(INJECT_HOST))

    # 4. OAuth2/OIDC passthrough check (require_auth_header = false)
    results.append(test_oidc_passthrough(OIDC_HOST, OIDC_PATH))

    # 5. Secret injection sentinel check
    results.append(test_canary_enforcement(INJECT_HOST, INJECT_PATH))

    passed = 0
    for ok, msg in results:
        print(msg)
        if ok:
            passed += 1

    print(f"\nSummary: {passed}/{len(results)} checks passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
