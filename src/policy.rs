use crate::config::{AuthMode, BoxError, ProviderRule};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{body::Bytes, header::HeaderValue, http::request::Parts, Response, StatusCode};
use std::{collections::HashMap, net::IpAddr};

pub fn extract_validated_hostname(raw_authority: &str) -> Option<&str> {
    if raw_authority.starts_with('[') {
        return None;
    }
    let host_only = raw_authority
        .split_once(':')
        .map(|(h, _)| h)
        .unwrap_or(raw_authority);
    if host_only.is_empty() || host_only.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !host_only.contains('.') || host_only.ends_with('.') || host_only.starts_with('.') {
        return None;
    }
    Some(host_only)
}

pub fn reject(status: StatusCode, msg: &'static str) -> Response<BoxBody<Bytes, BoxError>> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::from_static(msg.as_bytes()))
                .map_err(|e| match e {})
                .boxed(),
        )
        .unwrap()
}

fn is_clean_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains("//") {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    !lower.contains("..")
        && !lower.contains("%2e")
        && !lower.contains("%2f")
        && !lower.contains('\\')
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
            let k = kv
                .split_once('=')
                .map(|(k, _)| k)
                .unwrap_or(kv)
                .to_ascii_lowercase();
            !matches!(
                k.as_str(),
                "key" | "api_key" | "apikey" | "access_token" | "token"
            )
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
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

pub fn authorize_and_rewrite(
    parts: &mut Parts,
    negotiated_sni: &str,
    rules: &HashMap<String, ProviderRule>,
    max_body_bytes: usize,
) -> Result<(), Response<BoxBody<Bytes, BoxError>>> {
    let raw_auth = parts
        .uri
        .authority()
        .map(|a| a.as_str())
        .or_else(|| parts.headers.get("host").and_then(|h| h.to_str().ok()))
        .unwrap_or("");
    let Some(http_host) = extract_validated_hostname(raw_auth) else {
        return Err(reject(
            StatusCode::FORBIDDEN,
            "IP literals and invalid hosts are forbidden\n",
        ));
    };

    if !http_host.eq_ignore_ascii_case(negotiated_sni) {
        return Err(reject(
            StatusCode::MISDIRECTED_REQUEST,
            "HTTP Host does not match TLS SNI\n",
        ));
    }

    let Some(rule) = rules.get(negotiated_sni) else {
        return Err(reject(
            StatusCode::FORBIDDEN,
            "Unconfigured provider host\n",
        ));
    };

    let req_path = parts.uri.path().to_string();
    if !is_clean_path(&req_path)
        || !rule
            .allowed_paths
            .iter()
            .any(|pat| path_matches(pat, &req_path))
    {
        return Err(reject(
            StatusCode::FORBIDDEN,
            "Endpoint path not permitted\n",
        ));
    }

    if let Some(len) = parts
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
    {
        if len > max_body_bytes {
            return Err(reject(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload exceeds limit\n",
            ));
        }
    }

    for hdr in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        parts.headers.remove(hdr);
    }

    match rule.auth_mode {
        AuthMode::Inject => {
            let ch = rule.canary_header.as_ref().unwrap();
            let ct = rule.canary_token.as_ref().unwrap();
            let incoming_canary = parts
                .headers
                .get(ch)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !constant_time_eq(incoming_canary.as_bytes(), ct.as_bytes()) {
                return Err(reject(
                    StatusCode::FORBIDDEN,
                    "Invalid or missing provider sentinel\n",
                ));
            }

            for hdr in [
                "x-api-key",
                "x-goog-api-key",
                "authorization",
                "x-forwarded-for",
                "forwarded",
            ] {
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
            parts.uri = format!("https://{negotiated_sni}{req_path}{clean_q}")
                .parse()
                .unwrap();
        }
        AuthMode::Passthrough => {
            if !parts.headers.contains_key("authorization") {
                return Err(reject(
                    StatusCode::UNAUTHORIZED,
                    "Missing Authorization header\n",
                ));
            }
            let pq = parts
                .uri
                .path_and_query()
                .map(|x| x.as_str())
                .unwrap_or("/");
            parts.uri = format!("https://{negotiated_sni}{pq}").parse().unwrap();
        }
    }

    Ok(())
}
