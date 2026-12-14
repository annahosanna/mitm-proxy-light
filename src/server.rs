use http_body_util::{combinators::BoxBody, BodyExt, Limited};
use hyper::{
    body::{Bytes, Incoming},
    service::service_fn,
    Request, StatusCode,
};
use hyper_rustls::HttpsConnector;
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::TlsAcceptor;

use crate::{
    config::{BoxError, LimitsConfig, ProviderRule},
    policy::{authorize_and_rewrite, extract_validated_hostname, reject},
    tls_dns::DotDnssecResolver,
};

pub type UpstreamClient =
    Client<HttpsConnector<HttpConnector<DotDnssecResolver>>, BoxBody<Bytes, BoxError>>;

pub async fn run_accept_loop(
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

            let Some(sni_raw) = tls.get_ref().1.server_name() else {
                return;
            };
            let Some(sni_host) = extract_validated_hostname(sni_raw) else {
                return;
            };
            let negotiated_sni = sni_host.to_ascii_lowercase();

            let svc = service_fn(move |req: Request<Incoming>| {
                let (client, rules, negotiated_sni) =
                    (client.clone(), rules.clone(), negotiated_sni.clone());
                async move {
                    let (mut parts, incoming_body) = req.into_parts();
                    if let Err(resp) =
                        authorize_and_rewrite(&mut parts, &negotiated_sni, &rules, max_body_bytes)
                    {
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
                        Ok(Err(_)) => Ok(reject(
                            StatusCode::BAD_GATEWAY,
                            "Upstream connection failed\n",
                        )),
                        Err(_) => Ok(reject(StatusCode::GATEWAY_TIMEOUT, "Upstream timed out\n")),
                    }
                }
            });

            let _ = Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });
    }
}
