//! A SPIFFE Workload API agent that accepts the connection and then says
//! nothing must not hold the client.
//!
//! A Unix socket accepts connections even while the process behind it is
//! frozen, so "connected" proves nothing about the agent. Every wait here uses
//! short limits passed in by the test.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ferrum_edge::identity::workload_api::client::{
    WORKLOAD_API_ANSWER_TIMEOUT_SECS, WORKLOAD_API_HTTP2_KEEPALIVE_INTERVAL_SECS,
};
use ferrum_edge::identity::workload_api::fetch_loop::install_test_bundle;
use ferrum_edge::identity::workload_api::proto::spiffe_workload_api_server::{
    SpiffeWorkloadApi, SpiffeWorkloadApiServer,
};
use ferrum_edge::identity::workload_api::proto::{
    JwtBundlesRequest, JwtBundlesResponse, JwtsvidRequest, JwtsvidResponse, ValidateJwtsvidRequest,
    ValidateJwtsvidResponse, X509BundlesRequest, X509BundlesResponse, X509svidRequest,
    X509svidResponse,
};
use ferrum_edge::identity::workload_api::{
    FetchLoopConfig, FetchLoopMetricsSource, SvidFetchHandle, WorkloadApiClient,
    WorkloadApiClientError, WorkloadApiTimings, spawn_fetch_loop_with_handle,
};
use ferrum_edge::identity::{SpiffeId, SvidBundle, TrustBundle, TrustBundleSet};
use ferrum_edge::plugins::prometheus_metrics::MetricsRegistry;
use tokio::net::{UnixListener, UnixStream};
use tokio_stream::wrappers::UnixListenerStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};

type AgentStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

/// An agent whose streaming RPCs return response headers at once.
/// `FetchX509SVID` then stays silent; `FetchJWTBundles` sends one (empty, and
/// therefore valid) bundle map first when `answers_jwt_bundles` is set.
#[derive(Clone, Copy)]
struct HeadersOnlyAgent {
    answers_jwt_bundles: bool,
}

#[tonic::async_trait]
impl SpiffeWorkloadApi for HeadersOnlyAgent {
    type FetchX509SVIDStream = AgentStream<X509svidResponse>;
    type FetchX509BundlesStream = AgentStream<X509BundlesResponse>;
    type FetchJWTBundlesStream = AgentStream<JwtBundlesResponse>;

    async fn fetch_x509svid(
        &self,
        _request: Request<X509svidRequest>,
    ) -> Result<Response<Self::FetchX509SVIDStream>, Status> {
        Ok(Response::new(Box::pin(tokio_stream::pending::<
            Result<X509svidResponse, Status>,
        >())))
    }

    async fn fetch_x509_bundles(
        &self,
        _request: Request<X509BundlesRequest>,
    ) -> Result<Response<Self::FetchX509BundlesStream>, Status> {
        Err(Status::unimplemented("not part of this fixture"))
    }

    async fn fetch_jwtsvid(
        &self,
        _request: Request<JwtsvidRequest>,
    ) -> Result<Response<JwtsvidResponse>, Status> {
        Err(Status::unimplemented("not part of this fixture"))
    }

    async fn fetch_jwt_bundles(
        &self,
        _request: Request<JwtBundlesRequest>,
    ) -> Result<Response<Self::FetchJWTBundlesStream>, Status> {
        let first: Option<Result<JwtBundlesResponse, Status>> = self
            .answers_jwt_bundles
            .then(JwtBundlesResponse::default)
            .map(Ok);
        Ok(Response::new(Box::pin(
            tokio_stream::iter(first).chain(tokio_stream::pending()),
        )))
    }

    async fn validate_jwtsvid(
        &self,
        _request: Request<ValidateJwtsvidRequest>,
    ) -> Result<Response<ValidateJwtsvidResponse>, Status> {
        Err(Status::unimplemented("not part of this fixture"))
    }
}

fn serve_agent(path: &Path, agent: HeadersOnlyAgent) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(path).expect("bind agent socket");
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(SpiffeWorkloadApiServer::new(agent))
            .serve_with_incoming(UnixListenerStream::new(listener))
            .await;
    })
}

fn short_answer(answer: Duration) -> WorkloadApiTimings {
    WorkloadApiTimings {
        answer,
        ..WorkloadApiTimings::production()
    }
}

fn socket_in(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    dir.path().join(name)
}

fn assert_answer_timeout<T>(result: Result<T, WorkloadApiClientError>, expected_rpc: &str) {
    match result {
        Err(WorkloadApiClientError::AnswerTimeout { rpc, .. }) => assert_eq!(rpc, expected_rpc),
        Err(other) => panic!("{expected_rpc} must fail with an answer timeout, got: {other}"),
        Ok(_) => panic!("{expected_rpc} must not succeed without a message from the agent"),
    }
}

/// grpc-go, which SPIRE serves this API with, closes a connection that pings
/// more often than every 5 minutes. The Kubernetes attestor alone can take 30s
/// before SPIRE answers.
#[test]
fn production_limits_stay_within_what_a_spire_agent_tolerates() {
    let production = WorkloadApiTimings::production();
    assert!(production.keepalive_interval > Duration::from_secs(300));
    assert!(production.answer > Duration::from_secs(30));
    assert_eq!(FetchLoopConfig::default().timings, production);
    // The figures documented in docs/spire_deployment.md.
    assert_eq!(WORKLOAD_API_ANSWER_TIMEOUT_SECS, 60);
    assert_eq!(WORKLOAD_API_HTTP2_KEEPALIVE_INTERVAL_SECS, 330);
}

/// Response headers are not an answer: the stream can stay empty behind them.
#[tokio::test]
async fn an_agent_that_sends_headers_and_no_message_is_abandoned() {
    let dir = tempfile::tempdir().expect("temp dir");
    let socket = socket_in(&dir, "agent.sock");
    let agent = serve_agent(
        &socket,
        HeadersOnlyAgent {
            answers_jwt_bundles: false,
        },
    );

    let mut client = WorkloadApiClient::connect_with_timings(
        socket.to_string_lossy(),
        short_answer(Duration::from_millis(200)),
    )
    .await
    .expect("the socket accepts connections");
    let deadline = Duration::from_secs(20);
    assert_answer_timeout(
        tokio::time::timeout(deadline, client.fetch_x509_svid_stream(None))
            .await
            .expect("FetchX509SVID must be bounded"),
        "FetchX509SVID",
    );
    assert_answer_timeout(
        tokio::time::timeout(deadline, client.fetch_jwt_bundles_stream())
            .await
            .expect("FetchJWTBundles must be bounded"),
        "FetchJWTBundles",
    );
    agent.abort();
}

/// An agent that freezes after its first message leaves the stream open and
/// silent. The HTTP/2 keepalive has to end it.
#[tokio::test]
async fn an_agent_that_freezes_on_an_open_stream_ends_the_stream() {
    let dir = tempfile::tempdir().expect("temp dir");
    let agent_socket = socket_in(&dir, "agent.sock");
    let agent = serve_agent(
        &agent_socket,
        HeadersOnlyAgent {
            answers_jwt_bundles: true,
        },
    );
    // The client reaches the agent through a relay. Once told to freeze, the
    // relay forwards nothing more and keeps both sockets open.
    let relay_socket = socket_in(&dir, "relay.sock");
    let relay_listener = UnixListener::bind(&relay_socket).expect("bind relay socket");
    let (freeze_tx, freeze_rx) = tokio::sync::oneshot::channel::<()>();
    let relay = tokio::spawn(async move {
        let (mut client_side, _) = relay_listener.accept().await.expect("accept client");
        let mut agent_side = UnixStream::connect(&agent_socket)
            .await
            .expect("reach agent");
        tokio::select! {
            _ = freeze_rx => {}
            _ = tokio::io::copy_bidirectional(&mut client_side, &mut agent_side) => {}
        }
        let _held_open = (client_side, agent_side);
        std::future::pending::<()>().await;
    });

    let mut client = WorkloadApiClient::connect_with_timings(
        relay_socket.to_string_lossy(),
        WorkloadApiTimings {
            answer: Duration::from_secs(20),
            keepalive_interval: Duration::from_secs(1),
            keepalive_timeout: Duration::from_secs(1),
        },
    )
    .await
    .expect("connect through the relay");
    let mut stream = Box::pin(
        client
            .fetch_jwt_bundles_stream()
            .await
            .unwrap_or_else(|error| panic!("the agent answers the first message: {error}")),
    );
    let first = stream.next().await.expect("the first message is relayed");
    assert!(first.expect("an empty bundle map is valid").is_empty());

    freeze_tx.send(()).expect("the relay is still running");
    let ended = tokio::time::timeout(Duration::from_secs(20), stream.next())
        .await
        .expect("keepalive must end a stream whose agent froze");
    assert!(
        matches!(ended, Some(Err(WorkloadApiClientError::Rpc(_)))),
        "a frozen agent must surface as a stream error"
    );
    relay.abort();
    agent.abort();
}

/// The fetch loop keeps retrying a frozen agent, reports every failed attempt,
/// and leaves the installed SVID in place.
#[tokio::test]
async fn a_frozen_agent_leaves_the_installed_svid_serving_and_is_reported() {
    // The rotation-failure series is process-wide, so the ID is unique to this
    // test.
    let spiffe_id =
        SpiffeId::new("spiffe://silent-agent.test/ns/default/sa/still-serving").expect("ID");
    let handle = SvidFetchHandle::new();
    install_test_bundle(
        &handle,
        SvidBundle {
            spiffe_id: spiffe_id.clone(),
            cert_chain_der: vec![b"leaf".to_vec()],
            private_key_pkcs8_der: b"key".to_vec().into(),
            trust_bundles: TrustBundleSet::local_only(TrustBundle {
                trust_domain: spiffe_id.trust_domain().clone(),
                x509_authorities: vec![b"root".to_vec()],
                jwt_authorities: Vec::new(),
                refresh_hint_seconds: None,
            }),
        },
    );

    let dir = tempfile::tempdir().expect("temp dir");
    let socket = socket_in(&dir, "agent.sock");
    let listener = UnixListener::bind(&socket).expect("bind frozen agent socket");
    let accepted = Arc::new(AtomicUsize::new(0));
    let agent = tokio::spawn({
        let accepted = accepted.clone();
        async move {
            // Accepts, reads nothing, writes nothing.
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        }
    });

    let fetch_loop = spawn_fetch_loop_with_handle(
        FetchLoopConfig {
            socket_path: socket.to_string_lossy().into_owned(),
            reconnect_backoff: Duration::from_millis(20),
            max_reconnect_backoff: Duration::from_millis(20),
            metrics_source: FetchLoopMetricsSource::SpireAgent,
            timings: short_answer(Duration::from_millis(100)),
            ..Default::default()
        },
        handle.clone(),
    );

    let observed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let output = MetricsRegistry::new().render_uncached();
            let failures = output
                .lines()
                .find(|line| {
                    line.starts_with("ferrum_mesh_cert_rotation_failures_total{")
                        && line.contains(&format!("spiffe_id=\"{spiffe_id}\""))
                        && line.contains("source=\"spire_agent\"")
                })
                .and_then(|line| line.rsplit(' ').next())
                .and_then(|value| value.parse::<f64>().ok())
                .unwrap_or(0.0);
            let ca_unhealthy = output.lines().any(|line| {
                line.starts_with("ferrum_mesh_ca_health{")
                    && line.contains("ca_type=\"spire_agent\"")
                    && line.ends_with("} 0")
            });
            if failures >= 2.0 && ca_unhealthy {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    fetch_loop.abort();
    agent.abort();

    observed.expect("every attempt against a frozen agent must end and be counted");
    assert!(
        accepted.load(Ordering::SeqCst) >= 2,
        "the fetch loop must reconnect after an unanswered attempt"
    );
    let serving = handle.snapshot();
    assert_eq!(
        serving.as_ref().as_ref().map(|bundle| &bundle.spiffe_id),
        Some(&spiffe_id),
        "the installed SVID must stay in place while the agent is silent"
    );
}
