//! A reconcile translates on the blocking pool and publishes from its own task.
//!
//! The runtime has one worker, which is the test thread, and one blocking
//! thread, which the test can hold. While it is held a translation cannot run,
//! so whatever the reconcile does in the meantime is done on the runtime.

use std::sync::mpsc;

use kube::api::{ApiResource, DynamicObject};
use kube::runtime::reflector;
use kube::runtime::watcher::Event;
use serde_json::json;

use super::*;
use crate::k8s_controller::resource_store::CrdResourceStore;

const HOST: &str = "app.example.com";

fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("test runtime")
        .block_on(test);
}

/// The only blocking thread of the runtime, held until this is released or
/// dropped.
struct HeldBlockingThread(mpsc::Sender<()>);

impl HeldBlockingThread {
    async fn hold() -> Self {
        let (release, released) = mpsc::channel::<()>();
        let (started, running) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let _ = started.send(());
            let _ = released.recv();
        });
        running.await.expect("the blocking thread must start");
        Self(release)
    }

    fn release(self) {
        drop(self.0);
    }
}

/// One VirtualService in a store, and everything a reconcile publishes to.
struct Cluster {
    stores: Arc<tokio::sync::Mutex<ResourceStoreSet>>,
    config: Arc<ArcSwap<GatewayConfig>>,
    overlay: K8sOverlaySlot,
    metrics: Arc<ControllerMetrics>,
    initial: Arc<GatewayConfig>,
}

impl Cluster {
    fn new() -> Self {
        let api_version = "networking.istio.io/v1";
        let resource = ApiResource {
            group: "networking.istio.io".to_string(),
            version: "v1".to_string(),
            api_version: api_version.to_string(),
            kind: "VirtualService".to_string(),
            plural: "virtualservices".to_string(),
        };
        let object = DynamicObject::new("app", &resource)
            .within("default")
            .data(json!({
                "spec": {
                    "hosts": [HOST],
                    "http": [{
                        "route": [{ "destination": { "host": "app", "port": { "number": 8080 } } }]
                    }]
                }
            }));
        let mut writer = reflector::store::Writer::new(resource);
        writer.apply_watcher_event(&Event::Init);
        writer.apply_watcher_event(&Event::InitApply(object));
        writer.apply_watcher_event(&Event::InitDone);
        let mut stores = ResourceStoreSet::new();
        assert!(stores.add_store(Arc::new(CrdResourceStore::new(
            api_version.to_string(),
            "VirtualService".to_string(),
            writer.as_reader(),
        ))));

        let initial = Arc::new(GatewayConfig::default());
        Self {
            stores: Arc::new(tokio::sync::Mutex::new(stores)),
            config: Arc::new(ArcSwap::new(Arc::clone(&initial))),
            overlay: empty_k8s_overlay_slot(),
            metrics: Arc::new(ControllerMetrics::new()),
            initial,
        }
    }

    fn start_reconcile(&self) -> tokio::task::JoinHandle<()> {
        let context = ReconcileContext {
            config_arc: Arc::clone(&self.config),
            overlay_slot: Arc::clone(&self.overlay),
            broadcasts: Arc::new(NamespaceBroadcasts::new(8)),
            cp_scope: CpScope::All,
            dp_registry: Arc::new(DpNodeRegistry::new()),
            mesh_update_tx: broadcast::channel(8).0,
            mesh_registry: Arc::new(MeshNodeRegistry::new()),
            publication_gate: CpPublicationGate::new(),
            namespace: "default".to_string(),
            controller_namespace: "ferrum-system".to_string(),
            cluster_domain: "cluster.local".to_string(),
            istio_root_namespace: "istio-system".to_string(),
            watch_namespaces: vec!["default".to_string()],
            trust_domain: TrustDomain::new("cluster.local").expect("test trust domain"),
            pod_discovery_enabled: false,
            allow_selectorless_external_endpoints: false,
            gateway_api_data_plane_service_namespace: None,
            gateway_api_data_plane_service_name: None,
            gateway_api_status_address: None,
            mesh_sidecar_ingress_enforced: false,
            mesh_overlay_authority: false,
            mesh_config_outbound_policy_enabled: false,
            gateway_status_writer: None,
            istio_status_writer: None,
            metrics: Arc::clone(&self.metrics),
            revision: Arc::new(K8sConfigRevisionTracker::new(None)),
            node_waypoint_inventory: NodeWaypointInventory::new(),
            pod_claim_inventory: PodClaimInventory::new(),
        };
        tokio::spawn(do_reconcile(Arc::clone(&self.stores), context))
    }

    fn assert_unpublished(&self) {
        assert!(Arc::ptr_eq(&self.config.load_full(), &self.initial));
        assert!(self.overlay.load().is_none());
        assert_eq!(self.metrics.snapshot().config_publications, 0);
    }
}

/// Run every task that is ready, many times over.
async fn let_other_tasks_run() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

#[test]
fn translation_leaves_the_runtime_free_and_is_published_when_it_ends() {
    run(async {
        let cluster = Cluster::new();
        let held = HeldBlockingThread::hold().await;
        let reconcile = cluster.start_reconcile();

        let_other_tasks_run().await;
        assert_eq!(cluster.metrics.snapshot().reconciliations, 1);
        assert!(
            !reconcile.is_finished(),
            "the translation must wait for the blocking pool"
        );
        cluster.assert_unpublished();

        held.release();
        tokio::time::timeout(Duration::from_secs(60), reconcile)
            .await
            .expect("the reconcile must end")
            .expect("the reconcile must not fail");
        assert!(
            cluster
                .config
                .load()
                .proxies
                .iter()
                .any(|proxy| proxy.hosts.iter().any(|host| host == HOST))
        );
        assert!(cluster.overlay.load().is_some());
        let counters = cluster.metrics.snapshot();
        assert_eq!(counters.config_publications, 1);
        assert_eq!(counters.translations_abandoned, 0);
    });
}

/// A blocking job cannot be cancelled. The one of an aborted reconcile still
/// runs to its end, but it must not publish what it translated.
#[test]
fn an_aborted_reconcile_publishes_nothing_when_its_translation_ends() {
    run(async {
        let cluster = Cluster::new();
        let held = HeldBlockingThread::hold().await;
        let reconcile = cluster.start_reconcile();
        let_other_tasks_run().await;

        reconcile.abort();
        let ended = reconcile
            .await
            .expect_err("the reconcile must be cancelled");
        assert!(ended.is_cancelled());

        // The pool runs its jobs in order on one thread, so the translation has
        // ended once this one has.
        let after_translation = tokio::task::spawn_blocking(|| ());
        held.release();
        tokio::time::timeout(Duration::from_secs(60), after_translation)
            .await
            .expect("the blocking pool must drain")
            .expect("the last job must not fail");
        let_other_tasks_run().await;
        cluster.assert_unpublished();
    });
}
