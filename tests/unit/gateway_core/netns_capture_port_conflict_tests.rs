//! A capture port that another socket of the pod holds is reported per address
//! family, for as long as it is held.

use super::*;
use std::sync::Mutex;

/// Every pod has its own netns. `held` lists the netns and family whose capture
/// port another socket holds; an address in `unavailable` fails for another
/// reason, like `[::1]` in a pod without IPv6.
#[derive(Default)]
struct PortBackend {
    held: Mutex<HashSet<(u64, CaptureFamily)>>,
    unavailable: Mutex<HashSet<(u64, CaptureFamily)>>,
}

impl NetnsBackend for PortBackend {
    fn netns_key(&self, target: &PodCaptureTarget) -> Result<u64, String> {
        target
            .cgroup_path
            .parse()
            .map_err(|_| "mock netns unresolved".to_string())
    }

    fn open_listener(
        &self,
        target: &PodCaptureTarget,
        capture_addr: SocketAddr,
    ) -> Result<OpenedNetnsListener, ListenerOpenError> {
        let family = if capture_addr.is_ipv4() {
            CaptureFamily::Ipv4
        } else {
            CaptureFamily::Ipv6
        };
        let key = (self.netns_key(target).unwrap(), family);
        if self.held.lock().unwrap().contains(&key) {
            return Err(ListenerOpenError::PortInUse);
        }
        if self.unavailable.lock().unwrap().contains(&key) {
            return Err(ListenerOpenError::Unavailable);
        }
        let (stop, _) = watch::channel(false);
        Ok(OpenedNetnsListener::new(stop, None))
    }
}

struct Pods(Vec<PodCaptureTarget>);

impl PodCaptureSource for Pods {
    fn list_targets(&self) -> Vec<PodCaptureTarget> {
        self.0.clone()
    }
}

fn manager(netns: &[u64]) -> NetnsCaptureManager<PortBackend> {
    let pods = netns
        .iter()
        .map(|netns| PodCaptureTarget {
            pod_uid: format!("pod-{netns}"),
            cgroup_path: netns.to_string(),
            source_identity: None,
            source_ips: PodCaptureSourceIps::default(),
        })
        .collect();
    NetnsCaptureManager::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 15001)),
        Arc::new(Pods(pods)),
        PortBackend::default(),
        Duration::from_secs(1),
    )
}

#[test]
fn a_held_capture_port_is_reported_until_the_listener_opens() {
    let mut manager = manager(&[1, 2, 3]);
    // Pod 1 lost the port in both families, pod 2 in one, pod 3 in none.
    manager.backend.held.lock().unwrap().extend([
        (1, CaptureFamily::Ipv4),
        (1, CaptureFamily::Ipv6),
        (2, CaptureFamily::Ipv4),
    ]);

    for _ in 0..2 {
        assert_eq!(manager.reconcile_once(), 2);
        assert_eq!(
            manager.port_conflicts,
            OutboundCapturePortConflicts { ipv4: 2, ipv6: 1 },
            "each pass reports the current state, not a running total"
        );
    }

    manager.backend.held.lock().unwrap().clear();
    assert_eq!(manager.reconcile_once(), 3);
    assert_eq!(
        manager.port_conflicts,
        OutboundCapturePortConflicts::default()
    );
}

#[test]
fn a_listener_that_fails_for_another_reason_is_not_a_port_conflict() {
    let mut manager = manager(&[1]);
    manager
        .backend
        .unavailable
        .lock()
        .unwrap()
        .insert((1, CaptureFamily::Ipv6));

    assert_eq!(manager.reconcile_once(), 1);
    assert_eq!(
        manager.port_conflicts,
        OutboundCapturePortConflicts::default()
    );
}
