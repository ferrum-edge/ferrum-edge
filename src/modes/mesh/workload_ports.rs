//! The ports the application behind a Sidecar uses.
//!
//! The application and its sidecar share one network namespace, so a listener
//! the sidecar opens for a route can take a port from the application. The mesh
//! slice names the application's ports only while the control plane publishes
//! its pod, which it does once the pod is Ready. An injected sidecar starts, and
//! opens its listeners, before the application container does. It therefore also
//! reads the ports from [`WORKLOAD_PORTS_ENV`], which the injector fills from
//! the pod spec.

use std::collections::{BTreeSet, HashSet};

use super::MeshRuntimeConfig;
use super::config::{MeshService, Workload};
use super::slice::{MeshSlice, resolve_local_workloads, workload_has_local_identity};
use crate::startup::quoted_config_value;

/// Env var naming the ports the workload behind this sidecar serves.
pub const WORKLOAD_PORTS_ENV: &str = "FERRUM_MESH_WORKLOAD_PORTS";

/// [`WORKLOAD_PORTS_ENV`] value for a workload that serves no port.
const NO_WORKLOAD_PORTS: &str = "none";

/// Parse a [`WORKLOAD_PORTS_ENV`] value: comma-separated ports, or `none` for a
/// workload that serves none. Unset or empty means "not stated" (`None`), which
/// is different from "serves none".
pub fn parse_workload_ports(raw: Option<&str>) -> Result<Option<BTreeSet<u16>>, String> {
    let raw = raw.map(str::trim).unwrap_or_default();
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.eq_ignore_ascii_case(NO_WORKLOAD_PORTS) {
        return Ok(Some(BTreeSet::new()));
    }
    raw.split(',')
        .map(|entry| {
            let entry = entry.trim();
            entry
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| {
                    format!(
                        "{WORKLOAD_PORTS_ENV}: invalid entry {}; expected a port in 1-65535, or \
                         {NO_WORKLOAD_PORTS:?} alone",
                        quoted_config_value(WORKLOAD_PORTS_ENV, entry)
                    )
                })
        })
        .collect::<Result<BTreeSet<u16>, String>>()
        .map(Some)
}

/// Render `ports` so that [`parse_workload_ports`] reads the same set back.
pub fn format_workload_ports(ports: &BTreeSet<u16>) -> String {
    if ports.is_empty() {
        return NO_WORKLOAD_PORTS.to_string();
    }
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The ports the workload behind this Sidecar uses, or `None` when nothing
/// describes that workload.
///
/// The union of every source that names one:
/// - the ports stated in [`WORKLOAD_PORTS_ENV`];
/// - the workload's own record in the slice, and the target ports of the
///   Services it backs;
/// - the listener and endpoint ports of its `Sidecar` `ingress[]`;
/// - while the slice has no own record, the target ports of the namespace's
///   Services that could select this workload.
///
/// Several workloads can share one identity, and while this pod is not Ready
/// the only record with its identity can be another workload's. With stated
/// ports, a record that lists a port outside them is therefore not taken for
/// this workload's own, unless it also lists every stated port (a container
/// added after injection) or `FERRUM_MESH_WORKLOAD_LABELS` selected it; the
/// ports it declares belong to that other workload. Without stated ports,
/// nothing tells the two apart, and every record with this identity counts.
///
/// `own_ports` are the data plane's own listeners, which a pod record lists as
/// container ports of the injected sidecar.
#[doc(hidden)]
pub fn workload_served_ports(
    runtime: &MeshRuntimeConfig,
    mesh_slice: &MeshSlice,
    own_ports: &HashSet<u16>,
) -> Option<BTreeSet<u16>> {
    let stated = runtime.workload_ports.as_ref();
    let mut ports = stated.cloned().unwrap_or_default();
    for listener in &mesh_slice.local_ingress_listeners {
        ports.insert(listener.port);
        if listener.endpoint_unix_path.is_none() {
            ports.insert(listener.endpoint_port);
        }
    }

    let mut known = stated.is_some() || !mesh_slice.local_ingress_listeners.is_empty();
    if let Some(local_spiffe) = runtime.workload_spiffe_id.as_deref() {
        let (workloads, services) = match mesh_slice.local_inbound_workloads.as_deref() {
            Some(local) => (local, mesh_slice.local_inbound_services.as_slice()),
            None => (
                mesh_slice.workloads.as_slice(),
                mesh_slice.services.as_slice(),
            ),
        };
        let local_cluster = mesh_slice
            .multi_cluster
            .as_ref()
            .and_then(|multi_cluster| multi_cluster.local_cluster.as_deref());
        let mut own = resolve_local_workloads(
            workloads,
            local_spiffe,
            &mesh_slice.labels,
            mesh_slice.labels_ambiguous,
            services,
            local_cluster,
        );
        if let Some(stated) = stated
            && runtime.workload_labels.is_empty()
        {
            own.retain(|workload| describes_this_pod(workload, stated, own_ports));
        }
        if !own.is_empty() {
            known = true;
            for workload in own {
                add_workload_ports(&mut ports, workload, services);
            }
        } else {
            // `local_inbound_workloads` is empty when the identity is
            // ambiguous, so read the wider inventory as well.
            let same_identity: Vec<&Workload> = mesh_slice
                .workloads
                .iter()
                .chain(workloads)
                .filter(|workload| {
                    workload_has_local_identity(workload, local_spiffe, local_cluster)
                })
                .collect();
            if stated.is_none() {
                known |= !same_identity.is_empty();
                for workload in &same_identity {
                    add_workload_ports(&mut ports, workload, &mesh_slice.services);
                }
            }
            let possible = possible_service_targets(
                &runtime.namespace,
                local_spiffe,
                &mesh_slice.services,
                &same_identity,
            );
            known |= !possible.is_empty();
            ports.extend(possible);
        }
    }
    ports.remove(&0);
    known.then_some(ports)
}

/// Whether `workload`, which carries this sidecar's identity, can be the record
/// of the pod whose ports are `stated`.
fn describes_this_pod(
    workload: &Workload,
    stated: &BTreeSet<u16>,
    own_ports: &HashSet<u16>,
) -> bool {
    let lists_only_known_ports = workload
        .ports
        .iter()
        .all(|port| stated.contains(&port.port) || own_ports.contains(&port.port));
    let lists_every_stated_port = stated
        .iter()
        .all(|stated| workload.ports.iter().any(|port| port.port == *stated));
    lists_only_known_ports || (!stated.is_empty() && lists_every_stated_port)
}

/// Add `workload`'s container ports and the target ports of the Services it
/// backs.
fn add_workload_ports(ports: &mut BTreeSet<u16>, workload: &Workload, services: &[MeshService]) {
    ports.extend(workload.ports.iter().map(|port| port.port));
    ports.extend(
        services
            .iter()
            .filter(|service| {
                service.name == workload.service_name
                    && service.namespace == workload.attached_service_namespace()
            })
            .flat_map(|service| &service.ports)
            .filter_map(|port| port.backend_port_for(&workload.ports)),
    );
}

/// The target ports of the Services in `namespace` that select this identity,
/// or no published workload at all, except those a workload with the same
/// identity declares. A named target port resolves only against a declared
/// container port, which the stated ports already cover.
fn possible_service_targets(
    namespace: &str,
    local_spiffe: &str,
    services: &[MeshService],
    same_identity: &[&Workload],
) -> BTreeSet<u16> {
    let declared_elsewhere = |target: &u16| {
        same_identity
            .iter()
            .flat_map(|workload| &workload.ports)
            .any(|port| port.port == *target)
    };
    services
        .iter()
        .filter(|service| {
            service.namespace == namespace
                && (service.workloads.is_empty()
                    || service
                        .workloads
                        .iter()
                        .any(|reference| reference.spiffe_id.as_str() == local_spiffe))
        })
        .flat_map(|service| &service.ports)
        .filter_map(|port| port.backend_port_for(&[]))
        .filter(|target| !declared_elsewhere(target))
        .collect()
}
