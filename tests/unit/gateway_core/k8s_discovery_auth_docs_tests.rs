//! Kubernetes service-discovery credentials as documented (issue #7842).
//!
//! `FEATURES.md` said the provider needs "in-cluster credentials or a
//! configured kubeconfig", but the provider never reads a kubeconfig: it uses
//! the service-account token file, or (only when that file is absent) the
//! `KUBE_TOKEN` environment variable against `KUBERNETES_SERVICE_HOST` /
//! `KUBERNETES_SERVICE_PORT`. These checks keep the docs and the provider in
//! step. The token fallback's runtime behaviour is pinned in
//! `service_discovery_tests.rs`.

use std::path::PathBuf;

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
}

fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn provider_reads_kube_token_and_service_host_but_no_kubeconfig() {
    let source = read("src/service_discovery/kubernetes.rs");
    for needle in [
        "std::env::var(\"KUBE_TOKEN\")",
        "std::env::var(\"KUBERNETES_SERVICE_HOST\")",
        "std::env::var(\"KUBERNETES_SERVICE_PORT\")",
    ] {
        assert!(source.contains(needle), "provider no longer reads {needle}");
    }
    for kubeconfig_reader in [
        "KUBECONFIG",
        "FERRUM_K8S_KUBECONFIG_PATH",
        "Kubeconfig::",
        "kube::config",
    ] {
        assert!(
            !source.contains(kubeconfig_reader),
            "the provider now reads a kubeconfig ({kubeconfig_reader}): update FEATURES.md, \
             docs/configuration.md and docs/kubernetes_deployment.md"
        );
    }
}

#[test]
fn features_does_not_promise_kubeconfig_discovery() {
    let features = normalized(&read("FEATURES.md"));
    assert!(
        !features.contains("Requires in-cluster credentials or a configured kubeconfig"),
        "FEATURES.md must not claim Kubernetes discovery reads a kubeconfig"
    );
    assert!(
        features.contains("outside a pod, with a bearer token in `KUBE_TOKEN`")
            && features.contains("It does not read a kubeconfig."),
        "FEATURES.md must name the credentials the provider actually uses"
    );
}

#[test]
fn deployment_and_configuration_docs_describe_the_out_of_cluster_path() {
    let deployment = normalized(&read("docs/kubernetes_deployment.md"));
    for needle in [
        "Discovery does not read a kubeconfig",
        "`KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT` to the API server's address",
        "`KUBE_TOKEN` to a bearer token allowed to list EndpointSlices",
        "only when the service-account token file (`/var/run/secrets/kubernetes.io/serviceaccount/token`) does not exist",
        "`FERRUM_TLS_CA_BUNDLE_PATH` to a bundle containing the API server's CA",
    ] {
        assert!(
            deployment.contains(needle),
            "docs/kubernetes_deployment.md is missing: {needle}"
        );
    }
    let configuration = normalized(&read("docs/configuration.md"));
    assert!(
        configuration.contains("Applies to the CRD controller only: Kubernetes service discovery never reads a kubeconfig"),
        "FERRUM_K8S_KUBECONFIG_PATH must say it does not configure discovery"
    );
    assert!(
        configuration.contains("Outside a pod it uses the `KUBE_TOKEN` environment variable"),
        "the Kubernetes provider section must name KUBE_TOKEN"
    );
}
