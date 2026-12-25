//! Pool-key components of inline TLS material (issue #8297).
//!
//! A resolved config derives them once. The keys must stay exactly what
//! `CertSource::pool_key_component` renders, must follow the material, and must
//! never contain it.

use std::borrow::Cow;

use ferrum_edge::config::types::BackendTlsConfig;
use ferrum_edge::tls::backend::append_backend_tls_pool_key_fields;
use ferrum_edge::tls::source::{CertSource, InlineKeyComponents, InlineKeySlot, MaterialKind};

const GLOBAL_KEY_PATH: &str = "/operator/client|1.key";

fn pem(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// The CA, certificate and key fields of the key `tls` produces.
fn material_fields(tls: &BackendTlsConfig, global_cert: Option<&str>) -> [String; 3] {
    let mut key = String::new();
    append_backend_tls_pool_key_fields(
        &mut key,
        tls,
        tls.effective_client_cert_path(global_cert),
        tls.effective_client_key_path(global_cert.map(|_| GLOBAL_KEY_PATH)),
        true,
        None,
    );
    assert!(!key.contains("BEGIN"), "{key}");
    assert!(!key.contains("material"), "{key}");
    let mut fields = key.split('|').map(str::to_string);
    std::array::from_fn(|_| fields.next().expect("material field"))
}

fn component(source: &str) -> String {
    CertSource::parse(source, MaterialKind::Unknown).pool_key_component()
}

#[test]
fn inline_material_keeps_its_exact_component_on_every_use() {
    let ca = pem("CERTIFICATE", "material-ca");
    let cert = pem("CERTIFICATE", "material-cert");
    let key = pem("PRIVATE KEY", "material-key");
    let tls = BackendTlsConfig {
        server_ca_cert_path: Some(ca.clone()),
        client_cert_path: Some(cert.clone()),
        client_key_path: Some(key.clone()),
        ..BackendTlsConfig::default_verify()
    };
    let expected = [component(&ca), component(&cert), component(&key)];
    let clone = tls.clone();
    for _ in 0..2 {
        assert_eq!(material_fields(&tls, None), expected);
        assert_eq!(material_fields(&clone, None), expected);
    }
    assert_eq!(tls, clone, "derived components are not part of equality");
}

#[test]
fn a_global_identity_never_takes_the_configs_own_component() {
    let ca = pem("CERTIFICATE", "material-ca");
    let global = pem("CERTIFICATE", "material-global");
    let mut tls = BackendTlsConfig {
        server_ca_cert_path: Some(ca.clone()),
        ..BackendTlsConfig::default_verify()
    };
    let escaped_key_path = "/operator/client%7C1.key".to_string();
    for _ in 0..2 {
        assert_eq!(
            material_fields(&tls, Some(&global)),
            [component(&ca), component(&global), escaped_key_path.clone()]
        );
        // Without the global pair the same config presents no identity.
        assert_eq!(
            material_fields(&tls, None),
            [component(&ca), String::new(), String::new()]
        );
    }

    tls.suppress_global_client_identity = true;
    assert_eq!(
        material_fields(&tls, Some(&global)),
        [component(&ca), String::new(), String::new()]
    );
}

#[test]
fn a_config_derived_from_a_used_one_follows_its_own_material() {
    let first = pem("CERTIFICATE", "material-one");
    // Same length, so only the content tells them apart.
    let second = pem("CERTIFICATE", "material-two");
    let used = BackendTlsConfig {
        server_ca_cert_path: Some(first.clone()),
        client_cert_path: Some(first.clone()),
        ..BackendTlsConfig::default_verify()
    };
    assert_eq!(material_fields(&used, None)[0], component(&first));

    let mut reloaded = used.clone();
    reloaded.server_ca_cert_path = Some(second.clone());
    let fields = material_fields(&reloaded, None);
    assert_eq!(fields[0], component(&second));
    assert_eq!(fields[1], component(&first));
    assert_eq!(material_fields(&used, None)[0], component(&first));
}

/// Whatever a caller does to the fields after a key was derived, the key names
/// the present material. No debug assertion is involved.
#[test]
fn edited_fields_always_give_the_component_of_the_present_text() {
    let one = pem("CERTIFICATE", "material-one");
    let two = pem("CERTIFICATE", "material-two");
    assert_eq!(one.len(), two.len());
    let with_ca = |ca: &str| BackendTlsConfig {
        server_ca_cert_path: Some(ca.to_string()),
        ..BackendTlsConfig::default_verify()
    };
    let ca_field = |tls: &BackendTlsConfig| material_fields(tls, None)[0].clone();

    // Edited in place: same allocation, same length.
    let mut tls = with_ca(&one);
    assert_eq!(ca_field(&tls), component(&one));
    let source = tls.server_ca_cert_path.as_mut().unwrap();
    let address = source.as_ptr();
    let at = source.find("one").unwrap();
    source.replace_range(at..at + 3, "two");
    assert_eq!(source.as_ptr(), address);
    assert_eq!(ca_field(&tls), component(&two));

    // Dropped, then replaced.
    tls.server_ca_cert_path = None;
    assert_eq!(ca_field(&tls), "");
    tls.server_ca_cert_path = Some(one.clone());
    assert_eq!(ca_field(&tls), component(&one));

    // Cloned before and after the first key, then edited.
    let base = with_ca(&one);
    let mut early = base.clone();
    early.server_ca_cert_path = Some(two.clone());
    assert_eq!(ca_field(&early), component(&two));
    assert_eq!(ca_field(&base), component(&one));
    let mut late = base.clone();
    late.server_ca_cert_path = Some(two.clone());
    assert_eq!(ca_field(&late), component(&two));
    assert_eq!(ca_field(&base), component(&one));

    // Fields swapped between two configs, and between two positions.
    let mut left = with_ca(&one);
    let mut right = with_ca(&two);
    assert_eq!(ca_field(&left), component(&one));
    assert_eq!(ca_field(&right), component(&two));
    std::mem::swap(
        &mut left.server_ca_cert_path,
        &mut right.server_ca_cert_path,
    );
    assert_eq!(ca_field(&left), component(&two));
    assert_eq!(ca_field(&right), component(&one));
    left.client_cert_path = Some(one.clone());
    material_fields(&left, None);
    std::mem::swap(&mut left.server_ca_cert_path, &mut left.client_cert_path);
    let fields = material_fields(&left, None);
    assert_eq!(fields[0], component(&one));
    assert_eq!(fields[1], component(&two));
}

#[test]
fn clones_share_a_component_and_other_text_is_digested() {
    let own = pem("CERTIFICATE", "material-own");
    let other = pem("CERTIFICATE", "material-oth");
    let original = InlineKeyComponents::default();
    // Cloned before anything was derived, as a per-target proxy clone is.
    let clone = original.clone();
    let derived = clone.component_of(InlineKeySlot::ServerCa, &own);
    for _ in 0..2 {
        let reused = original.component_of(InlineKeySlot::ServerCa, &own);
        assert!(std::ptr::eq(&*reused, &*derived), "derived once for both");
        assert_eq!(reused, component(&own));

        let foreign = original.component_of(InlineKeySlot::ServerCa, &other);
        assert!(matches!(foreign, Cow::Owned(_)));
        assert_eq!(foreign, component(&other));
    }
    let debug = format!("{original:?}");
    assert!(!debug.contains("BEGIN") && !debug.contains("material"));
}
