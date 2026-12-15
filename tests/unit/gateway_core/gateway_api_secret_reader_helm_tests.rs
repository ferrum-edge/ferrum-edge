//! Static chart contract for issue #8061: the `ferrum-gateway` chart can
//! render the namespaced RBAC a Gateway API data plane needs to read its
//! listener certificate Secrets.
//!
//! A data plane reads each `k8s://<namespace>/<secret>` listener reference
//! with its own ServiceAccount and withdraws the listener when the read is
//! forbidden. The grant is opt-in, data-plane-only, `get`-only, namespaced,
//! and never for the shared `default` ServiceAccount. Hosted CI renders the
//! chart with `helm`; these tests pin the chart source without a local `helm`
//! binary.

use std::path::PathBuf;

fn chart_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("charts/ferrum-gateway")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(chart_root().join(rel)).unwrap_or_else(|e| {
        panic!("failed to read charts/ferrum-gateway/{rel}: {e}");
    })
}

fn define_body<'a>(helpers: &'a str, name: &str) -> &'a str {
    helpers
        .split(&format!("{{{{- define \"{name}\" -}}}}"))
        .nth(1)
        .and_then(|rest| rest.split("{{- define ").next())
        .unwrap_or_else(|| panic!("_helpers.tpl must define {name}"))
}

#[test]
fn values_default_the_secret_reader_off() {
    let values = read("values.yaml");
    let idx = values
        .find("gatewayApi:\n  secretReaderRbac:\n    enabled: false")
        .expect("gatewayApi.secretReaderRbac.enabled must default to false");
    let block = &values[idx..values.len().min(idx + 200)];
    assert!(
        block.contains("- namespace: \"\"") && block.contains("resourceNames: []"),
        "the default entry names the served namespace and no Secrets"
    );
    assert!(
        values.contains("ferrum_frontend_tls_withdrawn_listeners")
            && values.contains("EVERY Secret in the"),
        "values.yaml must say what a missing grant does and what an empty resourceNames grants"
    );
}

#[test]
fn template_grants_get_on_secrets_only_in_dp_mode() {
    let template = read("templates/gateway-api-secret-reader.yaml");
    assert!(
        template.contains("{{- if and $rbac.enabled (eq .Values.mode \"dp\") }}"),
        "the grant renders only when enabled and only in mode=dp"
    );
    assert!(
        template.contains("kind: Role\n") && template.contains("kind: RoleBinding\n"),
        "one Role and RoleBinding per entry"
    );
    assert!(
        !template.contains("ClusterRole"),
        "the grant is namespaced, never cluster-wide"
    );
    assert!(
        template.contains("resources: [\"secrets\"]") && template.contains("verbs: [\"get\"]"),
        "the data plane only ever issues get on a named Secret"
    );
    let verbs: Vec<&str> = template
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("verbs:"))
        .collect();
    assert_eq!(
        verbs,
        vec!["verbs: [\"get\"]"],
        "get is the only verb granted (no list, watch, or write)"
    );
    let resources: Vec<&str> = template
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("resources:"))
        .collect();
    assert_eq!(
        resources,
        vec!["resources: [\"secrets\"]"],
        "Secrets are the only resource granted"
    );
    assert!(
        template.contains("- apiGroups: [\"\"]"),
        "only the core API group"
    );
    assert!(
        template.contains("{{- with $grant.resourceNames }}")
            && template.contains("resourceNames:"),
        "resourceNames scope the grant whenever they are set"
    );
    // Quoted: a valid namespace such as `null` or `true` must not render as
    // a YAML null or boolean and land the grant somewhere else.
    assert!(
        template.contains("namespace: {{ $namespace | quote }}")
            && !template.contains("namespace: {{ $namespace }}")
            && template.contains("ferrum-gateway.gatewayApiSecretNamespace"),
        "each Role lives in its entry's namespace, rendered as a string"
    );
    assert!(
        template
            .contains("name: {{ include \"ferrum-gateway.serviceAccountName\" $root | quote }}")
            && template.contains("namespace: {{ $root.Release.Namespace | quote }}"),
        "the subject is this release's ServiceAccount"
    );
}

/// A Role can live in a shared namespace (a Secret a ReferenceGrant lends),
/// where another release's objects would otherwise render the same name: a
/// release of the same name from another namespace, or a long release name
/// that the 63-character limit truncates to the same prefix. Helm's ownership
/// check would then fail the second install. A digest of the release
/// namespace and name is unique to the release across the cluster.
#[test]
fn object_names_carry_a_digest_unique_to_the_release() {
    let template = read("templates/gateway-api-secret-reader.yaml");
    assert!(
        template.contains(
            "{{- $releaseKey := printf \"%s/%s\" .Release.Namespace .Release.Name | sha256sum | trunc 8 -}}"
        ) && template.contains("(printf \"-secret-reader-%s-%d\" $releaseKey $index)"),
        "Role and RoleBinding names must include a digest of the release namespace and name"
    );
}

#[test]
fn an_empty_namespace_is_ferrum_namespace_and_never_a_guess() {
    let helpers = read("templates/_helpers.tpl");
    let body = define_body(&helpers, "ferrum-gateway.gatewayApiSecretNamespace");
    assert!(
        body.contains("{{- $grant.namespace | default .root.Values.ferrumNamespace -}}"),
        "an entry without a namespace falls back to ferrumNamespace only"
    );
    // The chart cannot see a FERRUM_NAMESPACE a ferrum.conf or extraEnv sets,
    // so guessing the binary's `ferrum` default could grant the wrong
    // namespace: validation refuses the entry instead.
    assert!(
        !body.contains("default \"ferrum\""),
        "the Secret namespace must never default to a guessed `ferrum`"
    );
    let validate = define_body(&helpers, "ferrum-gateway.validateGatewayApiSecretReader");
    assert!(
        validate.contains("{{- if eq $namespace \"\" -}}")
            && validate.contains("has an entry without a namespace while ferrumNamespace is unset"),
        "an entry that resolves to no namespace must fail render"
    );
}

#[test]
fn validation_refuses_unsafe_or_meaningless_grants() {
    let helpers = read("templates/_helpers.tpl");
    let validate = define_body(&helpers, "ferrum-gateway.validate");
    assert!(
        validate.contains("{{- include \"ferrum-gateway.validateGatewayApiSecretReader\" . -}}"),
        "chart validation must run the Secret reader checks"
    );
    let body = define_body(&helpers, "ferrum-gateway.validateGatewayApiSecretReader");
    for (needle, why) in [
        (
            "gatewayApi.secretReaderRbac.enabled=true requires mode=dp",
            "only a data plane reads listener Secrets",
        ),
        (
            "needs at least one gatewayApi.secretReaderRbac.secrets entry",
            "an enabled grant must name a namespace",
        ),
        (
            "more than once",
            "a namespace appears in one entry, so its resourceNames live in one Role",
        ),
        (
            "shared \\\"default\\\" ServiceAccount",
            "the grant must never reach every pod running as `default`",
        ),
    ] {
        assert!(body.contains(needle), "{why}: missing {needle:?}");
    }
    // Trimmed: `"default "` renders (unquoted, in the Deployment) as the
    // shared `default` ServiceAccount.
    assert!(body.contains("(include \"ferrum-gateway.serviceAccountName\" . | trim) \"default\""));
}

#[test]
fn schema_rejects_unknown_keys_and_bad_names() {
    let schema: serde_json::Value =
        serde_json::from_str(&read("values.schema.json")).expect("values.schema.json parses");
    let reader = &schema["properties"]["gatewayApi"]["properties"]["secretReaderRbac"];
    assert_eq!(
        schema["properties"]["gatewayApi"]["additionalProperties"],
        false
    );
    assert_eq!(reader["additionalProperties"], false);
    assert_eq!(reader["properties"]["enabled"]["type"], "boolean");
    let entry = &reader["properties"]["secrets"]["items"];
    assert_eq!(entry["additionalProperties"], false);
    assert!(entry["properties"]["namespace"]["pattern"].is_string());
    assert!(entry["properties"]["resourceNames"]["items"]["pattern"].is_string());
}

#[test]
fn notes_tell_dp_operators_what_was_granted_or_that_nothing_was() {
    let notes = read("templates/NOTES.txt");
    assert!(
        notes.contains("Gateway API listener Secrets: ServiceAccount")
            && notes.contains("no RBAC rendered (gatewayApi.secretReaderRbac.enabled=false)")
            && notes.contains("ferrum_frontend_tls_withdrawn_listeners"),
        "NOTES.txt must describe the grant, or its absence and how to spot it"
    );
}

#[test]
fn docs_describe_the_chart_grant() {
    let readme = read("README.md");
    assert!(
        readme.contains("gatewayApi.secretReaderRbac"),
        "chart README must document gatewayApi.secretReaderRbac"
    );
    let docs = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/frontend_tls.md"),
    )
    .expect("read docs/frontend_tls.md");
    assert!(
        docs.contains("gatewayApi.secretReaderRbac")
            && !docs.contains("The `ferrum-gateway` chart does not render this RBAC."),
        "frontend_tls.md must point at the chart grant"
    );
    assert!(
        docs.contains("ferrum_frontend_tls_withdrawn_listeners")
            && docs.contains("still reports `Programmed=True`"),
        "frontend_tls.md must say how a withdrawal is seen, and that status does not show it"
    );
}
