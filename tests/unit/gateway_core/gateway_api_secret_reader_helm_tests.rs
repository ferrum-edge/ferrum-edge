//! Static chart contract for issue #8061: the `ferrum-gateway` chart can
//! render the namespaced RBAC a Gateway API data plane needs to read its
//! listener certificate Secrets.
//!
//! A data plane reads each `k8s://<namespace>/<secret>` listener reference
//! with its own ServiceAccount and withdraws the listener when the read is
//! forbidden. The grant is opt-in, data-plane-only, `get`-only, namespaced,
//! limited to named Secrets unless an entry opts out (issue #8095), and never
//! for the shared `default` ServiceAccount. Most tests pin the chart source and
//! need no `helm` binary; the `renders_*` and `refuses_*` ones render the chart
//! (helm is preinstalled on the CI runners, and they fail on CI without it).

use std::path::PathBuf;
use std::process::Command;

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

fn helm_available() -> bool {
    let found = Command::new("helm")
        .arg("version")
        .output()
        .is_ok_and(|out| out.status.success());
    if !found {
        assert!(
            std::env::var_os("CI").is_none(),
            "helm must be available on CI to render the ferrum-gateway chart"
        );
        eprintln!("skipping: no helm binary on PATH");
    }
    found
}

/// `helm template` of the data-plane example with the Secret reader enabled,
/// plus `sets`: the rendered manifests, or helm's error text.
fn render(sets: &[&str]) -> Result<String, String> {
    let chart = chart_root();
    let mut cmd = Command::new("helm");
    cmd.args(["template", "ferrum-dp"])
        .arg(&chart)
        .args(["--namespace", "edge", "-f"])
        .arg(chart.join("examples/dp-values.yaml"))
        .args(["--set", "gatewayApi.secretReaderRbac.enabled=true"]);
    for set in sets {
        cmd.args(["--set", set]);
    }
    let out = cmd.output().expect("run helm");
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// The rendered Roles, in document order.
fn roles(rendered: &str) -> Vec<&str> {
    rendered
        .split("\n---")
        .filter(|document| document.contains("\nkind: Role\n"))
        .collect()
}

#[test]
fn values_default_the_secret_reader_off() {
    let values = read("values.yaml");
    let idx = values
        .find("gatewayApi:\n  secretReaderRbac:\n    enabled: false")
        .expect("gatewayApi.secretReaderRbac.enabled must default to false");
    let block = &values[idx..values.len().min(idx + 200)];
    assert!(
        block.contains("- namespace: \"\"")
            && block.contains("resourceNames: []")
            && block.contains("allowAllSecrets: false"),
        "the default entry names the served namespace and no Secrets, without the opt-in"
    );
    assert!(
        values.contains("ferrum_frontend_tls_withdrawn_listeners")
            && values.contains("EVERY Secret in the"),
        "values.yaml must say what a missing grant does and what allowAllSecrets grants"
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
    // The chart cannot see a FERRUM_NAMESPACE a ferrum.conf sets,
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
    // FERRUM_NAMESPACE is reserved in extraEnv, so ferrum.conf is the only
    // source the message may name.
    assert!(!validate.contains("extraEnv"));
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
        (
            "has no resourceNames for namespace",
            "a forgotten list must not grant every Secret",
        ),
        (
            "sets both resourceNames and allowAllSecrets=true",
            "a contradictory entry must not pick one meaning silently",
        ),
        (
            "is not a Kubernetes namespace name",
            "an inherited ferrumNamespace may not be a Kubernetes name",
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
    assert_eq!(entry["properties"]["allowAllSecrets"]["type"], "boolean");
}

/// `ferrumNamespace` follows the binary's namespace rule, not the Kubernetes
/// one: a database-mode namespace such as `Prod_A` is valid.
#[test]
fn schema_checks_ferrum_namespace_like_the_binary() {
    let schema: serde_json::Value =
        serde_json::from_str(&read("values.schema.json")).expect("values.schema.json parses");
    let namespace = &schema["properties"]["ferrumNamespace"];
    let max = ferrum_edge::config::types::MAX_NAMESPACE_LENGTH;
    assert_eq!(namespace["maxLength"], max);
    let pattern = regex::Regex::new(namespace["pattern"].as_str().expect("a pattern"))
        .expect("a valid pattern");
    assert!(pattern.is_match(""), "empty means the binary default");
    for name in [
        "ferrum",
        "team-a",
        "Prod_A",
        "a.b",
        "0",
        "-a",
        ".a",
        "_a",
        "a b",
        "a/b",
        "a\n",
        "caf\u{e9}",
    ] {
        assert_eq!(
            pattern.is_match(name),
            ferrum_edge::config::types::validate_namespace(name).is_ok(),
            "{name:?}"
        );
    }
}

#[test]
fn renders_only_the_named_secrets() {
    if !helm_available() {
        return;
    }
    let rendered = render(&[
        "ferrumNamespace=shop",
        "gatewayApi.secretReaderRbac.secrets[0].resourceNames={shop-tls,shop-ecdsa-tls}",
        "gatewayApi.secretReaderRbac.secrets[1].namespace=certs",
        "gatewayApi.secretReaderRbac.secrets[1].resourceNames={wildcard-tls}",
    ])
    .expect("a grant that names its Secrets renders");
    let roles = roles(&rendered);
    assert_eq!(roles.len(), 2, "one Role per entry:\n{rendered}");
    for (role, namespace, secrets) in [
        (roles[0], "shop", &["shop-tls", "shop-ecdsa-tls"][..]),
        (roles[1], "certs", &["wildcard-tls"][..]),
    ] {
        assert!(
            role.contains(&format!("namespace: \"{namespace}\"")),
            "{role}"
        );
        assert!(role.contains("resourceNames:"), "{role}");
        for secret in secrets {
            assert!(role.contains(&format!("- {secret}\n")), "{role}");
        }
    }
}

#[test]
fn renders_a_namespace_wide_grant_only_with_the_opt_in() {
    if !helm_available() {
        return;
    }
    let rendered = render(&[
        "ferrumNamespace=shop",
        "gatewayApi.secretReaderRbac.secrets[0].allowAllSecrets=true",
    ])
    .expect("the explicit opt-in renders");
    let roles = roles(&rendered);
    assert_eq!(roles.len(), 1, "{rendered}");
    assert!(!roles[0].contains("resourceNames"), "{}", roles[0]);
}

#[test]
fn refuses_unnamed_contradictory_and_misplaced_grants() {
    if !helm_available() {
        return;
    }
    const NAMES: &str = "gatewayApi.secretReaderRbac.secrets[0].resourceNames={shop-tls}";
    let cases: [(&[&str], &str); 6] = [
        (
            &["ferrumNamespace=shop"],
            "has no resourceNames for namespace \"shop\"",
        ),
        (
            &[
                "ferrumNamespace=shop",
                NAMES,
                "gatewayApi.secretReaderRbac.secrets[1].namespace=certs",
            ],
            "has no resourceNames for namespace \"certs\"",
        ),
        (
            &[
                "ferrumNamespace=shop",
                NAMES,
                "gatewayApi.secretReaderRbac.secrets[0].allowAllSecrets=true",
            ],
            "sets both resourceNames and allowAllSecrets=true",
        ),
        (
            &["ferrumNamespace=Prod_A", NAMES],
            "resolves to namespace \"Prod_A\", which is not a Kubernetes namespace name",
        ),
        (&[NAMES], "while ferrumNamespace is unset"),
        (&["ferrumNamespace=-shop", NAMES], "ferrumNamespace"),
    ];
    for (sets, message) in cases {
        let error = render(sets).expect_err("the chart must refuse this grant");
        assert!(error.contains(message), "{sets:?}: {error}");
    }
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
        readme.contains("gatewayApi.secretReaderRbac") && readme.contains("allowAllSecrets: true"),
        "chart README must document gatewayApi.secretReaderRbac and its opt-in"
    );
    let docs = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/frontend_tls.md"),
    )
    .expect("read docs/frontend_tls.md");
    assert!(
        docs.contains("gatewayApi.secretReaderRbac")
            && docs.contains("allowAllSecrets")
            && !docs.contains("The `ferrum-gateway` chart does not render this RBAC."),
        "frontend_tls.md must point at the chart grant"
    );
    assert!(
        docs.contains("ferrum_frontend_tls_withdrawn_listeners")
            && docs.contains("still reports `Programmed=True`"),
        "frontend_tls.md must say how a withdrawal is seen, and that status does not show it"
    );
}
