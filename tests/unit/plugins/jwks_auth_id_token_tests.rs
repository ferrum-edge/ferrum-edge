//! `jwks_auth` token-type policy.
//!
//! An ID token and an access token from one issuer are signed by the same key
//! and can carry the same `aud` (the client id). By default a provider refuses
//! a verified token that carries an ID-token marker, unless it opts in with
//! `allow_id_tokens`. `required_token_types` and `required_claims` let an
//! operator require the IdP's access-token shape when its ID tokens carry no
//! marker.

use ferrum_edge::ConsumerIndex;
use ferrum_edge::plugins::jwks_auth::{
    JwksAuth, MAX_REQUIRED_CLAIM_NAME_BYTES, MAX_REQUIRED_CLAIM_VALUE_BYTES,
    MAX_REQUIRED_CLAIM_VALUES, MAX_REQUIRED_CLAIMS, MAX_REQUIRED_TOKEN_TYPE_BYTES,
    MAX_REQUIRED_TOKEN_TYPES,
};
use ferrum_edge::plugins::{Plugin, PluginResult};
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::{Map, Value, json};

use super::jwks_auth_support::{
    build_rsa_jwks_from_pem, create_rs256_token, default_client, make_ctx,
};
use super::plugin_utils::{assert_continue, assert_reject};

const ISSUER: &str = "https://issuer.example.com/realms/r1";
const CLIENT_ID: &str = "orders-api";

fn private_key_pem() -> &'static [u8] {
    include_bytes!("../../../tests/fixtures/test_rsa_private.pem")
}

fn inline_jwks() -> String {
    build_rsa_jwks_from_pem(include_bytes!(
        "../../../tests/fixtures/test_rsa_public.pem"
    ))
    .to_string()
}

/// One provider pinned to [`ISSUER`] and [`CLIENT_ID`], with `extra` merged
/// into its configuration.
fn provider_config(extra: Value) -> Value {
    let mut provider = json!({
        "issuer": ISSUER,
        "jwks": inline_jwks(),
        "audiences": [CLIENT_ID]
    });
    if let (Some(provider), Some(extra)) = (provider.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            provider.insert(key.clone(), value.clone());
        }
    }
    provider
}

fn plugin_with(extra: Value) -> JwksAuth {
    JwksAuth::new(
        &json!({ "providers": [provider_config(extra)] }),
        default_client(),
    )
    .unwrap()
}

fn plugin(allow_id_tokens: Option<bool>) -> JwksAuth {
    match allow_id_tokens {
        Some(allow) => plugin_with(json!({ "allow_id_tokens": allow })),
        None => plugin_with(json!({})),
    }
}

/// The construction error for a single provider carrying `extra`.
fn config_error(extra: Value) -> String {
    JwksAuth::new(
        &json!({ "providers": [provider_config(extra)] }),
        default_client(),
    )
    .map(|_| ())
    .expect_err("configuration must be rejected")
}

/// Keycloak-shaped access token for the client.
fn access_claims() -> Value {
    json!({
        "iss": ISSUER,
        "sub": "u-alice",
        "aud": CLIENT_ID,
        "azp": CLIENT_ID,
        "typ": "Bearer",
        "scope": "openid profile"
    })
}

/// ID token for the same user and client carrying only the payload `typ`
/// marker under test (no `at_hash`, so each marker is exercised alone).
fn id_claims(typ: &str) -> Value {
    json!({
        "iss": ISSUER,
        "sub": "u-alice",
        "aud": CLIENT_ID,
        "azp": CLIENT_ID,
        "typ": typ,
        "nonce": "n-0S6_WzA2Mj",
        "auth_time": UtcTimestamp::now().unix_timestamp()
    })
}

/// [`access_claims`] with `key` set to `value` (or removed when `value` is
/// `None`).
fn access_claims_with(key: &str, value: Option<Value>) -> Value {
    let mut claims = access_claims();
    let object = claims.as_object_mut().unwrap();
    match value {
        Some(value) => {
            object.insert(key.to_string(), value);
        }
        None => {
            object.remove(key);
        }
    }
    claims
}

/// RS256 token with a caller-chosen JOSE header `typ` (`None` omits it),
/// signed by the fixture key under the `kid` the inline JWKS publishes.
fn token_with_header(claims: &Value, typ: Option<&str>) -> String {
    use jsonwebtoken::{EncodingKey, Header, encode};
    let mut claims = claims.clone();
    claims["exp"] = json!(UtcTimestamp::now().unix_timestamp() + 3600);
    let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("test-key-1".to_string());
    header.typ = typ.map(ToOwned::to_owned);
    encode(
        &header,
        &claims,
        &EncodingKey::from_rsa_pem(private_key_pem()).unwrap(),
    )
    .unwrap()
}

fn token_with_header_typ(claims: &Value, typ: &str) -> String {
    token_with_header(claims, Some(typ))
}

async fn authenticate(plugin: &JwksAuth, token: &str) -> (PluginResult, Option<String>) {
    let mut ctx = make_ctx();
    ctx.headers
        .insert("authorization".to_string(), format!("Bearer {token}"));
    let result = plugin
        .authenticate(&mut ctx, &ConsumerIndex::new(&[]))
        .await;
    (result, ctx.authenticated_identity.clone())
}

async fn assert_admitted(plugin: &JwksAuth, token: &str, case: &str) {
    let (result, identity) = authenticate(plugin, token).await;
    assert!(
        matches!(result, PluginResult::Continue),
        "{case}: expected Continue, got {result:?}"
    );
    assert_eq!(identity.as_deref(), Some("u-alice"), "{case}");
}

async fn assert_refused(plugin: &JwksAuth, token: &str, case: &str) {
    let (result, identity) = authenticate(plugin, token).await;
    match result {
        PluginResult::Reject {
            status_code, body, ..
        } => {
            assert_eq!(status_code, 401, "{case}");
            assert_eq!(body, r#"{"error":"Invalid or unrecognized JWT"}"#, "{case}");
        }
        other => panic!("{case}: expected the generic 401, got {other:?}"),
    }
    assert!(identity.is_none(), "{case}: must not authenticate");
}

// ---------------------------------------------------------------------------
// Default ID-token refusal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn id_token_with_client_audience_is_refused_by_default() {
    let plugin = plugin(None);

    // The access token for the same user, client, issuer and key is admitted.
    let access = create_rs256_token(&access_claims(), private_key_pem());
    let (result, identity) = authenticate(&plugin, &access).await;
    assert_continue(result);
    assert_eq!(identity.as_deref(), Some("u-alice"));

    // The ID token is refused with the generic 401, in any case spelling.
    for typ in ["ID", "id", "Id", " ID "] {
        let id_token = create_rs256_token(&id_claims(typ), private_key_pem());
        assert_refused(&plugin, &id_token, &format!("payload typ {typ:?}")).await;
    }

    // An explicit `allow_id_tokens: false` is the same posture.
    let id_token = create_rs256_token(&id_claims("ID"), private_key_pem());
    let (result, identity) = authenticate(&plugin_with_allow(false), &id_token).await;
    assert_reject(result, Some(401));
    assert!(identity.is_none());
}

fn plugin_with_allow(allow: bool) -> JwksAuth {
    plugin(Some(allow))
}

#[tokio::test]
async fn token_use_id_marker_is_refused_by_default() {
    let plugin = plugin(None);
    for token_use in ["id", "ID", " Id "] {
        let claims = access_claims_with("token_use", Some(json!(token_use)));
        let token = create_rs256_token(&claims, private_key_pem());
        assert_refused(&plugin, &token, &format!("token_use {token_use:?}")).await;
    }
    // The access-token value is not a marker.
    let claims = access_claims_with("token_use", Some(json!("access")));
    let token = create_rs256_token(&claims, private_key_pem());
    assert_admitted(&plugin, &token, "token_use access").await;
}

#[tokio::test]
async fn at_hash_and_c_hash_markers_are_refused_by_default() {
    let plugin = plugin(None);
    for claim in ["at_hash", "c_hash"] {
        let claims = access_claims_with(claim, Some(json!("77QmUPtjPfzWtF2AnpK9RQ")));
        let token = create_rs256_token(&claims, private_key_pem());
        assert_refused(&plugin, &token, claim).await;

        // A JSON null is treated as absent.
        let claims = access_claims_with(claim, Some(Value::Null));
        let token = create_rs256_token(&claims, private_key_pem());
        assert_admitted(&plugin, &token, &format!("{claim}: null")).await;
    }
}

#[tokio::test]
async fn nonce_alone_is_not_an_id_token_marker() {
    let plugin = plugin(None);
    let claims = access_claims_with("nonce", Some(json!("n-0S6_WzA2Mj")));
    let token = create_rs256_token(&claims, private_key_pem());
    assert_admitted(&plugin, &token, "access token carrying nonce").await;
}

#[tokio::test]
async fn id_token_header_type_is_refused_by_default() {
    let plugin = plugin(None);
    for typ in [
        "id_token+jwt",
        "ID_TOKEN+JWT",
        "application/id_token+jwt",
        "Application/Id_Token+JWT",
    ] {
        let token = token_with_header_typ(&access_claims(), typ);
        assert_refused(&plugin, &token, &format!("header typ {typ:?}")).await;
    }

    // Ordinary and RFC 9068 access-token header types are unaffected.
    for typ in ["JWT", "at+jwt", "application/at+jwt"] {
        let token = token_with_header_typ(&access_claims(), typ);
        assert_admitted(&plugin, &token, &format!("header typ {typ:?}")).await;
    }
}

#[tokio::test]
async fn non_id_payload_types_are_unaffected() {
    let plugin = plugin(None);
    for typ in [json!("Bearer"), json!("IDENTITY"), json!(42), Value::Null] {
        let claims = access_claims_with("typ", Some(typ.clone()));
        let token = create_rs256_token(&claims, private_key_pem());
        assert_admitted(&plugin, &token, &format!("payload typ {typ}")).await;
    }
}

#[tokio::test]
async fn allow_id_tokens_opt_out_keeps_admitting_id_tokens() {
    let plugin = plugin_with_allow(true);

    let id_token = create_rs256_token(&id_claims("ID"), private_key_pem());
    assert_admitted(&plugin, &id_token, "payload typ ID").await;

    let header_marked = token_with_header_typ(&access_claims(), "id_token+jwt");
    assert_admitted(&plugin, &header_marked, "header typ id_token+jwt").await;

    for (claim, value) in [
        ("token_use", json!("id")),
        ("at_hash", json!("77QmUPtjPfzWtF2AnpK9RQ")),
        ("c_hash", json!("LDktKdoQak3Pk0cnXxCltA")),
    ] {
        let claims = access_claims_with(claim, Some(value));
        let token = create_rs256_token(&claims, private_key_pem());
        assert_admitted(&plugin, &token, claim).await;
    }
}

#[tokio::test]
async fn a_refused_id_token_falls_through_to_a_provider_that_opts_in() {
    // The issuer-pinned provider refuses the ID token; an issuer-less provider
    // over the same key that opts in still accepts it, exactly as a token that
    // fails one provider's audience is tried against the next.
    let strict = provider_config(json!({}));
    let permissive = json!({
        "jwks": inline_jwks(),
        "audiences": [CLIENT_ID],
        "allow_id_tokens": true
    });
    let plugin = JwksAuth::new(
        &json!({ "providers": [strict.clone(), permissive] }),
        default_client(),
    )
    .unwrap();
    let id_token = create_rs256_token(&id_claims("ID"), private_key_pem());
    assert_admitted(&plugin, &id_token, "fallthrough to the permissive provider").await;

    // With no provider opting in, the request gets the generic 401.
    let strict_only = JwksAuth::new(
        &json!({ "providers": [strict, json!({
            "jwks": inline_jwks(),
            "audiences": [CLIENT_ID]
        })] }),
        default_client(),
    )
    .unwrap();
    assert_refused(&strict_only, &id_token, "no provider opts in").await;
}

#[test]
fn allow_id_tokens_must_be_a_boolean() {
    let err = config_error(json!({ "allow_id_tokens": "yes" }));
    assert!(err.contains("allow_id_tokens"), "{err}");
}

// ---------------------------------------------------------------------------
// required_token_types
// ---------------------------------------------------------------------------

#[tokio::test]
async fn required_token_types_admits_only_listed_header_types() {
    let plugin = plugin_with(json!({ "required_token_types": ["at+jwt"] }));

    for typ in [
        "at+jwt",
        "AT+JWT",
        "application/at+jwt",
        "Application/AT+JWT",
    ] {
        let token = token_with_header_typ(&access_claims(), typ);
        assert_admitted(&plugin, &token, &format!("header typ {typ:?}")).await;
    }
    for typ in ["JWT", "jwt", "at+jwt2", "application/jwt", "dpop+jwt"] {
        let token = token_with_header_typ(&access_claims(), typ);
        assert_refused(&plugin, &token, &format!("header typ {typ:?}")).await;
    }

    // A token with no header `typ` is refused.
    let token = token_with_header(&access_claims(), None);
    assert_refused(&plugin, &token, "absent header typ").await;
}

#[tokio::test]
async fn required_token_types_entries_are_normalized() {
    // The configured spelling is case-insensitive and may carry the prefix.
    let plugin = plugin_with(json!({
        "required_token_types": ["Application/AT+JWT", " jwt "]
    }));
    for typ in ["at+jwt", "JWT"] {
        let token = token_with_header_typ(&access_claims(), typ);
        assert_admitted(&plugin, &token, &format!("header typ {typ:?}")).await;
    }
    let token = token_with_header_typ(&access_claims(), "secevent+jwt");
    assert_refused(&plugin, &token, "unlisted header typ").await;
}

#[tokio::test]
async fn required_token_types_does_not_override_the_id_token_refusal() {
    // Listing `JWT` does not admit a `JWT`-typed token carrying an ID-token
    // marker unless `allow_id_tokens` is also set.
    let plugin = plugin_with(json!({ "required_token_types": ["JWT"] }));
    let token = token_with_header_typ(&id_claims("ID"), "JWT");
    assert_refused(&plugin, &token, "ID token with a listed header typ").await;

    let plugin = plugin_with(json!({
        "required_token_types": ["JWT"],
        "allow_id_tokens": true
    }));
    assert_admitted(
        &plugin,
        &token,
        "opted-in ID token with a listed header typ",
    )
    .await;
    let unlisted = token_with_header_typ(&id_claims("ID"), "at+jwt");
    assert_refused(
        &plugin,
        &unlisted,
        "opt-out does not lift required_token_types",
    )
    .await;
}

#[test]
fn required_token_types_config_errors() {
    let too_many: Vec<String> = (0..=MAX_REQUIRED_TOKEN_TYPES)
        .map(|idx| format!("t{idx}+jwt"))
        .collect();
    let too_long = format!("{}+jwt", "a".repeat(MAX_REQUIRED_TOKEN_TYPE_BYTES));
    for (value, expect) in [
        (json!("at+jwt"), "must be an array of strings"),
        (json!({}), "must be an array of strings"),
        (json!([]), "must not be empty"),
        (json!(too_many), "at most"),
        (json!([42]), "must be a string"),
        (json!([""]), "must name a media type"),
        (json!(["  "]), "must name a media type"),
        (json!(["application/"]), "must name a media type"),
        (json!(["at +jwt"]), "visible ASCII"),
        (json!(["at+jwt\u{e9}"]), "visible ASCII"),
        (json!([too_long]), "at most"),
    ] {
        let err = config_error(json!({ "required_token_types": value.clone() }));
        assert!(
            err.contains("required_token_types") && err.contains(expect),
            "{value}: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// required_claims
// ---------------------------------------------------------------------------

#[tokio::test]
async fn required_claims_string_value_must_match_exactly() {
    let plugin = plugin_with(json!({ "required_claims": { "typ": "Bearer" } }));

    let access = create_rs256_token(&access_claims(), private_key_pem());
    assert_admitted(&plugin, &access, "typ Bearer").await;

    for (value, case) in [
        (Some(json!("bearer")), "case differs"),
        (Some(json!("Bearer ")), "trailing space"),
        (Some(json!("Refresh")), "other value"),
        (Some(json!(1)), "number"),
        (Some(json!({ "value": "Bearer" })), "object"),
        (Some(Value::Null), "null"),
        (None, "absent"),
    ] {
        let claims = access_claims_with("typ", value);
        let token = create_rs256_token(&claims, private_key_pem());
        assert_refused(&plugin, &token, case).await;
    }
}

#[tokio::test]
async fn required_claims_accepts_any_listed_value_and_array_claims() {
    let plugin = plugin_with(json!({
        "required_claims": {
            "typ": ["Bearer", "DPoP"],
            "groups": "api-users"
        }
    }));

    for (typ, groups, admitted) in [
        (json!("Bearer"), json!("api-users"), true),
        (json!("DPoP"), json!(["staff", "api-users"]), true),
        (json!(["other", "Bearer"]), json!(["api-users"]), true),
        (json!("Bearer"), json!(["staff"]), false),
        (json!("Bearer"), json!([]), false),
        (json!("Bearer"), json!([1, true]), false),
        (json!("Refresh"), json!("api-users"), false),
    ] {
        let mut claims = access_claims_with("typ", Some(typ.clone()));
        claims["groups"] = groups.clone();
        let token = create_rs256_token(&claims, private_key_pem());
        let case = format!("typ {typ}, groups {groups}");
        if admitted {
            assert_admitted(&plugin, &token, &case).await;
        } else {
            assert_refused(&plugin, &token, &case).await;
        }
    }

    // Every named claim is required.
    let claims = access_claims();
    let token = create_rs256_token(&claims, private_key_pem());
    assert_refused(&plugin, &token, "groups absent").await;
}

#[tokio::test]
async fn required_claims_names_are_literal_top_level_keys() {
    let plugin = plugin_with(json!({
        "required_claims": { "https://example.com/token_kind": "access" }
    }));
    let claims = access_claims_with("https://example.com/token_kind", Some(json!("access")));
    let token = create_rs256_token(&claims, private_key_pem());
    assert_admitted(&plugin, &token, "dotted literal name").await;

    let plugin = plugin_with(json!({ "required_claims": { "realm.kind": "access" } }));
    let nested = access_claims_with("realm", Some(json!({ "kind": "access" })));
    let token = create_rs256_token(&nested, private_key_pem());
    assert_refused(&plugin, &token, "a dot is not a path").await;
}

#[tokio::test]
async fn cognito_style_access_token_policy() {
    let plugin = plugin_with(json!({ "required_claims": { "token_use": "access" } }));
    let access = access_claims_with("token_use", Some(json!("access")));
    let token = create_rs256_token(&access, private_key_pem());
    assert_admitted(&plugin, &token, "token_use access").await;

    // An ID token is refused by the default marker and by the claim policy;
    // with the opt-out set, the claim policy still refuses it.
    let id = access_claims_with("token_use", Some(json!("id")));
    let token = create_rs256_token(&id, private_key_pem());
    assert_refused(&plugin, &token, "token_use id").await;
    let opted_in = plugin_with(json!({
        "required_claims": { "token_use": "access" },
        "allow_id_tokens": true
    }));
    assert_refused(&opted_in, &token, "token_use id with the opt-out").await;
}

#[test]
fn required_claims_config_errors() {
    let mut too_many = Map::new();
    for idx in 0..=MAX_REQUIRED_CLAIMS {
        too_many.insert(format!("claim{idx}"), json!("v"));
    }
    let too_many_values: Vec<String> = (0..=MAX_REQUIRED_CLAIM_VALUES)
        .map(|idx| format!("v{idx}"))
        .collect();
    let long_name = "n".repeat(MAX_REQUIRED_CLAIM_NAME_BYTES + 1);
    let long_value = "v".repeat(MAX_REQUIRED_CLAIM_VALUE_BYTES + 1);
    for (value, expect) in [
        (json!("typ=Bearer"), "must be an object"),
        (json!(["typ", "Bearer"]), "must be an object"),
        (json!({}), "must not be empty"),
        (Value::Object(too_many), "at most"),
        (json!({ "": "Bearer" }), "empty claim"),
        (json!({ long_name: "Bearer" }), "at most"),
        (
            json!({ "typ": 1 }),
            "must be a string or an array of strings",
        ),
        (
            json!({ "typ": true }),
            "must be a string or an array of strings",
        ),
        (
            json!({ "typ": null }),
            "must be a string or an array of strings",
        ),
        (
            json!({ "typ": { "eq": "Bearer" } }),
            "must be a string or an array of strings",
        ),
        (json!({ "typ": [] }), "must not be an empty array"),
        (json!({ "typ": ["Bearer", 1] }), "must be a string"),
        (json!({ "typ": too_many_values }), "at most"),
        (json!({ "typ": "" }), "must not be empty"),
        (json!({ "typ": ["Bearer", ""] }), "must not be empty"),
        (json!({ "typ": long_value }), "at most"),
    ] {
        let err = config_error(json!({ "required_claims": value.clone() }));
        assert!(
            err.contains("required_claims") && err.contains(expect),
            "{value}: {err}"
        );
    }
}

// ---------------------------------------------------------------------------
// Same-issuer siblings must agree on the token-type policy
// ---------------------------------------------------------------------------

fn sibling_error(first: Value, second: Value) -> Option<String> {
    JwksAuth::new(
        &json!({ "providers": [provider_config(first), provider_config(second)] }),
        default_client(),
    )
    .map(|_| ())
    .err()
}

#[test]
fn equivalent_providers_must_agree_on_the_token_type_policy() {
    for (strict, permissive, field) in [
        (
            json!({}),
            json!({ "allow_id_tokens": true }),
            "allow_id_tokens",
        ),
        (
            json!({ "required_token_types": ["at+jwt"] }),
            json!({}),
            "required_token_types",
        ),
        (
            json!({ "required_token_types": ["at+jwt"] }),
            json!({ "required_token_types": ["at+jwt", "jwt"] }),
            "required_token_types",
        ),
        (
            json!({ "required_claims": { "typ": "Bearer" } }),
            json!({}),
            "required_claims",
        ),
        (
            json!({ "required_claims": { "typ": "Bearer" } }),
            json!({ "required_claims": { "typ": ["Bearer", "ID"] } }),
            "required_claims",
        ),
    ] {
        for (first, second) in [
            (strict.clone(), permissive.clone()),
            (permissive.clone(), strict.clone()),
        ] {
            let error = sibling_error(first.clone(), second.clone())
                .unwrap_or_else(|| panic!("{first} / {second} must be refused"));
            assert!(
                error.contains(field) && error.contains("incompatible"),
                "{first} / {second}: {error}"
            );
        }
    }
}

#[test]
fn equivalent_providers_with_equivalent_spellings_agree() {
    for (first, second) in [
        (json!({ "allow_id_tokens": false }), json!({})),
        (
            json!({ "allow_id_tokens": true }),
            json!({ "allow_id_tokens": true }),
        ),
        (
            json!({ "required_token_types": ["at+jwt", "JWT"] }),
            json!({ "required_token_types": ["jwt", "application/AT+JWT", "at+jwt"] }),
        ),
        (
            json!({ "required_claims": { "typ": ["Bearer", "DPoP"], "azp": "orders-api" } }),
            json!({ "required_claims": { "azp": ["orders-api"], "typ": ["DPoP", "Bearer", "DPoP"] } }),
        ),
    ] {
        assert!(
            sibling_error(first.clone(), second.clone()).is_none(),
            "{first} / {second} must be admitted"
        );
    }
}
