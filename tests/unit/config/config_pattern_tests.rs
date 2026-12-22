//! Bounds on compiling regular expressions that come from configuration.

use std::path::{Path, PathBuf};

use ferrum_edge::_test_support::collect_rejecting_runtime_config_errors_for_test;
use ferrum_edge::config::config_pattern::{
    self, ConfigPattern, MAX_NAMESPACE_PATTERN_COST, MAX_PATTERN_COST, MAX_PLUGIN_PATTERN_COST,
    NAMESPACE_FREE_COST_PER_RESOURCE, NamespacePatternBudgets, PatternError, PatternSet,
};
use ferrum_edge::config::types::{GatewayConfig, PluginConfig, PluginScope, Proxy};
use ferrum_edge::plugins::validate_plugin_config;
use ferrum_edge::time_compat::UtcTimestamp;
use serde_json::{Value, json};

/// Short text, but far over the per-pattern bound once compiled.
const OVERSIZED: &str = r"\w{200}";
/// Admitted alone, at a noticeable share of the per-pattern bound.
const HEAVY: &str = r"\w{40}";

fn heavy_cost() -> u64 {
    config_pattern::check(HEAVY).expect("heavy pattern is admitted alone")
}

/// How many heavy patterns exceed `budget`.
fn heavy_patterns_over(budget: u64) -> usize {
    usize::try_from(budget / heavy_cost()).expect("pattern count") + 1
}

#[test]
fn ordinary_patterns_are_admitted_well_under_every_bound() {
    for pattern in [
        r"/api/v[0-9]+/users",
        r"^(?:/orders/(?P<id>[0-9]+))$",
        r"(?i)union\s+select",
        r"[\w-]{1,64}",
        r"\b\d{3}-\d{2}-\d{4}\b",
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        r"(?is)<script[\s\S]*?>[\s\S]*?</script[\s\S]*?>",
        r"[\p{L}\p{N}_-]{1,32}",
        "",
    ] {
        let cost = config_pattern::check(pattern)
            .unwrap_or_else(|error| panic!("{pattern:?} must be admitted: {error}"));
        assert!(cost <= MAX_PATTERN_COST, "{pattern:?} costs {cost}");
        config_pattern::compile(pattern)
            .unwrap_or_else(|error| panic!("{pattern:?} must compile: {error}"));
    }
}

#[test]
fn cost_follows_repetition_and_class_size() {
    let word = config_pattern::check(r"\w").expect("word class");
    let digit = config_pattern::check(r"[0-9]").expect("ASCII class");
    assert!(word > digit * 100, "word={word} digit={digit}");

    let twenty = config_pattern::check(r"\w{20}").expect("small repetition");
    let forty = heavy_cost();
    assert!(forty > twenty * 3 / 2, "twenty={twenty} forty={forty}");

    // An unbounded repetition needs no copies.
    let star = config_pattern::check(r"\w*").expect("star");
    assert!(star < word * 2, "star={star} word={word}");
}

#[test]
fn a_pattern_over_the_bound_is_refused_before_it_is_compiled() {
    for pattern in [
        OVERSIZED.to_string(),
        r"(?:[a-z]{1000}){1000}".to_string(),
        r"\p{L}{500}".to_string(),
        "a".repeat(config_pattern::MAX_PATTERN_BYTES + 1),
        // Expanding and case-folding classes is work too, even when the
        // merged result is small.
        format!("(?i){}", "[Ā-\u{10FFFF}]".repeat(100)),
        format!("[{}]", "[a]".repeat(5000)),
        r"[\w]".repeat(1000),
    ] {
        let shown: String = pattern.chars().take(20).collect();
        assert_eq!(
            config_pattern::compile(&pattern).err(),
            Some(PatternError::PatternTooLarge),
            "{shown:?}"
        );
        assert_eq!(
            config_pattern::check(&pattern).err(),
            Some(PatternError::PatternTooLarge),
            "{shown:?}"
        );
    }
    assert_eq!(
        config_pattern::compile("[a-").err(),
        Some(PatternError::Invalid)
    );
}

#[test]
fn pattern_errors_never_carry_the_pattern() {
    for error in [
        PatternError::Invalid,
        PatternError::PatternTooLarge,
        PatternError::PluginBudget,
        PatternError::NamespaceBudget,
    ] {
        assert!(!error.to_string().contains(r"\w"));
    }
}

#[test]
fn tighter_site_limits_still_apply() {
    assert!(
        ConfigPattern::new(r"\w{20}")
            .size_limit(64 * 1024)
            .compile()
            .is_err(),
        "a site's own size limit must be handed to the engine"
    );
    assert!(
        ConfigPattern::new("((((a))))")
            .nest_limit(2)
            .compile()
            .is_err()
    );
    assert!(
        ConfigPattern::new("abc")
            .case_insensitive(true)
            .compile()
            .expect("literal")
            .is_match("ABC")
    );
}

#[test]
fn many_admissible_patterns_exhaust_the_plugin_budget() {
    let count = heavy_patterns_over(MAX_PLUGIN_PATTERN_COST);
    let error = config_pattern::with_plugin_budget("example", || {
        for _ in 0..count {
            config_pattern::charge_deferred(HEAVY).map_err(|error| error.to_string())?;
        }
        Ok(())
    })
    .expect_err("the total must be bounded");
    assert!(
        error.contains("example") && error.contains("this plugin config"),
        "{error}"
    );

    // The scope is closed again: the next plugin starts from zero.
    config_pattern::with_plugin_budget("next", || {
        config_pattern::charge_deferred(HEAVY).map_err(|error| error.to_string())
    })
    .expect("a new plugin has its own budget");
}

#[test]
fn an_exhausted_budget_is_reported_even_when_the_plugin_ignores_it() {
    let count = heavy_patterns_over(MAX_PLUGIN_PATTERN_COST);
    let result = config_pattern::with_plugin_budget("example", || {
        for _ in 0..count {
            let _ = config_pattern::charge_deferred(HEAVY);
        }
        // Nothing is compiled after the refusal, however small.
        assert_eq!(
            config_pattern::compile("a").err(),
            Some(PatternError::PluginBudget)
        );
        Ok(())
    });
    assert!(result.is_err());
}

#[test]
fn a_set_charges_configured_members_only() {
    let patterns = vec![HEAVY; 3];
    let (_, all) = config_pattern::measure(|| PatternSet::new(&patterns).compile());
    assert_eq!(all, heavy_cost() * 3);

    let builtin = [true, true];
    let (_, configured) =
        config_pattern::measure(|| PatternSet::new(&patterns).builtin(&builtin).compile());
    assert_eq!(configured, heavy_cost());
}

#[test]
fn namespace_budget_is_separate_per_namespace_and_ignores_small_resources() {
    let mut budgets = NamespacePatternBudgets::default();
    // Far more ordinary resources than the budget would hold if every byte
    // counted from the first one.
    let ordinary = config_pattern::check(r"/orders/\d+").expect("ordinary pattern");
    assert!(ordinary < NAMESPACE_FREE_COST_PER_RESOURCE);
    for _ in 0..=(MAX_NAMESPACE_PATTERN_COST / ordinary) {
        budgets
            .run("tenant-a", || {
                config_pattern::charge_deferred(r"/orders/\d+").map_err(|error| error.to_string())
            })
            .expect("ordinary resources never exhaust the namespace");
    }

    let count = heavy_patterns_over(MAX_NAMESPACE_PATTERN_COST) + 8;
    let refused = (0..count)
        .filter(|_| {
            budgets
                .run("tenant-a", || {
                    config_pattern::charge_deferred(HEAVY).map_err(|error| error.to_string())
                })
                .is_err()
        })
        .count();
    assert!(refused > 0, "the namespace total must be bounded");

    budgets
        .run("tenant-b", || {
            config_pattern::charge_deferred(HEAVY).map_err(|error| error.to_string())
        })
        .expect("another namespace is not affected");
}

#[test]
fn charging_a_route_reports_only_an_exhausted_namespace() {
    // Field validation refuses these patterns with its own message. Charging
    // them must not add a second error for the same mistake.
    let mut budgets = NamespacePatternBudgets::default();
    for refused_elsewhere in ["(invalid[regex", r"(?:[a-z]{1000}){1000}"] {
        assert!(config_pattern::check(refused_elsewhere).is_err());
        assert_eq!(budgets.charge_route("tenant-a", refused_elsewhere), Ok(()));
    }

    let count = heavy_patterns_over(MAX_NAMESPACE_PATTERN_COST) + 8;
    let error = (0..count)
        .find_map(|_| budgets.charge_route("tenant-a", HEAVY).err())
        .expect("the namespace total must be bounded");
    assert!(error.contains("in this namespace"), "{error}");
}

#[test]
fn schema_patterns_are_charged_wherever_they_appear() {
    let build = |schema: Value| {
        config_pattern::build_schema_validator(jsonschema::options(), &schema).map(|_| ())
    };
    build(json!({
        "type": "object",
        "properties": {
            "pattern": {"type": "string", "pattern": r"^[\w.-]{1,255}$"},
            "code": {"type": "string", "pattern": r"^(?=.*\d)(?!admin)[A-Z]\d+$"}
        },
        "patternProperties": {"^x-": {"type": "string"}}
    }))
    .expect("ordinary schema patterns are admitted");

    let oversized = r"(?:[a-z]{1000}){1000}";
    for schema in [
        json!({"type": "string", "pattern": oversized}),
        json!({"patternProperties": {oversized: true}}),
        json!({"properties": {"pattern": {"pattern": oversized}}}),
        json!({"$defs": {"a": {"allOf": [{"pattern": oversized}]}}, "$ref": "#/$defs/a"}),
        json!({"dependentSchemas": {"a": {"pattern": oversized}}}),
        json!({"items": {"anyOf": [{"not": {"pattern": oversized}}]}}),
    ] {
        let error = build(schema.clone()).expect_err("oversized schema pattern");
        assert!(error.contains("too large to compile"), "{schema}: {error}");
    }

    // Many distinct patterns of admissible size are bounded together.
    let properties: serde_json::Map<String, Value> = (0..4000)
        .map(|index| {
            (
                format!("p{index}"),
                json!({"pattern": format!("^{index}[a-z]{{500}}$")}),
            )
        })
        .collect();
    let error = build(json!({"properties": properties})).expect_err("schema total");
    assert!(error.contains("together too large"), "{error}");
}

/// One minimal config per plugin that compiles a configured pattern.
fn configs_with_pattern(pattern: &str) -> Vec<(&'static str, Value)> {
    vec![
        (
            "mesh_route_dispatch",
            json!({"rules": [{
                "match": {"uri": {"regex": pattern}},
                "destination": {"upstream_id": "u"}
            }]}),
        ),
        (
            "response_mock",
            json!({"rules": [{"path": format!("~/{pattern}"), "status_code": 200, "body": "ok"}]}),
        ),
        (
            "waf",
            json!({"include_default_rules": false, "custom_rules": [{
                "id": "r", "name": "sample", "severity": "high", "category": "custom", "target": "url_path", "pattern": pattern
            }]}),
        ),
        (
            "ai_prompt_shield",
            json!({"patterns": [], "custom_patterns": [{"name": "p", "regex": pattern}]}),
        ),
        (
            "ai_response_guard",
            json!({"blocked_patterns": [{"name": "p", "regex": pattern}]}),
        ),
        (
            "ai_tool_governor",
            json!({"tools": {"t": {
                "action": "deny",
                "blocked_arg_patterns": [{"name": "p", "regex": pattern}]
            }}}),
        ),
    ]
}

#[test]
fn plugins_refuse_an_oversized_pattern_and_say_so() {
    for (plugin, config) in configs_with_pattern("abc") {
        validate_plugin_config(plugin, &config)
            .unwrap_or_else(|error| panic!("{plugin} sample must be valid: {error}"));
    }
    for (plugin, config) in configs_with_pattern(OVERSIZED) {
        let error = validate_plugin_config(plugin, &config).expect_err("oversized pattern");
        assert!(error.contains("too large to compile"), "{plugin}: {error}");
        assert!(!error.contains(OVERSIZED), "{plugin}: {error}");
    }
}

fn response_mock_with_heavy_rules(rules: usize) -> Value {
    let rules: Vec<Value> = (0..rules)
        .map(
            |index| json!({"path": format!("~/{index}/{HEAVY}"), "status_code": 200, "body": "ok"}),
        )
        .collect();
    json!({"rules": rules})
}

#[test]
fn a_plugin_with_many_admissible_patterns_is_refused_as_a_whole() {
    validate_plugin_config("response_mock", &response_mock_with_heavy_rules(1))
        .expect("one heavy rule is admitted");
    let rules = heavy_patterns_over(MAX_PLUGIN_PATTERN_COST);
    let error = validate_plugin_config("response_mock", &response_mock_with_heavy_rules(rules))
        .expect_err("the rules together are over the budget");
    assert!(error.contains("this plugin config"), "{error}");
}

#[test]
fn shipped_waf_rules_do_not_count_against_the_budget() {
    let config = json!({"default_rule_action": "enforce"});
    let (result, cost) = config_pattern::measure(|| validate_plugin_config("waf", &config));
    result.expect("a WAF config with only the shipped rules is valid");
    assert!(
        cost < NAMESPACE_FREE_COST_PER_RESOURCE,
        "the shipped WAF rules must cost their namespace nothing, not {cost}"
    );
}

fn regex_route(index: usize) -> Proxy {
    serde_json::from_value(json!({
        "id": format!("route-{index}"),
        "namespace": "tenant-a",
        "listen_path": format!("~/{index}/{HEAVY}"),
        "backend_scheme": "http",
        "backend_host": "backend.example",
        "backend_port": 80
    }))
    .expect("proxy fixture")
}

#[test]
fn routes_and_plugins_share_the_namespace_budget() {
    let plugin = PluginConfig {
        labels: Default::default(),
        id: "mock".to_string(),
        plugin_name: "response_mock".to_string(),
        namespace: "tenant-a".to_string(),
        config: response_mock_with_heavy_rules(1),
        scope: PluginScope::Global,
        proxy_id: None,
        enabled: true,
        priority_override: None,
        trigger: None,
        api_spec_id: None,
        created_at: UtcTimestamp::now(),
        updated_at: UtcTimestamp::now(),
    };
    let budget_errors = |routes: usize| -> Vec<String> {
        let config = GatewayConfig {
            proxies: (0..routes).map(regex_route).collect(),
            plugin_configs: vec![plugin.clone()],
            ..GatewayConfig::default()
        };
        collect_rejecting_runtime_config_errors_for_test(&config)
            .into_iter()
            .filter(|error| error.contains("in this namespace"))
            .collect()
    };

    assert_eq!(budget_errors(2), Vec::<String>::new());

    let errors = budget_errors(heavy_patterns_over(MAX_NAMESPACE_PATTERN_COST) + 8);
    assert!(
        errors.iter().any(|error| error.contains("route-")),
        "{errors:?}"
    );
    assert!(
        errors.iter().any(|error| error.contains("response_mock")),
        "{errors:?}"
    );
}

/// Calls that build a pattern without going through `config_pattern`.
const DIRECT_CONSTRUCTORS: &[&str] = &[
    "Regex::new(",
    "RegexSet::new(",
    "RegexBuilder::new(",
    "RegexSetBuilder::new(",
    "Regex::from_str(",
    "RegexSet::from_str(",
    "jsonschema::validator_for(",
    "jsonschema::is_valid(",
    "jsonschema::validate(",
    "::draft7::new(",
    "::draft202012::new(",
];

/// Files that may name a constructor, with how often. Only patterns written in
/// the source belong here, never one read from configuration.
const REVIEWED_DIRECT_CONSTRUCTORS: &[(&str, usize)] = &[
    // The bounded constructors themselves: single, builtin, two sets.
    ("src/config/config_pattern.rs", 4),
    // Three static identifier and host patterns.
    ("src/config/types.rs", 3),
    // Two static AWS Lambda identifier patterns.
    ("src/plugins/serverless_function.rs", 2),
    // Two inline tests of emitted patterns.
    ("src/config_sources/k8s/gateway_api.rs", 2),
];

fn rust_sources(root: &Path, found: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(root)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", root.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn configured_patterns_are_only_compiled_by_the_bounded_constructor() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut sources = Vec::new();
    rust_sources(&root.join("src"), &mut sources);
    rust_sources(&root.join("custom_plugins"), &mut sources);
    assert!(sources.len() > 100, "the scan must cover the source tree");

    let mut unexpected = Vec::new();
    for source in sources {
        let text = std::fs::read_to_string(&source).expect("source file");
        let calls = text
            .lines()
            .map(str::trim_start)
            .filter(|line| !line.starts_with("//"))
            .map(|line| {
                DIRECT_CONSTRUCTORS
                    .iter()
                    .map(|constructor| line.matches(constructor).count())
                    .sum::<usize>()
            })
            .sum::<usize>();
        let name = source
            .strip_prefix(root)
            .expect("source below the crate root")
            .to_string_lossy()
            .replace('\\', "/");
        let reviewed = REVIEWED_DIRECT_CONSTRUCTORS
            .iter()
            .find(|(path, _)| *path == name)
            .map_or(0, |(_, count)| *count);
        if calls != reviewed {
            unexpected.push(format!("{name}: {calls} calls, {reviewed} reviewed"));
        }
    }
    assert!(
        unexpected.is_empty(),
        "compile configured patterns with crate::config::config_pattern: {unexpected:#?}"
    );
}
