//! Compile and consistency guard for the copyable custom-plugin guide sample.

use async_trait::async_trait;
use ferrum_edge::plugins::{Plugin, PluginResult, RequestContext, ResponseBodyProduction};
use http::header::HeaderName;
use serde_json::Value;
use std::collections::HashMap;

const GUIDE: &str = include_str!("../../../CUSTOM_PLUGINS.md");
const MIGRATIONS_GUIDE: &str = include_str!("../../../docs/migrations.md");
const MAX_CUSTOM_HEADER_NAME_BYTES: usize = 256;
const MAX_CUSTOM_HEADER_VALUE_BYTES: usize = 8 * 1024;

struct MyHeaderInjector {
    header_name: String,
    header_value: String,
}

impl MyHeaderInjector {
    fn new(config: &Value) -> Result<Self, String> {
        let config = config
            .as_object()
            .ok_or_else(|| "my_header_injector config must be a JSON object".to_string())?;
        for key in config.keys() {
            if !matches!(key.as_str(), "header_name" | "header_value") {
                return Err(format!(
                    "my_header_injector config contains unknown key '{key}'; expected only 'header_name' and 'header_value'"
                ));
            }
        }

        let header_name = match config.get("header_name") {
            None => "X-My-Header".to_string(),
            Some(Value::String(value)) => value.clone(),
            Some(_) => return Err("header_name must be a string when present".to_string()),
        };
        if header_name.len() > MAX_CUSTOM_HEADER_NAME_BYTES {
            return Err(format!(
                "header_name must be at most {MAX_CUSTOM_HEADER_NAME_BYTES} bytes"
            ));
        }
        HeaderName::from_bytes(header_name.as_bytes())
            .map_err(|error| format!("header_name must be a valid HTTP header name: {error}"))?;

        let header_value = match config.get("header_value") {
            None => "hello".to_string(),
            Some(Value::String(value)) => value.clone(),
            Some(_) => return Err("header_value must be a string when present".to_string()),
        };
        if header_value.len() > MAX_CUSTOM_HEADER_VALUE_BYTES {
            return Err(format!(
                "header_value must be at most {MAX_CUSTOM_HEADER_VALUE_BYTES} bytes"
            ));
        }
        ferrum_edge::util::http_headers::header_value_from_text(&header_value)
            .map_err(|error| format!("header_value must be a valid HTTP header value: {error}"))?;

        Ok(Self {
            header_name,
            header_value,
        })
    }
}

#[async_trait]
impl Plugin for MyHeaderInjector {
    fn name(&self) -> &str {
        "my_header_injector"
    }

    fn response_body_production(&self) -> ResponseBodyProduction {
        ResponseBodyProduction::Never
    }

    async fn before_proxy(
        &self,
        _ctx: &mut RequestContext,
        headers: &mut HashMap<String, String>,
    ) -> PluginResult {
        headers.insert(self.header_name.clone(), self.header_value.clone());
        PluginResult::Continue
    }
}

#[tokio::test]
async fn copied_test_pattern_compiles_and_handles_the_fallible_constructor() -> Result<(), String> {
    let config = serde_json::json!({ "header_name": "X-Test", "header_value": "hello" });
    let plugin = MyHeaderInjector::new(&config)?;

    let mut ctx = RequestContext::new(
        "127.0.0.1".to_string(),
        "GET".to_string(),
        "/test".to_string(),
    );
    let mut headers = HashMap::new();

    let result = plugin.before_proxy(&mut ctx, &mut headers).await;
    assert!(matches!(result, PluginResult::Continue));
    assert_eq!(headers.get("X-Test").map(String::as_str), Some("hello"));
    Ok(())
}

#[test]
fn markdown_keeps_the_compiled_fallible_constructor_pattern() {
    assert!(GUIDE.contains("<!-- custom-plugin-guide-test: fallible-constructor-result -->"));
    assert!(GUIDE.contains("async fn test_my_plugin_adds_header() -> Result<(), String>"));
    assert!(GUIDE.contains("let plugin = MyHeaderInjector::new(&config)?;"));
    assert!(!GUIDE.contains("let plugin = MyHeaderInjector::new(&config);"));
    assert!(GUIDE.contains("HeaderName::from_bytes(header_name.as_bytes())"));
    assert!(GUIDE.contains("crate::util::http_headers::header_value_from_text(&header_value)"));
    assert!(!GUIDE.contains("HeaderValue::from_str("));
}

#[test]
fn guide_teaches_fail_closed_response_body_production_contract() {
    assert!(
        GUIDE.contains("ResponseBodyProduction::Never"),
        "quick-start / capability guidance must teach non-producers to declare Never"
    );
    assert!(
        GUIDE.contains("BoundedByRetainedCeiling"),
        "guide must name the only permitted producer declaration"
    );
    assert!(
        GUIDE.contains("BoundedResponseBodySink") && GUIDE.contains("bounded_json_vec"),
        "guide must require construction-time ceiling-bounded materialization"
    );
    assert!(
        GUIDE.contains("post-allocation length check is not")
            || GUIDE.contains("post-allocation length check is not a substitute")
            || GUIDE.contains("A post-allocation length check is not sufficient"),
        "guide must not imply a post-allocation length check is enough"
    );
    assert!(
        GUIDE.contains("intentionally fail-closed")
            && GUIDE.contains("refuses the producer before invocation"),
        "guide must teach undeclared custom producers are refused before invocation"
    );
    assert!(
        GUIDE.contains("refused rather than installed"),
        "guide must teach Never+Some is refused rather than installed"
    );
    assert!(
        GUIDE.contains("fn response_body_production(&self) -> ResponseBodyProduction")
            && GUIDE.contains("ResponseBodyProduction::Never"),
        "quick-start header-only sample must declare Never so copies do not inherit Undeclared"
    );
}

/// The migration runner sends the SQL unchanged, so an example that MySQL
/// refuses fails only on MySQL, long after it passed on SQLite.
#[test]
fn migration_examples_override_sql_that_mysql_refuses() {
    const REFUSED_BY_MYSQL: [&str; 2] = ["TEXT PRIMARY KEY", "CREATE INDEX IF NOT EXISTS"];

    for (guide_name, guide) in [
        ("CUSTOM_PLUGINS.md", GUIDE),
        ("docs/migrations.md", MIGRATIONS_GUIDE),
    ] {
        // Rename the override fields first: `mysql: ` contains `sql: `.
        let guide = guide
            .replace("mysql: ", "@mysql ")
            .replace("postgres: ", "@postgres ");
        let mut checked = 0;
        for example in guide.split("sql: ").skip(1) {
            let default_sql = example.split('@').next().unwrap_or_default();
            if !REFUSED_BY_MYSQL
                .iter()
                .any(|sql| default_sql.contains(*sql))
            {
                continue;
            }
            let mysql_override = example
                .split_once("@mysql Some(")
                .map(|(_, rest)| {
                    let end = rest
                        .find("\"),")
                        .into_iter()
                        .chain(rest.find("\"#),"))
                        .min()
                        .unwrap_or(rest.len());
                    &rest[..end]
                })
                .unwrap_or_else(|| {
                    panic!("{guide_name}: this SQL needs a sql_mysql override:\n{default_sql}")
                });
            for sql in REFUSED_BY_MYSQL {
                assert!(
                    !mysql_override.contains(sql),
                    "{guide_name}: the MySQL override must not use `{sql}`:\n{mysql_override}"
                );
            }
            checked += 1;
        }
        assert!(
            checked > 0,
            "{guide_name} has no migration example to check"
        );
    }
}
