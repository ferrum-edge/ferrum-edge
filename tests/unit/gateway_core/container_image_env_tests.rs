//! Published images do not preset listener ports (issue #7676).
//!
//! A preset `FERRUM_*` environment variable is an operator-set source to the
//! CLI. It conflicts with a `FERRUM_<KEY>_FILE` source, outranks the same key
//! in `ferrum.conf`, and counts as "explicitly configured" for the node-agent
//! admin HTTPS rule. The ports equal the binary defaults, so they stay out of
//! the image environment. `docs/docker.md` ("Variables the image presets")
//! documents the two remaining presets, `FERRUM_MODE` and `FERRUM_LOG_LEVEL`
//! (the latter is pinned by `.github/scripts/verify_ci_runtime_cache.py`).

const RUNTIME_DOCKERFILES: &[(&str, &str)] = &[
    ("Dockerfile", include_str!("../../../Dockerfile")),
    (
        "Dockerfile.release",
        include_str!("../../../Dockerfile.release"),
    ),
    (
        "Dockerfile.ebpf-tools-layer",
        include_str!("../../../Dockerfile.ebpf-tools-layer"),
    ),
];

const DEFAULT_VALUED_KEYS: &[&str] = &[
    "FERRUM_PROXY_HTTP_PORT",
    "FERRUM_PROXY_HTTPS_PORT",
    "FERRUM_ADMIN_HTTP_PORT",
    "FERRUM_ADMIN_HTTPS_PORT",
];

/// Every `ENV` instruction of a Dockerfile, with `\` continuation lines joined
/// and whole-line comments skipped.
fn env_instructions(dockerfile: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in dockerfile.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let (body, continues) = match trimmed.strip_suffix('\\') {
            Some(body) => (body.trim(), true),
            None => (trimmed, false),
        };
        match current.as_mut() {
            Some(instruction) => {
                instruction.push(' ');
                instruction.push_str(body);
            }
            None if body.split_whitespace().next() == Some("ENV") => {
                current = Some(body.to_string());
            }
            None => continue,
        }
        if !continues && let Some(instruction) = current.take() {
            out.push(instruction);
        }
    }
    out
}

fn env_keys(instruction: &str) -> Vec<&str> {
    instruction
        .split_whitespace()
        .skip(1)
        .filter_map(|assignment| assignment.split_once('=').map(|(key, _)| key))
        .collect()
}

#[test]
fn runtime_images_do_not_preset_listener_ports() {
    for (file, dockerfile) in RUNTIME_DOCKERFILES {
        let instructions = env_instructions(dockerfile);
        assert!(
            instructions
                .iter()
                .any(|instruction| env_keys(instruction).contains(&"FERRUM_MODE")),
            "{file}: expected the documented FERRUM_MODE preset in a runtime ENV"
        );
        for instruction in &instructions {
            for key in env_keys(instruction) {
                assert!(
                    !DEFAULT_VALUED_KEYS.contains(&key),
                    "{file}: ENV presets {key}; it equals the binary default and \
                     breaks {key}_FILE, ferrum.conf precedence and node-agent \
                     admin inference (#7676)"
                );
            }
        }
    }
}

#[test]
fn env_instruction_parser_joins_continuations() {
    let parsed = env_instructions(
        "FROM x\n# ENV FERRUM_LOG_LEVEL=warn\nENV PATH=\"/app:${PATH}\" \\\n    FERRUM_MODE=database \\\n    FERRUM_ADMIN_HTTPS_PORT=9443\nEXPOSE 1\nENV A=1\n",
    );
    assert_eq!(parsed.len(), 2);
    assert_eq!(
        env_keys(&parsed[0]),
        vec!["PATH", "FERRUM_MODE", "FERRUM_ADMIN_HTTPS_PORT"]
    );
    assert_eq!(env_keys(&parsed[1]), vec!["A"]);
}
