//! The buffered request body can be megabytes. Copying a request's metadata for
//! a log entry or for the final-body hooks must leave it out of the copy, not
//! copy it and then remove it. Only the allocation counter shows the difference.

use ferrum_edge::_test_support::{clone_for_final_request_body_hooks_for_test, clone_log_metadata};
use ferrum_edge::plugins::RequestContext;

use super::response_coalescing_allocation_tests::measure;

#[test]
fn metadata_copies_never_allocate_the_request_body() {
    const BODY_BYTES: usize = 1024 * 1024;
    let mut ctx = RequestContext::new("203.0.113.10".into(), "POST".into(), "/chat".into());
    ctx.metadata
        .insert("request_body".to_string(), "b".repeat(BODY_BYTES));
    ctx.metadata
        .insert("ai_provider".to_string(), "openai".to_string());

    let ((_, bytes), logged) = measure(|| clone_log_metadata(&ctx));
    assert!(bytes < BODY_BYTES / 2, "log metadata allocated {bytes}");
    assert!(!logged.contains_key("request_body"));
    assert_eq!(
        logged.get("ai_provider").map(String::as_str),
        Some("openai")
    );

    let ((_, bytes), hooks) = measure(|| clone_for_final_request_body_hooks_for_test(&mut ctx));
    assert!(bytes < BODY_BYTES / 2, "hook context allocated {bytes}");
    assert!(!hooks.metadata.contains_key("request_body"));
    assert_eq!(
        ctx.metadata.get("request_body").map(String::len),
        Some(BODY_BYTES),
        "the request keeps its body"
    );
}
