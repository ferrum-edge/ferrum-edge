//! `POST /restore` on a store that cannot commit an unconditional restore
//! atomically (standalone MongoDB) is refused unless the caller passes
//! `confirm_non_atomic=true`.

use ferrum_edge::_test_support::{
    NON_ATOMIC_RESTORE_REFUSAL_MESSAGE, non_atomic_restore_refusal_body_for_test as refusal,
};

#[test]
fn atomic_stores_never_need_the_confirmation() {
    for query in [
        None,
        Some("confirm=true"),
        Some("confirm=true&confirm_non_atomic=false"),
    ] {
        assert_eq!(refusal(true, query), None, "{query:?}");
    }
}

#[test]
fn non_atomic_stores_require_an_unambiguous_true() {
    for query in [
        None,
        Some("confirm=true"),
        Some("confirm=true&confirm_non_atomic=false"),
        Some("confirm=true&confirm_non_atomic=True"),
        Some("confirm=true&confirm_non_atomic=1"),
        Some("confirm=true&confirm_non_atomic="),
        Some("confirm=true&confirm_non_atomic=true&confirm_non_atomic=false"),
    ] {
        let body = refusal(false, query).unwrap_or_else(|| panic!("{query:?} must be refused"));
        assert_eq!(
            body["error"], NON_ATOMIC_RESTORE_REFUSAL_MESSAGE,
            "{query:?}"
        );
        assert_eq!(body["confirmation_required"], "confirm_non_atomic=true");
    }
    for query in [
        "confirm=true&confirm_non_atomic=true",
        "confirm_non_atomic=true&confirm=true",
        "confirm=true&confirm_non_atomic=true&confirm_non_atomic=true",
    ] {
        assert_eq!(refusal(false, Some(query)), None, "{query}");
    }
}

#[test]
fn the_refusal_explains_the_risk_and_the_remedies() {
    let message = NON_ATOMIC_RESTORE_REFUSAL_MESSAGE;
    for needle in [
        "cannot commit an unconditional restore atomically",
        "routes without their plugins",
        "authentication and access control",
        "NOT deleted",
        "confirm_non_atomic=true",
        "FERRUM_MONGO_REPLICA_SET",
    ] {
        assert!(
            message.contains(needle),
            "missing {needle:?} in {message:?}"
        );
    }
}
