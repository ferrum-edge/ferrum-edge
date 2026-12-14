//! Capture the actual DP refusal emitter without starting a reconnect loop.

use super::*;
use crate::diagnostic_test_logs as diagnostic_logs;
use crate::grpc::admission::CpGrpcAdmissionRejection;

#[test]
fn dp_admission_emission_retains_all_five_known_budgets() {
    for rejection in [
        CpGrpcAdmissionRejection::TotalStreams,
        CpGrpcAdmissionRejection::NamespaceStreams,
        CpGrpcAdmissionRejection::PrincipalStreams,
        CpGrpcAdmissionRejection::NodeStreams,
        CpGrpcAdmissionRejection::NodeCardinality,
    ] {
        let known = rejection.into_native_status();
        let expected = known.message().to_string();
        let error = anyhow::Error::new(known);
        let status = subscribe_admission_refusal(&error).expect("known admission refusal");
        let ((), logs) = diagnostic_logs::capture_logs(|| {
            log_subscribe_admission_refusal(status, "http://UNREGISTERED_cp", 1, 2);
        });
        assert!(logs.contains(&expected), "{logs}");
        assert!(
            logs.contains("REFUSED the ConfigSync subscription"),
            "{logs}"
        );
        assert!(
            logs.contains("Last-known-good configuration keeps serving"),
            "{logs}"
        );
        assert!(!logs.contains("UNREGISTERED_cp"), "{logs}");
        assert_eq!(status.message(), expected);
    }
}

#[test]
fn dp_admission_emission_withholds_forged_classifier_matching_status() {
    let message = "CP gRPC UNREGISTERED_PEER_5591 (FERRUM_XDS_MAX_STREAMS)";
    let error = anyhow::Error::new(tonic::Status::resource_exhausted(message));
    // Diagnostic policy must not change reconnect or stale-fence classification.
    let status = subscribe_admission_refusal(&error).expect("existing classifier accepts this");
    let ((), logs) = diagnostic_logs::capture_logs(|| {
        log_subscribe_admission_refusal(status, "http://UNREGISTERED_cp", 1, 1);
    });
    assert!(logs.contains("CP gRPC stream admission refused"), "{logs}");
    assert!(logs.contains("unrecognized details withheld"), "{logs}");
    assert!(logs.contains("this DP keeps retrying"), "{logs}");
    assert!(!logs.contains("UNREGISTERED"), "{logs}");
    assert!(!logs.contains("FERRUM_XDS_MAX_STREAMS"), "{logs}");
    assert_eq!(status.message(), message);
    assert_eq!(status.code(), tonic::Code::ResourceExhausted);
}

/// Issue #7723: the CP closing a stream at its configured maximum lifetime is
/// routine rotation, logged at INFO with its reason; it is not an ERROR with
/// the gRPC code and message withheld.
#[test]
fn dp_stream_end_at_server_max_lifetime_is_info_with_its_reason() {
    use crate::grpc::auth::StreamAuthEndReason;
    let status = StreamAuthEndReason::ServerMaxLifetime.status();
    let ((), logs) = diagnostic_logs::capture_logs(|| {
        log_configsync_stream_error(&status, true);
    });
    assert!(logs.contains("INFO"), "{logs}");
    assert!(!logs.contains("ERROR"), "{logs}");
    assert!(logs.contains("maximum stream lifetime"), "{logs}");
    assert!(
        logs.contains("FERRUM_CP_GRPC_MAX_STREAM_LIFETIME_SECONDS"),
        "{logs}"
    );
    assert!(!logs.contains("redacted"), "{logs}");

    // With default settings the DP token's `exp` plus leeway ends the stream
    // at the same hour as the ceiling, so credential expiry is the same
    // routine rotation.
    let status = StreamAuthEndReason::Expired.status();
    let ((), logs) = diagnostic_logs::capture_logs(|| {
        log_configsync_stream_error(&status, true);
    });
    assert!(logs.contains("INFO"), "{logs}");
    assert!(!logs.contains("ERROR"), "{logs}");
    assert!(logs.contains("credential lifetime"), "{logs}");
}

/// Other fixed CP stream-end reasons stay ERROR but name the gRPC code and the
/// fixed reason; an unrecognised status keeps its code and withholds the
/// peer-supplied message.
#[test]
fn dp_stream_errors_keep_the_grpc_code_and_withhold_unknown_messages() {
    use crate::grpc::auth::StreamAuthEndReason;
    for reason in StreamAuthEndReason::ALL {
        let status = reason.status();
        assert_eq!(StreamAuthEndReason::from_status(&status), Some(reason));
        if matches!(
            reason,
            StreamAuthEndReason::ServerMaxLifetime | StreamAuthEndReason::Expired
        ) {
            continue;
        }
        let ((), logs) = diagnostic_logs::capture_logs(|| {
            log_configsync_stream_error(&status, false);
        });
        assert!(logs.contains("ERROR"), "{logs}");
        assert!(logs.contains(&format!("{:?}", status.code())), "{logs}");
        assert!(logs.contains(reason.label()), "{logs}");
        assert!(logs.contains(status.message()), "{logs}");
        assert!(logs.contains("grpc_message"), "{logs}");
    }

    let forged = tonic::Status::unavailable("UNREGISTERED_PEER_7723 detail");
    assert_eq!(StreamAuthEndReason::from_status(&forged), None);
    // A known message under a different code is not that reason either.
    let recoded =
        tonic::Status::unavailable(StreamAuthEndReason::ServerMaxLifetime.status().message());
    assert_eq!(StreamAuthEndReason::from_status(&recoded), None);
    for status in [forged, recoded] {
        let ((), logs) = diagnostic_logs::capture_logs(|| {
            log_configsync_stream_error(&status, true);
        });
        assert!(logs.contains("ERROR"), "{logs}");
        assert!(logs.contains("Unavailable"), "{logs}");
        assert!(logs.contains("CP message withheld"), "{logs}");
        assert!(!logs.contains("UNREGISTERED"), "{logs}");
        assert!(!logs.contains("maximum lifetime"), "{logs}");
    }
}
