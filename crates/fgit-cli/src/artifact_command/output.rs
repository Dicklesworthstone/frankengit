use super::options::Options;
use crate::publication_support::quote;
use fgit_object_fabric::ArtifactIdentity;
#[cfg(target_os = "linux")]
use fgit_resource::kinds::{ContainmentClass, NetworkPolicy};
#[cfg(target_os = "linux")]
use fgit_runner::{CheckReceipt, ResourceMeasurement};
use fgit_types::Digest;
use std::io::Write;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::path::Path;

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(super) fn hash(value: &Digest) -> String {
    hex(value.bytes().as_bytes())
}
fn optional(value: Option<&Digest>) -> String {
    value.map_or_else(|| "null".into(), |value| quote(&hash(value)))
}
#[cfg(target_os = "linux")]
fn measurement_u64(value: ResourceMeasurement<u64>) -> String {
    match value {
        ResourceMeasurement::Measured(n) => n.to_string(),
        ResourceMeasurement::NotMeasured => "\"not_measured\"".into(),
    }
}
#[cfg(target_os = "linux")]
fn measurement_u32(value: ResourceMeasurement<u32>) -> String {
    match value {
        ResourceMeasurement::Measured(n) => n.to_string(),
        ResourceMeasurement::NotMeasured => "\"not_measured\"".into(),
    }
}
#[cfg(target_os = "linux")]
fn containment_token(value: ContainmentClass) -> &'static str {
    match value {
        ContainmentClass::Cooperative => "cooperative",
        ContainmentClass::NonCooperative => "non_cooperative",
    }
}
#[cfg(target_os = "linux")]
pub(super) fn format_check_receipt(receipt: &CheckReceipt) -> String {
    let usage = receipt.usage();
    let reaped = receipt.reaped();
    let satisfies_isolated = receipt.require_isolation(NetworkPolicy::Denied).is_ok();
    format!(
        concat!(
            "{{\"receipt_format\":{},\"legacy_v1_weaker_statement\":{},\"sandbox_profile\":{},",
            "\"network_policy\":{},\"is_isolated\":{},\"satisfies_isolated_policy\":{},",
            "\"outcome\":{},\"logical_order\":{},\"containment\":{},\"processes_reaped\":{},",
            "\"revoked_secrets\":{},\"artifact_count\":{},",
            "\"usage\":{{\"cpu_micros\":{},\"memory_bytes\":{},\"memory_bytes_basis\":\"largest_single_process_vm_hwm_sampled\",\"disk_bytes\":{},",
            "\"network_bytes\":{},\"processes\":{},\"wall_clock_millis\":{}}}}}"
        ),
        quote(receipt.receipt_format().token()),
        receipt.is_legacy_v1(),
        quote(receipt.sandbox_profile().token()),
        quote(receipt.network_policy().token()),
        receipt.is_isolated(),
        satisfies_isolated,
        quote(receipt.outcome().token()),
        receipt.logical_order(),
        quote(containment_token(reaped.containment)),
        reaped.processes_reaped,
        receipt.revoked_secrets(),
        receipt.artifacts().len(),
        measurement_u64(usage.cpu_micros),
        measurement_u64(usage.memory_bytes),
        measurement_u64(usage.disk_bytes),
        measurement_u64(usage.network_bytes),
        measurement_u32(usage.processes),
        measurement_u64(usage.wall_clock_millis),
    )
}
pub(super) fn receipt(
    options: &Options,
    scope: &Digest,
    identity: &ArtifactIdentity,
    operation: &str,
    disposition: &str,
    check_receipt_json: Option<&str>,
) -> String {
    format!(
        concat!(
            "{{\"type\":\"artifact_custody_result\",\"schema_version\":1,\"operation\":{},\"disposition\":{},",
            "\"tenant_id\":{},\"repository_id\":{},\"repository_incarnation_id\":{},\"trust_domain\":{},\"scope_sha256\":{},",
            "\"artifact_id\":{},\"payload_sha256\":{},\"payload_bytes\":{},\"media_type\":{},\"kind\":{},",
            "\"build_capsule_sha256\":{},\"check_receipt_sha256\":{},\"check_receipt\":{},\"source_rcr_sha256\":{},\"retention_canonical_hex\":{},",
            "\"payload_verified\":true,\"trusted_local\":true,\"provenance_authenticated\":false,",
            "\"canonical_repository_published\":false,\"refs_changed\":false,\"retention_enforced\":false}}"
        ),
        quote(operation),
        quote(disposition),
        quote(&hex(options.tenant.as_bytes())),
        quote(&hex(options.repository.as_bytes())),
        quote(&hex(options.incarnation.as_bytes())),
        quote(&options.trust),
        quote(&hash(scope)),
        quote(&hash(identity.artifact_id())),
        quote(&hash(identity.payload_digest())),
        identity.payload_len(),
        quote(identity.media_type().as_str()),
        quote(identity.payload_kind().label()),
        optional(identity.build_capsule_id()),
        optional(identity.check_receipt_id()),
        check_receipt_json.unwrap_or("null"),
        optional(identity.source_rcr()),
        quote(&hex(&identity.retention_profile().encode_canonical()))
    )
}
#[cfg(target_os = "linux")]
pub(super) fn quarantine_output_store_receipt(
    options: &Options,
    store_dir: &Path,
    quarantined_dir: Option<&Path>,
) -> String {
    let disposition = if quarantined_dir.is_some() {
        "quarantined"
    } else {
        "absent"
    };
    let quarantined_hex = quarantined_dir.map_or_else(
        || "null".to_owned(),
        |path| quote(&hex(path.as_os_str().as_bytes())),
    );
    format!(
        concat!(
            "{{\"type\":\"artifact_output_store_quarantine_result\",\"schema_version\":1,",
            "\"operation\":\"quarantine-output-store\",\"disposition\":{},",
            "\"tenant_id\":{},\"repository_id\":{},\"repository_incarnation_id\":{},\"trust_domain\":{},",
            "\"store_directory_hex\":{},\"quarantined_directory_hex\":{},",
            "\"artifacts_modified\":false,\"refs_changed\":false,\"evidence_deleted\":false}}"
        ),
        quote(disposition),
        quote(&hex(options.tenant.as_bytes())),
        quote(&hex(options.repository.as_bytes())),
        quote(&hex(options.incarnation.as_bytes())),
        quote(&options.trust),
        quote(&hex(store_dir.as_os_str().as_bytes())),
        quarantined_hex,
    )
}
pub(super) fn error(err: &mut dyn Write, kind: &str, detail: &str, code: u8) -> u8 {
    let _ = writeln!(err, "{{\"type\":\"artifact_custody_error\",\"schema_version\":1,\"kind\":{},\"detail\":{},\"absence_proven\":false}}", quote(kind), quote(detail))
        .and_then(|()| err.flush());
    code
}
pub(super) fn completed(out: &mut dyn Write, err: &mut dyn Write, receipt: &str) -> u8 {
    match writeln!(out, "{receipt}").and_then(|()| out.flush()) {
        Ok(()) => 0,
        Err(error) => {
            let _ = writeln!(err, "{{\"type\":\"artifact_custody_error\",\"schema_version\":1,\"kind\":\"output_failed\",\"detail\":{},\"retained_result\":{receipt},\"absence_proven\":false}}", quote(&error.to_string())).and_then(|()| err.flush());
            4
        }
    }
}
