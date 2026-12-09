use super::options::Options;
use crate::agent_tasks::hex;
use fgit_agent::native_tasks::{
    NativeTaskClaimRequest, NativeTaskPosition, NativeTaskView, PROFILE,
};
use fgit_agent::{
    AuthorityBoundTaskProjectionSnapshot, AuthorityReadReceipt, IntentRun, LogicalTime, TaskPhase,
    TaskProjectionAssignment, TaskProjectionStoreExecution, TaskProjectionStoreFlushDisposition,
    TaskProjectionStoreWriteDisposition,
};
use fgit_schema::json::{Value, number, object, text};
use std::path::Path;

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;

pub(super) struct Report {
    pub body: Value,
    pub exit: u8,
    pub activation_expiry: Option<LogicalTime>,
}

impl Report {
    pub fn new(options: &Options) -> Self {
        Self {
            body: object([
                ("type", text("native_agent_task")),
                ("schema_version", number(1)),
                ("profile", text(PROFILE)),
                ("operation", text(options.action.name())),
                ("complete", Value::Bool(false)),
                ("status", text("not_started")),
                ("repository_id", text(options.repository.to_string())),
                (
                    "repository_incarnation_id",
                    text(options.incarnation.to_string()),
                ),
                ("task_directory", text(options.directory.to_string_lossy())),
                ("publication_authorized", Value::Bool(false)),
                ("agent_execution_started", Value::Bool(false)),
                (
                    "sponsor",
                    object([
                        ("principal_id", text(options.sponsor.to_string())),
                        ("authentication", text("operator-asserted")),
                        ("authorization_host", text("trusted-local-cli")),
                    ]),
                ),
            ]),
            exit: 2,
            activation_expiry: None,
        }
    }

    pub fn put(&mut self, key: &str, value: Value) {
        if let Value::Object(fields) = &mut self.body {
            fields.insert(key.to_owned(), value);
        }
    }

    pub fn finish(&mut self, status: &str, exit: u8) {
        self.put("status", text(status));
        self.put("complete", Value::Bool(exit == 0));
        self.exit = exit;
    }

    pub fn encode(&mut self, maximum: usize) -> Result<String, String> {
        match self.body.encode(maximum) {
            Ok(document) => Ok(document),
            Err(_) => {
                // Only a read includes the untrusted definition. Its size may
                // refuse disclosure but cannot erase fixed persistence facts.
                self.put("untrusted_definition", Value::Null);
                self.error(
                    "response exceeds --max-output-bytes; persistence facts and pins are retained",
                );
                self.body.encode(maximum).map_err(str::to_owned)
            }
        }
    }

    pub fn error(&mut self, error: &str) {
        self.put("error", text(bounded_error(error)));
        self.put("complete", Value::Bool(false));
        if self
            .body
            .object()
            .and_then(|o| o.get("status"))
            .and_then(Value::text)
            == Some("not_started")
        {
            self.put("status", text("refused"));
        }
        self.exit = self.exit.max(2);
        if self.activation_expiry.take().is_some() {
            self.put("activation", Value::Null);
            self.put(
                "activation_unavailable",
                text("command response is incomplete"),
            );
        }
    }

    /// A receipt observed before drain is not a live activation after expiry or
    /// failed cleanup. Keep the confirmed journal facts while withholding it.
    pub fn settle_activation(&mut self, now: LogicalTime, request_live: bool) {
        if self
            .activation_expiry
            .is_some_and(|expiry| now >= expiry || !request_live || self.exit != 0)
        {
            self.put("activation", Value::Null);
            self.put(
                "activation_unavailable",
                text(
                    "activation expired or command cleanup/liveness was incomplete before delivery",
                ),
            );
            self.put("complete", Value::Bool(false));
            self.activation_expiry = None;
            self.exit = 2;
        }
    }

    pub fn observe(&mut self, view: &NativeTaskView, definition: bool) {
        self.put("snapshot", snapshot(&view.snapshot));
        self.put("journal_position", position(view.position));
        self.put("journal_origin", text(hex(&view.origin)));
        if definition {
            self.put(
                "untrusted_definition",
                object([
                    ("name", text(view.definition.name())),
                    ("objective", text(view.definition.objective())),
                    ("acceptance", text(view.definition.acceptance())),
                    (
                        "paths",
                        Value::Array(
                            view.definition
                                .paths()
                                .iter()
                                .map(|p| text(p.clone()))
                                .collect(),
                        ),
                    ),
                    (
                        "checks",
                        Value::Array(
                            view.definition
                                .checks()
                                .iter()
                                .map(|p| text(p.clone()))
                                .collect(),
                        ),
                    ),
                ]),
            );
        }
    }
}

pub(super) fn bounded_error(error: &str) -> String {
    error.chars().take(2048).collect()
}

pub(super) fn position(value: NativeTaskPosition) -> Value {
    object([
        ("entries", number(value.entries)),
        ("bytes", number(value.bytes)),
        ("digest", text(hex(&value.digest))),
    ])
}

pub(super) fn request(value: &NativeTaskClaimRequest, file: &Path) -> Value {
    object([
        ("file", text(file.to_string_lossy())),
        ("request_id", text(hex(&value.request_id()))),
        ("expected_run", text(hex(&value.expected_run()))),
        (
            "context_packet_count",
            number(value.context_packet_count() as u64),
        ),
        (
            "context_packet_ids",
            Value::Array(
                value
                    .context_packet_ids()
                    .iter()
                    .map(|id| text(hex(id)))
                    .collect(),
            ),
        ),
        ("before_position", position(value.before_position())),
        ("claimed_position", position(value.claimed_position())),
        (
            "claimed_at_logical_time",
            number(value.claimed_at().value()),
        ),
        (
            "expires_at_logical_time",
            number(value.expires_at().value()),
        ),
        ("pins_must_be_retained_independently", Value::Bool(true)),
    ])
}

pub(super) fn authority(value: &AuthorityReadReceipt) -> Result<Value, String> {
    Ok(object([
        (
            "receipt_id",
            text(hex(value
                .receipt_id()
                .map_err(|e| e.to_string())?
                .as_bytes())),
        ),
        ("head_id", text(value.authority_head_id().to_string())),
        (
            "generation",
            number(value.authority_head_generation().get()),
        ),
        ("repository_id", text(value.repository_id().to_string())),
    ]))
}

pub(super) fn run(value: &IntentRun) -> Result<Value, String> {
    Ok(object([
        ("id", text(value.run_id().to_string())),
        (
            "commitment",
            text(hex(value
                .commitment()
                .map_err(|e| e.to_string())?
                .as_bytes())),
        ),
        (
            "operation_classes",
            Value::Array(
                value
                    .allowed_operation_classes()
                    .iter()
                    .map(|class| text(class.as_str()))
                    .collect(),
            ),
        ),
        (
            "budget",
            Value::Object(
                value
                    .resource_budget()
                    .pairs()
                    .into_iter()
                    .map(|(grade, amount)| (grade.as_str().to_owned(), number(amount)))
                    .collect(),
            ),
        ),
        ("expires_at_logical_time", number(value.expiry().value())),
        (
            "original_authority",
            authority(
                value
                    .authority_read_receipt()
                    .ok_or("run has no authenticated source")?,
            )?,
        ),
        ("authority_refresh", Value::Bool(false)),
    ]))
}

pub(super) fn snapshot(value: &AuthorityBoundTaskProjectionSnapshot) -> Value {
    let lease = value
        .lease()
        .map(|lease| {
            object([
                ("assignee", text(lease.assignee().to_string())),
                (
                    "run_commitment",
                    text(hex(lease.run_commitment().as_bytes())),
                ),
                ("plan_id", text(hex(lease.plan_id().as_bytes()))),
                (
                    "claimed_at_logical_time",
                    number(lease.claimed_at().value()),
                ),
                (
                    "expires_at_logical_time",
                    number(lease.expires_at().value()),
                ),
            ])
        })
        .unwrap_or(Value::Null);
    let assignment = match value.assignment() {
        TaskProjectionAssignment::Unassigned => text("unassigned"),
        TaskProjectionAssignment::Assigned {
            run_id,
            run_commitment,
        } => object([
            ("run_id", text(run_id.to_string())),
            ("run_commitment", text(hex(run_commitment.as_bytes()))),
        ]),
    };
    object([
        ("snapshot_id", text(hex(value.snapshot_id().as_bytes()))),
        ("task_id", text(value.task_id().to_string())),
        ("generation", text(hex(value.generation()))),
        (
            "phase",
            text(match value.phase() {
                TaskPhase::Open => "open",
                TaskPhase::InProgress => "in_progress",
                TaskPhase::ImplementationReady => "implementation_ready",
                TaskPhase::VerificationPending => "verification_pending",
                TaskPhase::Rework => "rework",
                TaskPhase::Verified => "verified",
                TaskPhase::Closed => "closed",
                TaskPhase::Superseded => "superseded",
            }),
        ),
        ("assignment", assignment),
        ("lease", lease),
    ])
}

pub(super) fn write(value: TaskProjectionStoreWriteDisposition) -> Value {
    match value {
        TaskProjectionStoreWriteDisposition::NotAttempted => text("not_attempted"),
        TaskProjectionStoreWriteDisposition::Applied => text("applied"),
        TaskProjectionStoreWriteDisposition::IdenticalRetry => text("identical_retry"),
        TaskProjectionStoreWriteDisposition::PreconditionFailed => text("precondition_failed"),
        TaskProjectionStoreWriteDisposition::Ambiguous { probe_root } => object([
            ("status", text("ambiguous")),
            ("probe_root", text(probe_root.to_string())),
        ]),
    }
}

pub(super) fn flush(value: TaskProjectionStoreFlushDisposition) -> Value {
    match value {
        TaskProjectionStoreFlushDisposition::NotAttempted => text("not_attempted"),
        TaskProjectionStoreFlushDisposition::Flushed => text("flushed"),
        TaskProjectionStoreFlushDisposition::NotRequired => text("not_required"),
        TaskProjectionStoreFlushDisposition::Ambiguous { probe_root } => object([
            ("status", text("ambiguous")),
            ("probe_root", text(probe_root.to_string())),
        ]),
        TaskProjectionStoreFlushDisposition::Refused(reason) => object([
            ("status", text("refused")),
            ("reason", text(format!("{reason:?}"))),
        ]),
    }
}

pub(super) fn execution(value: &TaskProjectionStoreExecution) -> (Value, u8) {
    match value {
        TaskProjectionStoreExecution::Confirmed {
            receipt,
            write: disposition,
            flush: durability,
        } => (
            object([
                ("status", text("confirmed")),
                ("envelope_id", text(hex(receipt.envelope_id().as_bytes()))),
                ("receipt_id", text(hex(receipt.receipt_id().as_bytes()))),
                ("write", write(*disposition)),
                ("flush", flush(*durability)),
            ]),
            0,
        ),
        TaskProjectionStoreExecution::Conflict {
            envelope_id,
            write: disposition,
            current_snapshot_id,
            current_generation,
        } => (
            object([
                ("status", text("conflict")),
                ("envelope_id", text(hex(envelope_id.as_bytes()))),
                ("write", write(*disposition)),
                (
                    "current_snapshot_id",
                    text(hex(current_snapshot_id.as_bytes())),
                ),
                ("current_generation", text(hex(current_generation))),
            ]),
            3,
        ),
        TaskProjectionStoreExecution::NeedsReconciliation {
            envelope_id,
            stage,
            write: disposition,
            flush: durability,
            cause,
            ..
        } => (
            object([
                ("status", text("needs_reconciliation")),
                ("envelope_id", text(hex(envelope_id.as_bytes()))),
                ("stage", text(format!("{stage:?}"))),
                ("write", write(*disposition)),
                ("flush", flush(*durability)),
                ("cause", text(bounded_error(&format!("{cause:?}")))),
            ]),
            4,
        ),
    }
}
