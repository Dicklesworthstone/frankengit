//! Bounded placement of consecutive metadata records in restore quarantine.
//! Archive order is native identity order. Never sort or deduplicate a damaged
//! stream here. Blobs keep their independent streaming admission and readback.
use super::{Deadline, OneNode, RecordHeader, payload, verify_stored};
use crate::NodeRequestContext;
use fgit_crypto::GitObjectKind;
use fgit_object_fabric::fabric::VerifiedObject;
use std::io::Read;

// The fabric may sync one file per worker. Bound that fan-out independently
// of the archive inventory and the larger receive/import placement limit.
const MAX_RECORDS: usize = 32;
const GROUP_BYTES: usize = 1024 * 1024;

pub(super) struct MetadataBatch<'a> {
    node: &'a OneNode,
    request: &'a NodeRequestContext,
    deadline: Deadline,
    headers: Vec<RecordHeader>,
    objects: Vec<VerifiedObject>,
    bytes: usize,
}

impl<'a> MetadataBatch<'a> {
    pub(super) const fn new(
        node: &'a OneNode,
        request: &'a NodeRequestContext,
        deadline: Deadline,
    ) -> Self {
        Self {
            node,
            request,
            deadline,
            headers: Vec::new(),
            objects: Vec::new(),
            bytes: 0,
        }
    }

    pub(super) fn push(&mut self, record: RecordHeader, body: &mut dyn Read) -> Result<(), String> {
        self.deadline.in_request(self.request)?;
        if record.kind == GitObjectKind::Blob {
            return Err("blob payload requires streaming custody".into());
        }
        if self.objects.len() == MAX_RECORDS
            || record.length > GROUP_BYTES.saturating_sub(self.bytes) as u64
        {
            self.flush()?;
        }
        // This consumes the record's authenticated EOF. Move the one bounded
        // payload into its envelope and retain it for exact disk comparison.
        let bytes = payload::metadata(record, body)?;
        let object = self
            .node
            .verified_git_object(record.kind, bytes)
            .map_err(|error| error.to_string())?;
        if object.identity() != record.oid {
            return Err("restored object changed identity".into());
        }
        if object.envelope().payload_commitment() != record.commitment {
            return Err("restored object changed payload commitment".into());
        }
        self.headers
            .try_reserve(1)
            .map_err(|_| "restore header allocation refused")?;
        self.objects
            .try_reserve(1)
            .map_err(|_| "restore metadata allocation refused")?;
        self.bytes += object.payload().len();
        self.headers.push(record);
        self.objects.push(object);
        if self.bytes > GROUP_BYTES {
            // One oversized record is still bounded by MAX_OBJECT_BYTES.
            self.flush()?;
        }
        Ok(())
    }

    pub(super) fn flush(&mut self) -> Result<(), String> {
        if self.objects.is_empty() {
            return Ok(());
        }
        self.deadline.in_request(self.request)?;
        if !self.request.is_live() {
            return Err("restore metadata placement interrupted".into());
        }
        let _lease = self
            .node
            .try_object_publication_lease()
            .map_err(|error| error.into_node_refusal().to_string())?;
        // Charge the runtime checkpoint per bounded group. The fabric polls
        // repeatedly per file, so observe cancellation and the same deadline
        // there without multiplying the request's poll cost by its I/O steps.
        let authority = self.request.authority();
        let native = authority.attached_native_cx();
        let result = self.node.put_verified_git_objects(&self.objects, &mut || {
            self.deadline.in_request(self.request).is_ok()
                && !authority.is_cancel_requested()
                && native.as_ref().is_none_or(|cx| !cx.is_cancel_requested())
        });
        // The fabric has drained and settled its obligations, including on
        // refusal. No further record can be admitted before readback.
        result.map_err(|error| error.to_string())?;
        for (record, object) in self.headers.iter().zip(&self.objects) {
            self.deadline.in_request(self.request)?;
            verify_stored(
                self.node,
                *record,
                Some(object.payload()),
                0,
                self.deadline,
                self.request,
            )?;
        }
        if !self.request.is_live() {
            return Err("restore metadata readback interrupted".into());
        }
        self.objects.clear();
        self.headers.clear();
        self.bytes = 0;
        Ok(())
    }
}

#[cfg(test)]
#[path = "restore_metadata_tests.rs"]
mod tests;
