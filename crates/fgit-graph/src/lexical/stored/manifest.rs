use super::{
    Digest, IndexError, LexicalError, LexicalNamespace, LexicalOmission, LexicalQuery,
    LexicalSegment, LexicalSource, LexicalTokenProfile, MAX_DOCUMENTS, MAX_INDEX_BYTES,
    MAX_INDEX_DOCUMENTS, MAX_POSTINGS, MAX_SEGMENT_BYTES, MAX_SEGMENTS, MAX_SOURCE_BYTES,
    MAX_TERMS, QueryBudget, RepositoryAuthorityHeadId, RepositoryCommitId, SchemaFamily, SchemaId,
    bounded_add, check, omissions, path_valid,
};
use crate::lexical::encoding::{
    count, decode_limits, namespace_read, namespace_write, oid_read, payload_root,
};
use fgit_codec::{
    CanonicalBody, CodecRefusal, Decoder, Encoder, decode_body, encode_body, read_frame_header,
};
use fgit_types::DomainTag;

macro_rules! frame {
    ($name:ident, $family:literal) => {
        frame!($name, $family, 1);
    };
    ($name:ident, $family:literal, $major:literal) => {
        struct $name(Vec<u8>);
        impl CanonicalBody for $name {
            const DOMAIN: DomainTag = DomainTag::from_static("frankengit/generation/v1");
            const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static($family);
            const SCHEMA_MAJOR: u16 = $major;
            const SCHEMA_MINOR: u16 = 0;
            fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
                out.write_bytes($family, &self.0)
            }
            fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
                Ok(Self(input.read_bytes($family)?.to_vec()))
            }
        }
    };
}
frame!(ManifestFrame, "source-lexical-manifest");
frame!(OmissionManifestFrame, "source-lexical-manifest", 2);
frame!(UnicodeManifestFrame, "source-lexical-manifest", 3);
frame!(UnicodeOmissionManifestFrame, "source-lexical-manifest", 4);
frame!(DocumentsFrame, "source-lexical-documents");
frame!(PostingsFrame, "source-lexical-postings");
frame!(EvidenceFrame, "source-lexical-evidence");
frame!(OmissionEvidenceFrame, "source-lexical-evidence", 2);
frame!(UnicodeEvidenceFrame, "source-lexical-evidence", 3);
frame!(UnicodeOmissionEvidenceFrame, "source-lexical-evidence", 4);
frame!(ProfileFrame, "source-lexical-profile");

pub(super) const fn schema() -> SchemaId {
    SchemaId::new(SchemaFamily::from_static("source-lexical-index"), 1, 0)
}
pub(super) const fn omission_schema() -> SchemaId {
    SchemaId::new(SchemaFamily::from_static("source-lexical-index"), 2, 0)
}
pub(super) const fn unicode_schema() -> SchemaId {
    SchemaId::new(SchemaFamily::from_static("source-lexical-index"), 3, 0)
}
pub(super) const fn unicode_omission_schema() -> SchemaId {
    SchemaId::new(SchemaFamily::from_static("source-lexical-index"), 4, 0)
}
fn unicode_profile_root(has_omissions: bool) -> Result<Digest, LexicalError> {
    let profile = LexicalTokenProfile::UnicodeWordV1;
    profile.validate()?;
    let mut payload = if has_omissions {
        profile.omission_profile()
    } else {
        profile.as_str()
    }
    .as_bytes()
    .to_vec();
    payload.extend_from_slice(b"\0Unicode-17.0.0\0Alphabetic-Numeric-Mark-underscore\0scalar-lowercase\0no-normalization-or-full-casefold\0invalid-UTF8-delimiters\0query-token-max128\0source-token-max1152\0normalized-token-max384\0first-original-UTF8-byte-span\0content,path\0AND\0absolute-document-id-order\0UnicodeData-sha256-2e1efc1dcb59c575eedf5ccae60f95229f706ee6d031835247d843c11d96470c");
    if has_omissions {
        payload.extend_from_slice(
            b"\0verified-native-file-bytes-omissions\0shared-source-document-budgets",
        );
    }
    payload_root(&ProfileFrame(payload))
}
pub(super) fn profile_root() -> Result<Digest, LexicalError> {
    payload_root(&ProfileFrame(b"ascii-word-postings-v1\0ASCII-alnum-underscore\0ASCII-fold\0first-byte-span\0content,path\0AND\0absolute-document-id-order".to_vec()))
}
pub(super) fn omission_profile_root() -> Result<Digest, LexicalError> {
    payload_root(&ProfileFrame(b"ascii-word-postings-omissions-v1\0ASCII-alnum-underscore\0ASCII-fold\0first-byte-span\0content,path\0AND\0absolute-document-id-order\0verified-native-file-bytes-omissions\0shared-source-document-budgets".to_vec()))
}
#[derive(Clone, Debug)]
pub(super) struct Payload {
    pub kind: &'static str,
    pub root: Digest,
    pub bytes: Vec<u8>,
}
fn payload<B: CanonicalBody>(kind: &'static str, body: B) -> Result<Payload, IndexError> {
    let bytes = encode_body(&body)?;
    if bytes.len() > MAX_SEGMENT_BYTES {
        return Err(LexicalError::Limit("metadata bytes").into());
    }
    Ok(Payload {
        kind,
        root: payload_root(&body)?,
        bytes,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SegmentRef {
    pub root: Digest,
    pub bytes: u32,
    pub first_id: u64,
    pub last_id: u64,
    first_path: Vec<u8>,
    last_path: Vec<u8>,
    documents: u32,
    source_bytes: u64,
    terms: u32,
    postings: u32,
}
impl SegmentRef {
    pub(super) const fn path_capacity(&self) -> usize {
        self.first_path
            .capacity()
            .saturating_add(self.last_path.capacity())
    }

    pub(super) fn new(
        segment: &LexicalSegment,
        root: Digest,
        bytes: usize,
    ) -> Result<Self, IndexError> {
        let first = segment
            .documents()
            .first()
            .ok_or(LexicalError::Invalid("empty segment"))?;
        let last = segment
            .documents()
            .last()
            .ok_or(LexicalError::Invalid("empty segment"))?;
        Ok(Self {
            root,
            bytes: bytes as u32,
            first_id: first.id,
            last_id: last.id,
            first_path: first.path.clone(),
            last_path: last.path.clone(),
            documents: segment.documents().len() as u32,
            source_bytes: segment
                .documents()
                .iter()
                .map(|d| u64::from(d.content_bytes))
                .sum(),
            terms: segment.term_count() as u32,
            postings: segment.posting_count() as u32,
        })
    }
    /// Conservative pruning from the already authenticated catalog. The scope
    /// is a union of exact paths and descendants, not a textual starts-with
    /// filter: `src-old` must not be included by `src`. A descendant lies in
    /// [prefix + '/', prefix + '0') in native byte order. Compare iterators so
    /// even a maximum-length or non-UTF-8 prefix needs no successor allocation.
    /// A positive answer is not a hit or a grant; the segment still verifies
    /// its commitment and applies the original per-document query predicate.
    pub(super) fn may_match(
        &self,
        query: &LexicalQuery,
        budget: &mut QueryBudget,
        live: &mut impl FnMut() -> bool,
    ) -> Result<bool, LexicalError> {
        check(live)?;
        if query.prefixes().is_empty() {
            return Ok(true);
        }
        let first = self.first_path.as_slice();
        let last = self.last_path.as_slice();
        for prefix in query.prefixes() {
            // Bound all four byte comparisons before doing them. This shares
            // the same query budget across skipped and visited segments.
            budget.charge(4 * (prefix.len() as u64 + 1), live)?;
            let prefix = prefix.as_slice();
            if (first <= prefix && prefix <= last)
                || (last
                    .iter()
                    .copied()
                    .cmp(prefix.iter().copied().chain(*b"/"))
                    != std::cmp::Ordering::Less
                    && first
                        .iter()
                        .copied()
                        .cmp(prefix.iter().copied().chain(*b"0"))
                        == std::cmp::Ordering::Less)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn write(&self, out: &mut Encoder) -> Result<(), IndexError> {
        out.write_digest(&self.root)?;
        out.write_scalar(self.bytes);
        out.write_scalar(self.first_id);
        out.write_scalar(self.last_id);
        out.write_bytes("first path", &self.first_path)?;
        out.write_bytes("last path", &self.last_path)?;
        out.write_scalar(self.documents);
        out.write_scalar(self.source_bytes);
        out.write_scalar(self.terms);
        out.write_scalar(self.postings);
        Ok(())
    }
    fn read(input: &mut Decoder<'_>) -> Result<Self, IndexError> {
        Ok(Self {
            root: input.read_digest()?,
            bytes: input.read_scalar("segment bytes")?,
            first_id: input.read_scalar("first ID")?,
            last_id: input.read_scalar("last ID")?,
            first_path: input.read_bytes("first path")?.to_vec(),
            last_path: input.read_bytes("last path")?.to_vec(),
            documents: input.read_scalar("document count")?,
            source_bytes: input.read_scalar("source bytes")?,
            terms: input.read_scalar("term count")?,
            postings: input.read_scalar("posting count")?,
        })
    }
}

#[derive(Clone, Debug)]
pub(super) struct Manifest {
    pub token_profile: LexicalTokenProfile,
    pub source: LexicalSource,
    pub segments: Vec<SegmentRef>,
    pub non_regular_entries: usize,
    pub omissions: Vec<LexicalOmission>,
}
impl Manifest {
    pub(super) fn with_omissions(
        token_profile: LexicalTokenProfile,
        source: LexicalSource,
        segments: Vec<SegmentRef>,
        non_regular_entries: usize,
        omissions: Vec<LexicalOmission>,
    ) -> Result<Self, IndexError> {
        token_profile.validate()?;
        if [source.commit, source.tree]
            .iter()
            .any(|id| id.is_zero() || id.algorithm() != source.namespace.object_format)
        {
            return Err(LexicalError::NativeIdentityMismatch.into());
        }
        if segments.len() > MAX_SEGMENTS || non_regular_entries > 50_000 {
            return Err(LexicalError::Limit("index entries").into());
        }
        let (mut documents, mut bytes, mut source_bytes) = (0usize, 0usize, 0usize);
        let mut previous: Option<&SegmentRef> = None;
        for entry in &segments {
            if entry.bytes == 0
                || entry.bytes as usize > MAX_SEGMENT_BYTES
                || entry.documents == 0
                || entry.documents as usize > MAX_DOCUMENTS
                || entry.first_id == 0
                || entry.first_id > entry.last_id
                || entry.last_id - entry.first_id < u64::from(entry.documents - 1)
                || !path_valid(&entry.first_path)
                || !path_valid(&entry.last_path)
                || entry.first_path > entry.last_path
                || entry.terms as usize > MAX_TERMS
                || entry.postings as usize > MAX_POSTINGS
                || entry.terms > entry.postings
                || entry.source_bytes > MAX_SOURCE_BYTES as u64
                || previous.is_some_and(|old| {
                    old.last_id >= entry.first_id || old.last_path >= entry.first_path
                })
            {
                return Err(LexicalError::Invalid("segment catalog").into());
            }
            bounded_add(
                &mut documents,
                entry.documents as usize,
                MAX_INDEX_DOCUMENTS,
                "indexed documents",
            )?;
            bounded_add(
                &mut bytes,
                entry.bytes as usize,
                MAX_INDEX_BYTES,
                "index bytes",
            )?;
            bounded_add(
                &mut source_bytes,
                entry.source_bytes as usize,
                MAX_SOURCE_BYTES,
                "source bytes",
            )?;
            previous = Some(entry);
        }
        omissions::validate(
            &omissions,
            source.namespace.object_format,
            documents,
            source_bytes,
            &mut || true,
        )?;
        Ok(Self {
            token_profile,
            source,
            segments,
            non_regular_entries,
            omissions,
        })
    }
    pub(super) const fn schema(&self) -> SchemaId {
        match (self.token_profile, self.omissions.is_empty()) {
            (LexicalTokenProfile::AsciiWordV1, true) => schema(),
            (LexicalTokenProfile::AsciiWordV1, false) => omission_schema(),
            (LexicalTokenProfile::UnicodeWordV1, true) => unicode_schema(),
            (LexicalTokenProfile::UnicodeWordV1, false) => unicode_omission_schema(),
        }
    }
    pub(super) const fn profile(&self) -> &'static str {
        if self.omissions.is_empty() {
            self.token_profile.as_str()
        } else {
            self.token_profile.omission_profile()
        }
    }
    pub(super) fn profile_root(&self) -> Result<Digest, LexicalError> {
        match (self.token_profile, self.omissions.is_empty()) {
            (LexicalTokenProfile::AsciiWordV1, true) => profile_root(),
            (LexicalTokenProfile::AsciiWordV1, false) => omission_profile_root(),
            (LexicalTokenProfile::UnicodeWordV1, empty) => unicode_profile_root(!empty),
        }
    }
    pub(super) fn document_count(&self) -> usize {
        self.segments.iter().map(|s| s.documents as usize).sum()
    }
    pub(super) fn source_bytes(&self) -> usize {
        self.segments.iter().map(|s| s.source_bytes as usize).sum()
    }
    pub(super) fn payloads(
        &self,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<Payload>, IndexError> {
        check(live)?;
        let mut documents = Encoder::new();
        namespace_write(&mut documents, self.source.namespace);
        documents.write_scalar(self.segments.len() as u32);
        let mut postings = Encoder::new();
        namespace_write(&mut postings, self.source.namespace);
        postings.write_scalar(self.segments.len() as u32);
        for segment in &self.segments {
            check(live)?;
            // The catalogs identify two projections of the SAME immutable
            // segment bodies; each has a distinct canonical schema/root.
            documents.write_digest(&segment.root)?;
            documents.write_scalar(segment.documents);
            documents.write_scalar(segment.first_id);
            documents.write_scalar(segment.last_id);
            documents.write_bytes("first path", &segment.first_path)?;
            documents.write_bytes("last path", &segment.last_path)?;
            postings.write_digest(&segment.root)?;
            postings.write_scalar(segment.terms);
            postings.write_scalar(segment.postings);
            if documents.len() > MAX_SEGMENT_BYTES {
                return Err(LexicalError::Limit("document catalog bytes").into());
            }
        }
        let mut evidence = Encoder::new();
        source_write(&mut evidence, &self.source)?;
        evidence.write_digest(&self.profile_root()?)?;
        evidence.write_scalar(self.document_count() as u64);
        evidence.write_scalar(self.source_bytes() as u64);
        evidence.write_scalar(self.non_regular_entries as u64);
        evidence.write_scalar(self.segments.len() as u32);
        let mut manifest = Encoder::new();
        source_write(&mut manifest, &self.source)?;
        manifest.write_scalar(self.non_regular_entries as u32);
        manifest.write_scalar(self.segments.len() as u32);
        for segment in &self.segments {
            check(live)?;
            segment.write(&mut manifest)?;
            if manifest.len() > MAX_SEGMENT_BYTES {
                return Err(LexicalError::Limit("manifest bytes").into());
            }
        }
        // Preserve the exact legacy V1/V2 payloads. Unicode profiles require
        // V3/V4 so older readers refuse rather than reinterpret evidence.
        if !self.omissions.is_empty() {
            evidence.write_scalar(self.omissions.len() as u32);
            manifest.write_scalar(self.omissions.len() as u32);
            for omission in &self.omissions {
                check(live)?;
                omission.write(&mut evidence)?;
                omission.write(&mut manifest)?;
                if evidence.len() > MAX_SEGMENT_BYTES || manifest.len() > MAX_SEGMENT_BYTES {
                    return Err(LexicalError::Limit("omission metadata bytes").into());
                }
            }
        }
        let (evidence, manifest) = match (self.token_profile, self.omissions.is_empty()) {
            (LexicalTokenProfile::AsciiWordV1, true) => (
                payload("evidence", EvidenceFrame(evidence.into_bytes()))?,
                payload("manifest", ManifestFrame(manifest.into_bytes()))?,
            ),
            (LexicalTokenProfile::AsciiWordV1, false) => (
                payload("evidence", OmissionEvidenceFrame(evidence.into_bytes()))?,
                payload("manifest", OmissionManifestFrame(manifest.into_bytes()))?,
            ),
            (LexicalTokenProfile::UnicodeWordV1, true) => (
                payload("evidence", UnicodeEvidenceFrame(evidence.into_bytes()))?,
                payload("manifest", UnicodeManifestFrame(manifest.into_bytes()))?,
            ),
            (LexicalTokenProfile::UnicodeWordV1, false) => (
                payload(
                    "evidence",
                    UnicodeOmissionEvidenceFrame(evidence.into_bytes()),
                )?,
                payload(
                    "manifest",
                    UnicodeOmissionManifestFrame(manifest.into_bytes()),
                )?,
            ),
        };
        let result = vec![
            payload("documents", DocumentsFrame(documents.into_bytes()))?,
            payload("postings", PostingsFrame(postings.into_bytes()))?,
            evidence,
            manifest,
        ];
        check(live)?;
        Ok(result)
    }
    pub(super) fn decode(
        raw: &[u8],
        expected: Digest,
        namespace: LexicalNamespace,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Self, IndexError> {
        check(live)?;
        if raw.len() > MAX_SEGMENT_BYTES {
            return Err(LexicalError::Limit("manifest bytes").into());
        }
        let (header, _) = read_frame_header(raw, decode_limits())?;
        macro_rules! decoded {
            ($frame:ident, $profile:ident, $omissions:literal) => {{
                let frame = decode_body::<$frame>(raw, decode_limits())?;
                let root = payload_root(&frame)?;
                let canonical = encode_body(&frame)?;
                (
                    LexicalTokenProfile::$profile,
                    $omissions,
                    frame.0,
                    root,
                    canonical,
                )
            }};
        }
        let (token_profile, has_omissions, bytes, root, canonical) =
            if header.schema == UnicodeOmissionManifestFrame::schema_id() {
                decoded!(UnicodeOmissionManifestFrame, UnicodeWordV1, true)
            } else if header.schema == UnicodeManifestFrame::schema_id() {
                decoded!(UnicodeManifestFrame, UnicodeWordV1, false)
            } else if header.schema == OmissionManifestFrame::schema_id() {
                decoded!(OmissionManifestFrame, AsciiWordV1, true)
            } else {
                decoded!(ManifestFrame, AsciiWordV1, false)
            };
        if root != expected || canonical != raw {
            return Err(LexicalError::CommitmentMismatch.into());
        }
        let mut input = Decoder::new(&bytes, decode_limits());
        let source = source_read(&mut input)?;
        if source.namespace != namespace {
            return Err(LexicalError::NamespaceMismatch.into());
        }
        let non_regular_entries = input.read_scalar::<u32>("non-regular entries")? as usize;
        let n = count(&mut input, MAX_SEGMENTS, 48, "segments")?;
        let mut segments = Vec::with_capacity(n);
        for _ in 0..n {
            check(live)?;
            segments.push(SegmentRef::read(&mut input)?);
        }
        let mut omissions = Vec::new();
        if has_omissions {
            let n = count(&mut input, MAX_INDEX_DOCUMENTS, 42, "omitted documents")?;
            if n == 0 {
                return Err(LexicalError::Invalid("empty omission manifest").into());
            }
            omissions.reserve(n);
            for _ in 0..n {
                check(live)?;
                omissions.push(LexicalOmission::read(&mut input, namespace.object_format)?);
            }
        }
        input.finish()?;
        let manifest = Self::with_omissions(
            token_profile,
            source,
            segments,
            non_regular_entries,
            omissions,
        )?;
        check(live)?;
        Ok(manifest)
    }
}
fn source_write(out: &mut Encoder, source: &LexicalSource) -> Result<(), IndexError> {
    namespace_write(out, source.namespace);
    out.write_bytes("source ref", source.reference.as_bytes())?;
    out.write_internal_object_id(source.source_head.as_internal_object_id())?;
    out.write_internal_object_id(source.source_rcr.as_internal_object_id())?;
    out.write_digest(&source.forge_position_root)?;
    out.write_raw(source.commit.as_bytes());
    out.write_raw(source.tree.as_bytes());
    Ok(())
}
fn source_read(input: &mut Decoder<'_>) -> Result<LexicalSource, IndexError> {
    let namespace = namespace_read(input)?;
    let reference = input.read_ref_name()?;
    let source_head =
        RepositoryAuthorityHeadId::from_internal_object_id(input.read_internal_object_id()?)?;
    let source_rcr = RepositoryCommitId::from_internal_object_id(input.read_internal_object_id()?)?;
    let forge_position_root = input.read_digest()?;
    let commit = oid_read(input, namespace.object_format)?;
    let tree = oid_read(input, namespace.object_format)?;
    Ok(LexicalSource {
        namespace,
        reference,
        source_head,
        source_rcr,
        forge_position_root,
        commit,
        tree,
    })
}
