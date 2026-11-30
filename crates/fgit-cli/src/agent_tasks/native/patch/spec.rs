//! Explicit local-host grants and deterministic inputs for one candidate attempt.
//! Task text constrains the planned paths; it cannot supply these grants.
use fgit_agent::native_tasks::NativeTaskClaimRequest;
use fgit_crypto::sha256_digest;
use fgit_forge::patch::{PatchLimits, UnifiedPatch};
use fgit_forge::preparation::MergeMetadata;
use fgit_schema::json::{self, Value, number, object, text};
use fgit_treefs::TreePath;
use fgit_types::{GitHashAlgorithm, GitOid, RefName};

pub(super) const MAX_SPEC_BYTES: usize = 64 * 1024;
pub(super) const MAX_PATCH_BYTES: usize = 16 * 1024 * 1024;
pub(super) const FETCH_BYTES: u64 = 32 * 1024 * 1024;
/// Conservative whole-attempt envelope: input, fetches, evaluated output,
/// export objects, pack, retained archive and receipt. This is a reservation,
/// not a claim of measured memory or CPU use.
pub(super) const MIN_BUDGET_BYTES: u64 = 384 * 1024 * 1024;
pub(super) const MIN_CPU_MICROS: u64 = 30_000_000;

pub(super) struct Spec {
    pub reference: RefName,
    pub expected: GitOid,
    pub paths: Vec<TreePath>,
    pub read_prefixes: Vec<TreePath>,
    pub metadata: MergeMetadata,
    canonical: Vec<u8>,
}

impl Spec {
    pub fn parse(bytes: &[u8], format: GitHashAlgorithm) -> Result<Self, String> {
        let value = json::parse_with(
            bytes,
            json::Limits {
                input: MAX_SPEC_BYTES,
                depth: 3,
                nodes: 180,
                items: 64,
                string: 32 * 1024,
            },
        )
        .map_err(str::to_owned)?;
        let fields = value.object().ok_or("patch spec must be an object")?;
        let names = [
            "reference",
            "expected_commit",
            "paths",
            "read_prefixes",
            "author",
            "committer",
            "timestamp",
            "message",
        ];
        if fields.len() != names.len() || names.iter().any(|name| !fields.contains_key(*name)) {
            return Err("patch spec has unknown or missing fields".into());
        }
        let string = |name: &str| -> Result<&str, String> {
            fields
                .get(name)
                .and_then(Value::text)
                .ok_or_else(|| format!("patch spec {name} must be text"))
        };
        let reference =
            RefName::try_new(string("reference")?.as_bytes()).map_err(|error| error.to_string())?;
        if !reference.as_bytes().starts_with(b"refs/heads/") || reference.as_bytes().len() > 4096 {
            return Err("patch spec requires one full source branch".into());
        }
        let expected = GitOid::from_hex(format, string("expected_commit")?)
            .map_err(|error| error.to_string())?;
        if expected.is_zero() {
            return Err("patch base must name an existing commit".into());
        }
        let Some(Value::Array(values)) = fields.get("paths") else {
            return Err("patch spec paths must be an array of exact relative file names".into());
        };
        if values.is_empty() || values.len() > 64 {
            return Err("patch spec needs 1..64 independently authorized paths".into());
        }
        let mut path_text = Vec::with_capacity(values.len());
        for value in values {
            let path = value.text().ok_or("patch path must be text")?;
            if path.is_empty()
                || path.len() > 1024
                || path.starts_with('/')
                || path.contains('\\')
                || path.chars().any(char::is_control)
                || path.split('/').any(|part| matches!(part, "" | "." | ".."))
            {
                return Err("patch paths must be exact relative file names".into());
            }
            path_text.push(path.to_owned());
        }
        path_text.sort();
        if path_text.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate patch path grant".into());
        }
        let paths = path_text
            .iter()
            .map(|path| TreePath::parse_default(path.as_bytes()).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(Value::Array(reads)) = fields.get("read_prefixes") else {
            return Err("patch spec needs independent read_prefixes grants".into());
        };
        if reads.is_empty() || reads.len() > 64 {
            return Err("patch spec needs 1..64 explicit top-level read prefixes".into());
        }
        let mut read_text = Vec::with_capacity(reads.len());
        for read in reads {
            let name = read.text().ok_or("read prefix must be text")?;
            if name.contains('/') || name.contains('\\') || name.len() > 1024 {
                return Err("read prefixes must be explicit top-level files or directories".into());
            }
            TreePath::parse_default(name.as_bytes()).map_err(|error| error.to_string())?;
            read_text.push(name.to_owned());
        }
        read_text.sort();
        if read_text.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate read prefix grant".into());
        }
        let read_prefixes = read_text
            .iter()
            .map(|name| TreePath::parse_default(name.as_bytes()).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        if paths
            .iter()
            .any(|path| !read_prefixes.iter().any(|read| path.starts_with(read)))
        {
            return Err("every write path also needs an independent read grant".into());
        }
        let metadata = MergeMetadata {
            author: string("author")?.to_owned(),
            committer: string("committer")?.to_owned(),
            timestamp: fields
                .get("timestamp")
                .and_then(Value::unsigned)
                .ok_or("patch timestamp must be an exact unsigned integer")?,
            message: string("message")?.as_bytes().to_vec(),
        };
        metadata.validate().map_err(|error| error.to_string())?;
        let canonical = object([
            ("reference", text(string("reference")?)),
            ("expected_commit", text(expected.to_string())),
            (
                "paths",
                Value::Array(path_text.into_iter().map(text).collect()),
            ),
            (
                "read_prefixes",
                Value::Array(read_text.into_iter().map(text).collect()),
            ),
            ("author", text(metadata.author.clone())),
            ("committer", text(metadata.committer.clone())),
            ("timestamp", number(metadata.timestamp)),
            ("message", text(string("message")?)),
        ])
        .encode(MAX_SPEC_BYTES)
        .map_err(str::to_owned)?
        .into_bytes();
        Ok(Self {
            reference,
            expected,
            paths,
            read_prefixes,
            metadata,
            canonical,
        })
    }

    pub fn check_paths(
        &self,
        original: &NativeTaskClaimRequest,
        patch: &[u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        // A prefix capability must not accidentally turn an exact file grant
        // into permission for arbitrary descendants. Inspect BOTH rename sides
        // using the production parser before fetching any repository object.
        let parsed =
            UnifiedPatch::parse_with_binary_and_renames(patch, PatchLimits::default(), cancelled)
                .map_err(|error| error.to_string())?;
        if parsed.files().is_empty() {
            return Err("native task candidate requires a nonempty patch".into());
        }
        for file in parsed.files() {
            for path in std::iter::once(file.path()).chain(file.renamed_from()) {
                if !self.paths.iter().any(|grant| grant.as_bytes() == path)
                    || !original
                        .definition()
                        .paths()
                        .iter()
                        .any(|planned| planned.as_bytes() == path)
                {
                    return Err(
                        "patch touches a path outside the independent grant or original task plan"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }

    pub fn commitment(&self, original: &NativeTaskClaimRequest, patch: &[u8]) -> [u8; 32] {
        self.commitment_with_patch_identity(original, patch.len() as u64, sha256_digest(patch))
    }

    pub fn commitment_with_patch_identity(
        &self,
        original: &NativeTaskClaimRequest,
        patch_bytes: u64,
        patch_sha256: [u8; 32],
    ) -> [u8; 32] {
        let mut bytes = b"frankengit/native-task-candidate-input/v1\0".to_vec();
        bytes.extend_from_slice(&original.request_id());
        bytes.extend_from_slice(&original.expected_run());
        bytes.extend_from_slice(&(self.canonical.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&self.canonical);
        bytes.extend_from_slice(&patch_bytes.to_be_bytes());
        bytes.extend_from_slice(&patch_sha256);
        bytes.extend_from_slice(&MIN_BUDGET_BYTES.to_be_bytes());
        bytes.extend_from_slice(&FETCH_BYTES.to_be_bytes());
        bytes.extend_from_slice(&MIN_CPU_MICROS.to_be_bytes());
        sha256_digest(&bytes)
    }

    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }
}
