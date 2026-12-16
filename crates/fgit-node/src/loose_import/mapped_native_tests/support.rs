use super::*;
use fgit_crypto::{git_object_id, sha1_digest, sha256_digest};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub(super) struct Scratch(pub(super) PathBuf);
impl Scratch {
    pub(super) fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-local-fetch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    pub(super) fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(
            self.0.join("node"),
            TenantId::from_bytes([0xc1; 16]),
            RepositoryId::from_bytes([0xc2; 16]),
        )
        .with_object_format(format)
        .with_worker_threads(2)
    }
    pub(super) fn node(&self, format: GitHashAlgorithm) -> OneNode {
        let mut node = OneNode::init(self.config(format)).unwrap().0;
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        node
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0xc3; 16])
}
pub(super) fn name(value: &[u8]) -> RefName {
    RefName::try_new(value).unwrap()
}
pub(super) fn mapping(source: &[u8], destination: &[u8], old: Option<GitOid>) -> BundleRefMapping {
    BundleRefMapping {
        source: name(source),
        destination: name(destination),
        expected_old: old,
    }
}

pub(super) struct Source {
    pub(super) root: PathBuf,
    pub(super) format: GitHashAlgorithm,
    pub(super) tree: GitOid,
    pub(super) base: GitOid,
    pub(super) blob: GitOid,
    pub(super) objects: BTreeMap<GitOid, LooseObject>,
}
impl Source {
    pub(super) fn new(scratch: &Scratch, format: GitHashAlgorithm) -> Self {
        let root = scratch.0.join("source");
        fs::create_dir_all(root.join("objects")).unwrap();
        fs::create_dir_all(root.join("refs/heads")).unwrap();
        fs::write(root.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        let dummy = git_object_id(format, ObjectType::Tree, b"");
        let mut result = Self {
            root,
            format,
            tree: dummy,
            base: dummy,
            blob: dummy,
            objects: BTreeMap::new(),
        };
        result.blob = result.put(ObjectType::Blob, b"original\0binary\n".to_vec());
        result.tree = result.put(
            ObjectType::Tree,
            [b"100644 file\0".as_slice(), result.blob.as_bytes()].concat(),
        );
        result.base = result.commit(&[], "base");
        result.reference(b"refs/heads/main", result.base);
        result
    }
    pub(super) fn put(&mut self, kind: ObjectType, body: Vec<u8>) -> GitOid {
        let id = git_object_id(self.format, kind, &body);
        let hex = id.to_string();
        let path = self.root.join("objects").join(&hex[..2]).join(&hex[2..]);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let framed = [
            format!("{} {}\0", kind.label(), body.len()).as_bytes(),
            &body,
        ]
        .concat();
        fs::write(path, stored(&framed)).unwrap();
        self.objects.insert(
            id,
            LooseObject {
                object_type: kind,
                declared_size: body.len(),
                body,
            },
        );
        id
    }
    pub(super) fn commit(&mut self, parents: &[GitOid], label: &str) -> GitOid {
        let mut body = format!("tree {}\n", self.tree);
        for parent in parents {
            let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
        }
        let _ = std::fmt::Write::write_fmt(
            &mut body,
            format_args!(
                "author Test <test@example.invalid> 1 +0000\ncommitter Test <test@example.invalid> 1 +0000\n\n{label}\n",
            ),
        );
        self.put(ObjectType::Commit, body.into_bytes())
    }
    pub(super) fn reference(&self, reference: &[u8], target: GitOid) {
        #[cfg(unix)]
        let path = {
            use std::os::unix::ffi::OsStrExt;
            self.root.join(std::ffi::OsStr::from_bytes(reference))
        };
        #[cfg(not(unix))]
        let path = self.root.join(std::str::from_utf8(reference).unwrap());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, format!("{target}\n")).unwrap();
    }
    /// Real independently encoded no-delta pack/idx. Later commits remain loose,
    /// exercising the same mapped closure across both source representations.
    pub(super) fn pack_all(&self) {
        let mut pack = b"PACK".to_vec();
        pack.extend(2_u32.to_be_bytes());
        pack.extend((self.objects.len() as u32).to_be_bytes());
        let mut entries = Vec::new();
        for (id, object) in &self.objects {
            let offset = pack.len();
            let kind = match object.object_type {
                ObjectType::Commit => 1,
                ObjectType::Tree => 2,
                ObjectType::Blob => 3,
                ObjectType::Tag => 4,
            };
            let mut size = object.body.len();
            let mut byte = kind << 4 | (size as u8 & 15);
            size >>= 4;
            while size != 0 {
                pack.push(byte | 128);
                byte = size as u8 & 127;
                size >>= 7;
            }
            pack.push(byte);
            pack.extend(stored(&object.body));
            entries.push((*id, crc(&pack[offset..]), offset as u32));
        }
        let trailer = digest(self.format, &pack);
        pack.extend(&trailer);
        let mut idx = b"\xfftOc".to_vec();
        idx.extend(2_u32.to_be_bytes());
        for value in 0_u16..256 {
            idx.extend(
                (entries
                    .iter()
                    .filter(|(id, _, _)| u16::from(id.as_bytes()[0]) <= value)
                    .count() as u32)
                    .to_be_bytes(),
            );
        }
        for (id, _, _) in &entries {
            idx.extend(id.as_bytes());
        }
        for (_, checksum, _) in &entries {
            idx.extend(checksum.to_be_bytes());
        }
        for (_, _, offset) in &entries {
            idx.extend(offset.to_be_bytes());
        }
        idx.extend(&trailer);
        idx.extend(digest(self.format, &idx));
        let directory = self.root.join("objects/pack");
        fs::create_dir_all(&directory).unwrap();
        let stem: String = trailer.iter().map(|byte| format!("{byte:02x}")).collect();
        fs::write(directory.join(format!("pack-{stem}.pack")), pack).unwrap();
        fs::write(directory.join(format!("pack-{stem}.idx")), idx).unwrap();
        for id in self.objects.keys() {
            let hex = id.to_string();
            fs::remove_file(self.root.join("objects").join(&hex[..2]).join(&hex[2..])).unwrap();
        }
    }
}
fn stored(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();
    let mut out = vec![0x78, 0x01, 0x01];
    out.extend(length.to_le_bytes());
    out.extend((!length).to_le_bytes());
    out.extend(bytes);
    let (a, b) = bytes.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (b + a) % 65521)
    });
    out.extend(((b << 16) | a).to_be_bytes());
    out
}
fn digest(format: GitHashAlgorithm, bytes: &[u8]) -> Vec<u8> {
    match format {
        GitHashAlgorithm::Sha1 => sha1_digest(bytes).to_vec(),
        GitHashAlgorithm::Sha256 => sha256_digest(bytes).to_vec(),
    }
}
fn crc(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320_u32 & 0_u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
pub(super) fn snapshot(node: &OneNode) -> crate::MaterializedAdmission {
    node.runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .unwrap()
}
pub(super) fn fetch(
    node: &OneNode,
    source: &Source,
    key: &[u8],
    mappings: &[BundleRefMapping],
) -> Result<AdmissionResult, NodeSourceImportRefusal> {
    node.runtime()
        .block_on(node.fetch_loose_git_directory_durable_in(
            &node.import_request_context(None),
            &source.root,
            actor(),
            key,
            mappings,
        ))
}
pub(super) fn committed(result: &AdmissionResult, commands: usize) {
    assert!(result.session.atomic);
    assert_eq!(result.commands.len(), commands);
    assert_eq!(result.session.tx_ids.len(), 1);
    assert!(
        result.commands.iter().all(|command| {
            command.tx_id == result.session.tx_ids[0]
                && command.terminal == result.commands[0].terminal
                && matches!(command.terminal.outcome, DecisionOutcome::Committed { .. })
        }),
        "{result:?}"
    );
}
