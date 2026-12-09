//! Agent work: a copy-on-write TreeFS workspace over the real repository tree
//! (`fgit-treefs`), and the effect broker that admits or refuses each side
//! effect an agent asks for (`fgit-agent`).

use std::collections::{BTreeMap, BTreeSet};

use fgit_agent::{
    AgentInstanceId, AuthorityBasisRef, Capability, CapabilityId, ClassSet, EffectBroker,
    EffectId, EffectRequest, IntentRun, LogicalTime, OperationClass, RunId,
};
use fgit_crypto::{GitObjectKind, GitOid, NativeObjectIdentity, Sha1};
use fgit_git_object::{ParseLimits, parse_tree};
use fgit_resource::{RegionId, ResourceVector, algebra::Grade};
use fgit_treefs::base::{BaseView, ObjectSource, ObjectSourceError};
use fgit_treefs::capability::{ReadGrant, TreeCapability, WorkspaceId};
use fgit_treefs::export::{ExportLimits, ExportPlanner};
use fgit_treefs::overlay::{ContentRef, EntryClass, FileMode, Overlay, OverlayEntry};
use fgit_treefs::path::{PathPolicy, TreePath};
use fgit_types::{CodecVersion, DigestAlgorithmId, DigestBytes, RepositoryCommitId, RepositoryId};

use crate::json::{Json, Out};
use crate::{bytes_field, hex, str_field, variant};

type Oid = GitOid<Sha1>;

pub fn op(name: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match name {
        "workspace" => workspace(req, out),
        "broker" => broker(req, out),
        _ => Err(format!("unknown op `agents.{name}`")),
    }
}

/* ---------- TreeFS ---------- */

/// The repository's object store for this demo: real tree objects from the site's revision.
#[derive(Default)]
struct Source(BTreeMap<Vec<u8>, Vec<u8>>);

impl ObjectSource<Sha1> for Source {
    fn read_object(&self, oid: &Oid, _: GitObjectKind, _: &ReadGrant) -> Result<Vec<u8>, ObjectSourceError> {
        self.0
            .get(oid.digest_bytes())
            .cloned()
            .ok_or_else(|| ObjectSourceError::NotFound { oid_hex: oid.to_string() })
    }
}

fn path(text: &str) -> Result<TreePath, String> {
    TreePath::parse_default(text.as_bytes()).map_err(|e| variant(&e))
}

fn workspace(req: &Json, out: &mut Out) -> Result<(), String> {
    let mut source = Source::default();
    for item in req.arr("trees") {
        let body = bytes_field(item, "body")?;
        let oid = Oid::of_object(GitObjectKind::Tree, &body);
        source.0.insert(oid.digest_bytes().to_vec(), body);
    }
    let root = Oid::from_hex(str_field(req, "root")?).map_err(|e| format!("{e:?}"))?;
    let base_root_body = source
        .0
        .get(root.digest_bytes())
        .cloned()
        .ok_or("the root tree is not among the trees sent")?;
    let repository = RepositoryId::from_bytes([7; 16]);
    let rcr = RepositoryCommitId::from_digest(
        DigestAlgorithmId::try_new(0xfff1).map_err(|e| format!("{e:?}"))?,
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&[9_u8; 32]).map_err(|e| format!("{e:?}"))?,
    );
    let base = BaseView::new(repository, rcr, root, root, ParseLimits::default(), PathPolicy::default());
    let prefixes = |key: &str| -> Result<Vec<TreePath>, String> {
        req.arr(key).iter().filter_map(Json::as_str).map(path).collect()
    };
    let mut capability = TreeCapability::new(
        WorkspaceId::from_bytes([1; 16]),
        repository,
        prefixes("read")?,
        prefixes("write")?,
    );
    let mut overlay = Overlay::new();
    out.arr_at("edits");
    for edit in req.arr("edits") {
        let target = str_field(edit, "path")?;
        out.obj().s("path", target);
        let checked = path(target).and_then(|p| {
            capability
                .authorize_write(&p, 0)
                .map(|_| p)
                .map_err(|e| variant(&e))
        });
        match checked {
            Ok(p) => {
                match edit.str("text") {
                    Some(text) => {
                        let id = overlay.intern(text.as_bytes().to_vec());
                        overlay.put(
                            p,
                            OverlayEntry::File {
                                content: ContentRef::Overlay(id),
                                mode: FileMode::Regular,
                                class: EntryClass::Content,
                            },
                        );
                    }
                    None => overlay.put(p, OverlayEntry::Whiteout),
                }
                out.s("outcome", "staged");
            }
            Err(refusal) => {
                out.s("outcome", "refused").s("refusal", &refusal);
            }
        }
        out.end_obj();
    }
    out.end_arr();
    let plan = match ExportPlanner::new(ExportLimits::default(), ParseLimits::default())
        .plan(&base, &source, &mut capability, &overlay, 0, &|| false)
    {
        Ok(plan) => plan,
        Err(e) => {
            out.s("refusal", &variant(&e)).s("detail", &format!("{e:?}"));
            return Ok(());
        }
    };
    out.s("base_root", &root.to_string());
    out.s("root", &plan.root_tree().to_string());
    // Where each new object sits: walk the proposed root through the plan's own trees.
    let limits = ParseLimits::default();
    let profile = fgit_git_object::AcceptanceProfile::GitCompatibleImport;
    let mut paths: BTreeMap<Vec<u8>, String> = BTreeMap::new();
    let mut pending = vec![(plan.root_tree().digest_bytes().to_vec(), String::new())];
    while let Some((id, at)) = pending.pop() {
        let Some(tree) = plan.objects().find(|o| o.oid().digest_bytes() == id.as_slice()) else { continue };
        if tree.kind() == GitObjectKind::Tree {
            for e in parse_tree(tree.body(), profile, &limits).map_err(|e| format!("{e:?}"))? {
                let name = String::from_utf8_lossy(&e.name);
                let child = if at.is_empty() { name.to_string() } else { format!("{at}/{name}") };
                if plan.objects().any(|o| o.oid().digest_bytes() == e.object_id.as_slice()) {
                    pending.push((e.object_id.clone(), child));
                }
            }
        }
        paths.insert(id, at);
    }
    out.arr_at("objects");
    for o in plan.objects() {
        out.obj()
            .s("kind", &format!("{:?}", o.kind()).to_lowercase())
            .s("id", &o.oid().to_string())
            .n("bytes", o.body().len() as i64)
            .b("in_base", source.0.contains_key(o.oid().digest_bytes()));
        if let Some(at) = paths.get(o.oid().digest_bytes()) {
            out.s("path", at);
        }
        out.end_obj();
    }
    out.end_arr();
    // Which top-level entries kept their exact object, and which were rebuilt.
    let before = parse_tree(&base_root_body, profile, &limits).map_err(|e| format!("{e:?}"))?;
    let after_body = plan
        .get(plan.root_tree())
        .map(|o| o.body().to_vec())
        .ok_or("the new root is not in the plan")?;
    let after = parse_tree(&after_body, profile, &limits).map_err(|e| format!("{e:?}"))?;
    let old: BTreeMap<_, _> = before.iter().map(|e| (e.name.clone(), e.object_id.clone())).collect();
    out.arr_at("entries");
    for e in &after {
        let state = match old.get(&e.name) {
            Some(id) if *id == e.object_id => "same",
            Some(_) => "changed",
            None => "added",
        };
        out.obj()
            .s("name", &String::from_utf8_lossy(&e.name))
            .s("id", &hex(&e.object_id))
            .s("state", state)
            .s("mode", &String::from_utf8_lossy(&e.mode));
        if let Some(id) = old.get(&e.name).filter(|id| **id != e.object_id) {
            out.s("base_id", &hex(id));
        }
        out.end_obj();
    }
    let names: BTreeSet<_> = after.iter().map(|e| e.name.clone()).collect();
    for e in before.iter().filter(|e| !names.contains(&e.name)) {
        out.obj()
            .s("name", &String::from_utf8_lossy(&e.name))
            .s("id", &hex(&e.object_id))
            .s("state", "removed")
            .s("mode", &String::from_utf8_lossy(&e.mode))
            .end_obj();
    }
    out.end_arr();
    Ok(())
}

/* ---------- The effect broker ---------- */

fn class(name: &str) -> Result<OperationClass, String> {
    Ok(match name {
        "read" => OperationClass::ReadCanonicalObject,
        "workspace" => OperationClass::TreeFsWorkspace,
        "publish" => OperationClass::PreparePublication,
        "push" => OperationClass::PublishRefTransaction,
        "secret" => OperationClass::SecretHandle,
        "network" => OperationClass::NetworkDestination,
        "integration" => OperationClass::ExternalIntegration,
        other => return Err(format!("unknown operation `{other}`")),
    })
}

fn classes(req: &Json, key: &str) -> Result<ClassSet, String> {
    let list = req
        .arr(key)
        .iter()
        .filter_map(Json::as_str)
        .map(class)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ClassSet::from_classes(&list))
}

fn broker(req: &Json, out: &mut Out) -> Result<(), String> {
    let budget = req.int("budget").unwrap_or(1_000) as u64;
    let run = IntentRun::new(
        RunId::new(1),
        AuthorityBasisRef {
            repository_id: 7,
            authority_head_generation: 3,
            authority_head_digest: [0x11; 32],
            verified_at: LogicalTime::new(1),
        },
        classes(req, "run")?,
        ResourceVector::single(Grade::Bytes, budget),
        LogicalTime::new(100),
    )
    .map_err(|e| format!("{e:?}"))?;
    let capability = Capability::issue(
        CapabilityId::new(1),
        classes(req, "capability")?,
        ResourceVector::single(Grade::Bytes, budget),
        LogicalTime::new(0),
        LogicalTime::new(100),
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut broker = EffectBroker::open(run, RegionId::new(1), AgentInstanceId::new(1));
    let mut grants = Vec::new();
    let mut reserved = 0u64;
    out.arr_at("requests");
    for (i, item) in req.arr("requests").iter().enumerate() {
        let op = str_field(item, "op")?;
        let cost = item.int("cost").unwrap_or(10) as u64;
        let request = EffectRequest {
            effect_id: EffectId::new(i as u128 + 1),
            parent_effect_id: None,
            operation: class(op)?,
            cost: ResourceVector::single(Grade::Bytes, cost),
            input_commitment: [0x22; 32],
        };
        out.obj().s("op", op).n("cost", cost as i64);
        match broker.request(&capability, LogicalTime::new(10), &request) {
            Ok(grant) => {
                reserved += cost;
                out.s("outcome", "granted").n("reserved", reserved as i64);
                grants.push(grant);
            }
            Err(refusal) => {
                out.s("outcome", "refused").s("refusal", &variant(&refusal));
            }
        }
        out.end_obj();
    }
    out.end_arr();
    let mut released = 0usize;
    for grant in grants {
        if broker.abort(grant).is_ok() {
            released += 1;
        }
    }
    out.n("released", released as i64);
    out.b("quiescent", broker.close().is_quiescent());
    Ok(())
}
