//! Packs, by `fgit-pack` and `fgit-deflate`: the deterministic writer the
//! forge serves fetches with, and the quarantining reader it admits pushes with.

use std::collections::BTreeMap;

use fgit_git_object::{native_object_oid, Sha1, Sha256};
use fgit_pack::{
    basename_path_hash, parse_quarantined_pack, read_verified_pack, CachedResolver,
    CanonicalObjectSource, CanonicalPackObject, NativeChecksumVerifier, ObjectFormat, ObjectId,
    PackLimits, PackPlanner, PackWriteError, PackWriteProfile, PackWriter, ParsedDeltaBase,
    PlannedDeltaBase, QuarantinedPack, ResolutionBudget,
};

use crate::json::{Json, Out};
use crate::objects::object_type;
use crate::{bytes_field, hex, str_field, variant};

pub fn op(name: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match name {
        "build" => build(req, out),
        "read" => read(req, out),
        _ => Err(format!("unknown op `pack.{name}`")),
    }
}

fn format(req: &Json) -> Result<ObjectFormat, String> {
    match req.str("format").unwrap_or("sha1") {
        "sha1" => Ok(ObjectFormat::Sha1),
        "sha256" => Ok(ObjectFormat::Sha256),
        other => Err(format!("`{other}` is not an object format")),
    }
}

struct Source(BTreeMap<ObjectId, CanonicalPackObject>);

impl CanonicalObjectSource for Source {
    fn load(&self, id: &ObjectId) -> Result<CanonicalPackObject, PackWriteError> {
        self.0
            .get(id)
            .cloned()
            .ok_or(PackWriteError::MissingCanonicalObject(*id))
    }
}

/// Plans and writes one pack from whole objects, the way the forge answers a fetch.
fn build(req: &Json, out: &mut Out) -> Result<(), String> {
    let fmt = format(req)?;
    let mut source = BTreeMap::new();
    let mut order = Vec::new();
    for (i, item) in req.arr("objects").iter().enumerate() {
        let ty = object_type(str_field(item, "kind")?)?;
        let body = bytes_field(item, "body")?;
        let id = match fmt {
            ObjectFormat::Sha1 => ObjectId::Sha1(native_object_oid::<Sha1>(ty, &body)),
            ObjectFormat::Sha256 => ObjectId::Sha256(native_object_oid::<Sha256>(ty, &body)),
        };
        let path = item.str("path").unwrap_or("");
        let object = CanonicalPackObject::new(
            id,
            ty,
            body,
            Vec::new(),
            i as u64,
            basename_path_hash(path.as_bytes()),
        );
        if source.insert(id, object).is_none() {
            order.push(id);
        }
    }
    let limits = PackLimits::default();
    let plan = PackPlanner::new(fmt, PackWriteProfile::ADAPTIVE_V1, limits.clone())
        .plan_selected(&Source(source), &order, &mut || true)
        .map_err(|e| format!("{e:?}"))?;
    let (bytes, receipt) = PackWriter::new(limits)
        .write(&plan, &mut || true)
        .map_err(|e| format!("{e:?}"))?;
    out.s("pack", &hex(&bytes));
    out.obj_at("receipt")
        .n("objects", i64::from(receipt.object_count))
        .n("deltas", receipt.delta_count as i64)
        .n("object_bytes", receipt.total_object_bytes as i64)
        .n("pack_bytes", receipt.output_bytes as i64)
        .s("checksum", &receipt.checksum.to_string())
        .end_obj();
    out.arr_at("entries");
    for entry in plan.entries() {
        let object = entry.object();
        out.obj()
            .s("id", &object.id().to_string())
            .s("kind", &format!("{:?}", object.object_type()).to_lowercase())
            .n("bytes", object.body().len() as i64);
        match entry.delta() {
            Some(delta) => {
                out.obj_at("delta");
                match delta.base() {
                    PlannedDeltaBase::Pack(index) => out.n("base", index as i64),
                    PlannedDeltaBase::Client(id) => out.s("client_base", &id.to_string()),
                };
                out.n("depth", delta.depth() as i64)
                    .n("program", delta.program().len() as i64)
                    .end_obj();
            }
            None => {
                out.null("delta");
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

/// Reads a pack the way the forge admits a push: trailer first (unless asked to skip it, to show
/// what the deeper checks still catch), then every entry, then every delta resolved and every
/// object re-identified. A refusal names the stage it stopped at.
fn read(req: &Json, out: &mut Out) -> Result<(), String> {
    let fmt = format(req)?;
    let bytes = bytes_field(req, "pack")?;
    let verify = req.bool("verify").unwrap_or(true);
    let limits = PackLimits::default();
    out.n("bytes", bytes.len() as i64);
    let parsed: Result<QuarantinedPack, _> = if verify {
        read_verified_pack(&bytes, fmt, &limits, &mut || true, &NativeChecksumVerifier)
    } else {
        parse_quarantined_pack(&bytes, fmt, &limits, &mut || true)
    };
    let pack = match parsed {
        Ok(pack) => pack,
        Err(e) => {
            out.s("stage", "frame")
                .s("refusal", &variant(&e))
                .s("detail", &format!("{e:?}"));
            return Ok(());
        }
    };
    out.arr_at("entries");
    for entry in pack.entries() {
        out.obj()
            .n("offset", entry.offset as i64)
            .s("kind", &format!("{:?}", entry.header.kind))
            .n("size", entry.header.declared_size as i64)
            .n("inflated", entry.inflated.len() as i64);
        match &entry.delta_base {
            Some(ParsedDeltaBase::Ofs { base_offset, .. }) => {
                out.n("base_offset", *base_offset as i64);
            }
            Some(ParsedDeltaBase::Ref { base, .. }) => {
                out.s("base_id", &base.to_string());
            }
            None => {}
        }
        out.end_obj();
    }
    out.end_arr();
    let objects = match pack.into_scalar_objects(|_| None) {
        Ok(objects) => objects,
        Err(e) => {
            out.s("stage", "entries")
                .s("refusal", &variant(&e))
                .s("detail", &format!("{e:?}"));
            return Ok(());
        }
    };
    let bodies = req.bool("bodies").unwrap_or(false);
    let resolved = (|| {
        let mut resolver = CachedResolver::new(&objects, &(), &limits, &mut || true)?;
        let mut budget = ResolutionBudget::new();
        let mut walk = resolver.identified_entries(fmt, &mut budget, &mut || true)?;
        let mut found = Vec::new();
        while let Some((offset, object)) = walk.next_with_budget(&mut budget, &mut || true)? {
            found.push((
                offset,
                object.identity().to_string(),
                format!("{:?}", object.kind()).to_lowercase(),
                object.body().len(),
                if bodies { hex(object.body()) } else { String::new() },
            ));
        }
        Ok::<_, fgit_pack::PackError>(found)
    })();
    match resolved {
        Ok(found) => {
            out.s("stage", "admitted");
            out.arr_at("objects");
            for (offset, id, kind, len, body) in found {
                out.obj()
                    .n("offset", offset as i64)
                    .s("id", &id)
                    .s("kind", &kind)
                    .n("bytes", len as i64);
                if bodies {
                    out.s("body", &body);
                }
                out.end_obj();
            }
            out.end_arr();
        }
        Err(e) => {
            out.s("stage", "resolve")
                .s("refusal", &variant(&e))
                .s("detail", &format!("{e:?}"));
        }
    }
    Ok(())
}
