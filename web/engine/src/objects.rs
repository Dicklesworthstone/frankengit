//! Git object identity and parsing, by `fgit-git-object`: the same code the
//! forge uses to admit an object from a push.

use fgit_git_object::{
    identify_object_body, native_object_oid, AcceptanceProfile, ObjectType, ParseLimits,
    ParsedObject, Sha1, Sha256,
};
use fgit_types::GitHashAlgorithm;

use crate::json::{Json, Out};
use crate::{bytes_field, hex, str_field, text, variant};

pub fn op(name: &str, req: &Json, out: &mut Out) -> Result<(), String> {
    match name {
        "identify" => identify(req, out),
        _ => Err(format!("unknown op `objects.{name}`")),
    }
}

pub fn object_type(kind: &str) -> Result<ObjectType, String> {
    Ok(match kind {
        "blob" => ObjectType::Blob,
        "tree" => ObjectType::Tree,
        "commit" => ObjectType::Commit,
        "tag" => ObjectType::Tag,
        other => return Err(format!("`{other}` is not a Git object type")),
    })
}

/// Names an object both ways and parses it under both admission profiles.
fn identify(req: &Json, out: &mut Out) -> Result<(), String> {
    let kind = str_field(req, "kind")?;
    let ty = object_type(kind)?;
    let body = bytes_field(req, "body")?;
    out.s("header", &format!("{kind} {}", body.len()));
    out.n("bytes", body.len() as i64);
    out.s("sha1", &native_object_oid::<Sha1>(ty, &body).to_string());
    out.s("sha256", &native_object_oid::<Sha256>(ty, &body).to_string());
    // References inside a SHA-1 repository's objects are 20 bytes wide.
    let limits = ParseLimits::default();
    for (key, profile) in [
        ("strict", AcceptanceProfile::StrictCreate),
        ("import", AcceptanceProfile::GitCompatibleImport),
    ] {
        out.obj_at(key);
        match identify_object_body(GitHashAlgorithm::Sha1, ty, &body, profile, &limits) {
            Ok((_, parsed)) => {
                out.b("ok", true);
                if let Some(parsed) = parsed {
                    describe(&parsed, out);
                }
            }
            Err(e) => {
                out.b("ok", false).s("refusal", &variant(&e)).s("detail", &e.to_string());
            }
        }
        out.end_obj();
    }
    Ok(())
}

fn describe(parsed: &ParsedObject, out: &mut Out) {
    match parsed {
        ParsedObject::Blob(bytes) => {
            out.s("type", "blob").n("bytes", bytes.len() as i64);
        }
        ParsedObject::Tree(entries) => {
            out.s("type", "tree").n("count", entries.len() as i64);
            out.arr_at("entries");
            for e in entries.iter().take(400) {
                out.obj()
                    .s("mode", &text(&e.mode))
                    .s("name", &text(&e.name))
                    .s("id", &hex(&e.object_id))
                    .end_obj();
            }
            out.end_arr();
        }
        ParsedObject::Commit(c) => {
            out.s("type", "commit");
            out.opt_s("tree", c.tree_reference().map(text).as_deref());
            out.arr_at("parents");
            for p in c.parent_references() {
                out.item_s(&text(p));
            }
            out.end_arr();
            headers(c.headers(), out);
            out.s("message", &text(c.message()));
        }
        ParsedObject::Tag(t) => {
            out.s("type", "tag");
            headers(t.headers(), out);
            out.s("message", &text(t.message()));
        }
    }
}

fn headers(fields: &[fgit_git_object::HeaderField], out: &mut Out) {
    out.arr_at("headers");
    for h in fields {
        out.obj().s("name", &text(&h.name)).s("value", &text(&h.value)).end_obj();
    }
    out.end_arr();
}
