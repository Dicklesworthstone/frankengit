//! Pure explicit-mapping parser. It reads neither source nor destination state.
use fgit_pack::full_bundle::fetch::BundleRefMapping;
use fgit_types::{GitHashAlgorithm, GitOid, RefName};

pub(super) fn push(
    mappings: &mut Vec<BundleRefMapping>,
    fields: &[String],
    hexadecimal: bool,
) -> Result<(), String> {
    if mappings.len() >= 4096 || fields.len() != 3 {
        return Err("mapped local fetch accepts 1..4096 complete mappings".into());
    }
    let source = name(&fields[0], hexadecimal)?;
    let destination = name(&fields[1], hexadecimal)?;
    if source.as_bytes() != b"HEAD" && !source.as_bytes().starts_with(b"refs/") {
        return Err("fetch source must be HEAD or a complete refs/ name".into());
    }
    if ![b"refs/heads/".as_slice(), b"refs/remotes/", b"refs/tags/"]
        .iter()
        .any(|prefix| destination.as_bytes().starts_with(prefix))
    {
        return Err(
            "fetch destination must be under refs/heads/, refs/remotes/ or refs/tags/".into(),
        );
    }
    if mappings
        .iter()
        .any(|existing| existing.destination == destination)
    {
        return Err("duplicate fetch destination, including text/hex aliases".into());
    }
    let expected_old = if fields[2] == "absent" {
        None
    } else {
        let format = match fields[2].len() {
            40 => GitHashAlgorithm::Sha1,
            64 => GitHashAlgorithm::Sha256,
            _ => return Err("expected old must be absent or one complete native object ID".into()),
        };
        if !fields[2]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("expected old must use canonical lowercase hexadecimal".into());
        }
        let old =
            GitOid::from_hex(format, &fields[2]).map_err(|_| "invalid expected old object ID")?;
        if old.is_zero() {
            return Err("use absent instead of a zero expected old ID".into());
        }
        Some(old)
    };
    // The authenticated destination selects its hash format when the node
    // opens. The native API rejects cross-format pins before reading a source.
    mappings.push(BundleRefMapping {
        source,
        destination,
        expected_old,
    });
    Ok(())
}

fn name(value: &str, hexadecimal: bool) -> Result<RefName, String> {
    let bytes = if hexadecimal {
        if value.is_empty()
            || value.len() > 2048
            || !value.len().is_multiple_of(2)
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("ref hex must be bounded lowercase complete byte pairs".into());
        }
        value
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |byte| {
                    if byte <= b'9' {
                        byte - b'0'
                    } else {
                        byte - b'a' + 10
                    }
                };
                digit(pair[0]) << 4 | digit(pair[1])
            })
            .collect::<Vec<_>>()
    } else {
        value.as_bytes().to_vec()
    };
    if bytes.len() > 1024 {
        return Err("mapped ref exceeds 1024 bytes".into());
    }
    if bytes == b"HEAD" {
        RefName::try_new_one_level(&bytes)
    } else {
        RefName::try_new(&bytes)
    }
    .map_err(|_| "invalid complete reference name".into())
}

#[cfg(test)]
#[path = "mapped/parser_tests.rs"]
mod tests;
