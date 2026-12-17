use std::collections::BTreeMap;
use std::path::PathBuf;

use fgit_types::{
    AsciiSlug, CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, RepositoryAuthorityHeadId,
};

use super::{Error, USAGE};

#[derive(Debug)]
pub(super) struct Options {
    pub input: PathBuf,
    pub head: RepositoryAuthorityHeadId,
    pub stream: AsciiSlug,
}

pub(super) fn parse(arguments: &[String]) -> Result<Options, Error> {
    if arguments.is_empty()
        || arguments.len() > 6
        || !arguments.len().is_multiple_of(2)
        || arguments.iter().any(|value| value.len() > 8192)
        || arguments.iter().map(String::len).sum::<usize>() > 16 * 1024
    {
        return Err(Error::new("invalid_arguments", USAGE));
    }
    let mut fields = BTreeMap::new();
    for pair in arguments.as_chunks::<2>().0.iter() {
        if !matches!(pair[0].as_str(), "--input" | "--trusted-head" | "--stream")
            || pair[1].is_empty()
            || fields.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(Error::new(
                "invalid_arguments",
                "unknown, empty, or duplicate option",
            ));
        }
    }
    let head = head(fields.remove("--trusted-head").ok_or_else(|| {
        Error::new(
            "trusted_head_required",
            "supply an independently trusted --trusted-head commitment",
        )
    })?)?;
    let stream_text = fields.remove("--stream").ok_or_else(|| {
        Error::new(
            "stream_required",
            "supply the exact canonical --stream label independently of the proof",
        )
    })?;
    let stream = AsciiSlug::try_new("forge_stream", stream_text.as_bytes()).map_err(|_| {
        Error::new(
            "invalid_stream",
            "expected a canonical lowercase ASCII forge stream label (1..=64 bytes)",
        )
    })?;
    let input = PathBuf::from(fields.remove("--input").ok_or_else(|| {
        Error::new(
            "input_required",
            "supply a bounded regular canonical proof file with --input",
        )
    })?);
    Ok(Options {
        input,
        head,
        stream,
    })
}

fn unhex(text: &str, maximum: usize) -> Result<Vec<u8>, Error> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || text.len() > maximum * 2
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::new(
            "invalid_hex",
            "hex bytes must use complete lowercase pairs within the field limit",
        ));
    }
    let digit = |byte| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    Ok(text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
        .collect())
}

fn head(text: &str) -> Result<RepositoryAuthorityHeadId, Error> {
    let invalid = || {
        Error::new(
            "invalid_trusted_head",
            "expected alg:<algorithm>:<lowercase-digest>",
        )
    };
    if text.len() > 140 {
        return Err(invalid());
    }
    let (algorithm, digest) = text
        .strip_prefix("alg:")
        .and_then(|value| value.split_once(':'))
        .ok_or_else(invalid)?;
    if algorithm.is_empty()
        || !algorithm.bytes().all(|byte| byte.is_ascii_digit())
        || algorithm.starts_with('0')
    {
        return Err(invalid());
    }
    let algorithm = DigestAlgorithmId::try_new(algorithm.parse().map_err(|_| invalid())?)
        .map_err(|_| invalid())?;
    let digest = DigestBytes::try_new(&unhex(digest, 64)?).map_err(|_| invalid())?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        algorithm,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}
