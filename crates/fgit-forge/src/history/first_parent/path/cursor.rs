//! Canonical path-bound selection tokens. No token grants object disclosure.

use super::{
    FirstParentPathCursor, HistoryError, HistoryLimits, MAX_FIRST_PARENT_PATH_CURSOR_BYTES,
    valid_path,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, RefName,
    RepositoryAuthorityHeadId,
};

impl FirstParentPathCursor {
    #[must_use]
    pub fn encode(&self) -> String {
        let head = self.source_head.as_internal_object_id();
        format!(
            "fgfpp1/alg:{}:{}/{}/{}/{}/{}/{}",
            head.algorithm().code_point(),
            hex(head.digest().as_bytes()),
            hex(self.reference.as_bytes()),
            self.tip.algorithm().as_str(),
            self.tip,
            hex(&self.path),
            self.after,
        )
    }

    pub fn decode(value: &str) -> Result<Self, HistoryError> {
        if value.len() > MAX_FIRST_PARENT_PATH_CURSOR_BYTES {
            return Err(HistoryError::InvalidOptions);
        }
        let mut fields = value.split('/');
        if fields.next() != Some("fgfpp1") {
            return Err(HistoryError::InvalidOptions);
        }
        let head = fields.next().ok_or(HistoryError::InvalidOptions)?;
        let reference = fields.next().ok_or(HistoryError::InvalidOptions)?;
        let format = match fields.next() {
            Some("sha1") => GitHashAlgorithm::Sha1,
            Some("sha256") => GitHashAlgorithm::Sha256,
            _ => return Err(HistoryError::InvalidOptions),
        };
        let tip = fields.next().ok_or(HistoryError::InvalidOptions)?;
        let path = unhex(fields.next().ok_or(HistoryError::InvalidOptions)?, 4096)?;
        let after = fields
            .next()
            .ok_or(HistoryError::InvalidOptions)?
            .parse::<usize>()
            .map_err(|_| HistoryError::InvalidOptions)?;
        if fields.next().is_some()
            || after == 0
            || after > HistoryLimits::default().max_commits
            || !valid_path(&path)
        {
            return Err(HistoryError::InvalidOptions);
        }
        let (algorithm, digest) = head
            .strip_prefix("alg:")
            .and_then(|head| head.split_once(':'))
            .ok_or(HistoryError::InvalidOptions)?;
        let algorithm = algorithm
            .parse::<u16>()
            .ok()
            .and_then(|value| DigestAlgorithmId::try_new(value).ok())
            .ok_or(HistoryError::InvalidOptions)?;
        let digest =
            DigestBytes::try_new(&unhex(digest, 64)?).map_err(|_| HistoryError::InvalidOptions)?;
        let cursor = Self {
            source_head: RepositoryAuthorityHeadId::from_digest(
                algorithm,
                CANONICAL_CODEC_VERSION,
                digest,
            ),
            reference: RefName::try_new(&unhex(reference, fgit_types::MAX_REF_NAME_LEN)?)
                .map_err(|_| HistoryError::InvalidOptions)?,
            tip: GitOid::from_hex(format, tip).map_err(|_| HistoryError::InvalidOptions)?,
            path,
            after,
        };
        if cursor.tip.is_zero() || cursor.encode() != value {
            return Err(HistoryError::InvalidOptions);
        }
        Ok(cursor)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &str, maximum: usize) -> Result<Vec<u8>, HistoryError> {
    if value.is_empty()
        || value.len() > maximum.saturating_mul(2)
        || !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(HistoryError::InvalidOptions);
    }
    let digit = |byte: u8| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    Ok(value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| digit(pair[0]) * 16 + digit(pair[1]))
        .collect())
}

#[cfg(test)]
mod tests;
