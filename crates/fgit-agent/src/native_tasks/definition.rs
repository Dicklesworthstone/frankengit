use fgit_crypto::sha256_digest;
use fgit_schema::json::{self, Value};

use super::{MAX_DEFINITION_BYTES, NativeTaskRefusal};

/// Immutable task text and intended verification obligations. These are inputs
/// to a plan, not evidence that any work or check has already happened.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTaskDefinition {
    name: String,
    objective: String,
    acceptance: String,
    paths: Vec<String>,
    checks: Vec<String>,
    canonical: Vec<u8>,
}

impl NativeTaskDefinition {
    pub fn parse(bytes: &[u8]) -> Result<Self, NativeTaskRefusal> {
        let value = json::parse_with(
            bytes,
            json::Limits {
                input: MAX_DEFINITION_BYTES,
                depth: 4,
                nodes: 256,
                items: 128,
                string: 16 * 1024,
            },
        )
        .map_err(NativeTaskRefusal::Definition)?;
        let object = value
            .object()
            .ok_or(NativeTaskRefusal::Definition("expected object"))?;
        if object.len() != 5
            || ["name", "objective", "acceptance", "paths", "checks"]
                .iter()
                .any(|field| !object.contains_key(*field))
        {
            return Err(NativeTaskRefusal::Definition(
                "unknown or missing definition field",
            ));
        }
        let string = |field: &str, maximum: usize| {
            let text = object
                .get(field)
                .and_then(Value::text)
                .ok_or(NativeTaskRefusal::Definition("expected text"))?;
            if text.trim().is_empty() || text.len() > maximum || text.contains('\0') {
                return Err(NativeTaskRefusal::Definition("empty or oversized text"));
            }
            Ok(text.to_owned())
        };
        let list = |field: &str| {
            let Some(Value::Array(values)) = object.get(field) else {
                return Err(NativeTaskRefusal::Definition("expected string array"));
            };
            if values.is_empty() || values.len() > 64 {
                return Err(NativeTaskRefusal::Definition(
                    "array must have 1..64 entries",
                ));
            }
            let mut result = Vec::new();
            for value in values {
                let text = value
                    .text()
                    .ok_or(NativeTaskRefusal::Definition("expected string array"))?;
                if text.trim().is_empty() || text.len() > 1024 || text.contains('\0') {
                    return Err(NativeTaskRefusal::Definition(
                        "empty or oversized array entry",
                    ));
                }
                result.push(text.to_owned());
            }
            result.sort();
            if result.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(NativeTaskRefusal::Definition("duplicate array entry"));
            }
            Ok(result)
        };
        let paths = list("paths")?;
        for path in &paths {
            if path.starts_with('/')
                || path.contains('\\')
                || path.chars().any(char::is_control)
                || path
                    .split('/')
                    .any(|part| part.is_empty() || part == "." || part == "..")
            {
                return Err(NativeTaskRefusal::Definition(
                    "paths must be exact relative repository paths",
                ));
            }
        }
        let mut definition = Self {
            name: string("name", 256)?,
            objective: string("objective", 16 * 1024)?,
            acceptance: string("acceptance", 16 * 1024)?,
            paths,
            checks: list("checks")?,
            canonical: Vec::new(),
        };
        definition.canonical = json::object([
            ("name", json::text(&definition.name)),
            ("objective", json::text(&definition.objective)),
            ("acceptance", json::text(&definition.acceptance)),
            (
                "paths",
                Value::Array(definition.paths.iter().map(json::text).collect()),
            ),
            (
                "checks",
                Value::Array(definition.checks.iter().map(json::text).collect()),
            ),
        ])
        .encode(MAX_DEFINITION_BYTES)
        .map_err(NativeTaskRefusal::Definition)?
        .into_bytes();
        Ok(definition)
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    #[must_use]
    pub fn objective(&self) -> &str {
        &self.objective
    }
    #[must_use]
    pub fn acceptance(&self) -> &str {
        &self.acceptance
    }
    #[must_use]
    pub fn paths(&self) -> &[String] {
        &self.paths
    }
    #[must_use]
    pub fn checks(&self) -> &[String] {
        &self.checks
    }
    #[must_use]
    pub fn encode(&self) -> &[u8] {
        &self.canonical
    }
    #[must_use]
    pub fn identity(&self) -> [u8; 32] {
        sha256_digest(&self.canonical)
    }
}
