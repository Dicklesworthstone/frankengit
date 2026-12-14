//! Validate the explicit ANY-term score explanation without granting authority.
use super::*;
use std::collections::BTreeSet;

pub(super) const FIELDS: &[&str] = &[
    "query_mode",
    "candidate_scan_complete",
    "ranking_order",
    "rarity_scale",
    "scoped_documents",
    "matched_documents",
    "term_document_frequencies",
];
const RARITY_SCALE: u64 = 65_536;

pub(super) struct Ranking {
    scoped: u64,
    matched: u64,
    frequencies: Vec<u64>,
    observed: Vec<u64>,
    previous: Option<(u64, u64, Vec<u8>)>,
    ids: BTreeSet<u64>,
    paths: BTreeSet<Vec<u8>>,
}

impl Ranking {
    pub(super) fn read(
        fields: &mut Object,
        query: &input::Query,
        indexed: u64,
    ) -> Result<Option<Self>, ToolError> {
        if !query.ranked {
            if FIELDS.iter().any(|name| fields.contains_key(*name)) {
                return Err(invalid());
            }
            return Ok(None);
        }
        if required_text(fields, "query_mode")? != "any"
            || fields.get("candidate_scan_complete") != Some(&Value::Bool(true))
            || rows(fields.get("ranking_order"))?
                != [
                    text("matched_terms_desc"),
                    text("rarity_q16_desc"),
                    text("raw_path_asc"),
                ]
                .as_slice()
            || counter(fields, "rarity_scale", false, RARITY_SCALE)? != RARITY_SCALE
        {
            return Err(invalid());
        }
        let scoped = counter(fields, "scoped_documents", false, indexed)?;
        if query.query.prefixes().is_empty() && scoped != indexed {
            return Err(invalid());
        }
        let matched = counter(fields, "matched_documents", false, scoped)?;
        let Some(Value::Array(values)) = fields.get_mut("term_document_frequencies") else {
            return Err(invalid());
        };
        if values.len() != query.query.terms().len() {
            return Err(invalid());
        }
        let mut frequencies = Vec::with_capacity(values.len());
        for value in values {
            let frequency = numeric(value, false)?;
            if frequency > matched {
                return Err(invalid());
            }
            frequencies.push(frequency);
            *value = text(frequency.to_string());
        }
        if frequencies.iter().sum::<u64>() < matched {
            return Err(invalid());
        }
        Ok(Some(Self {
            scoped,
            matched,
            observed: vec![0; frequencies.len()],
            frequencies,
            previous: None,
            ids: BTreeSet::new(),
            paths: BTreeSet::new(),
        }))
    }

    pub(super) fn hit(
        &mut self,
        row: &mut Object,
        id: u64,
        path: &[u8],
        query_indices: &[usize],
    ) -> Result<(), ToolError> {
        let matched = counter(row, "matched_terms", false, self.frequencies.len() as u64)?;
        let rarity = counter(row, "rarity_q16", true, u64::MAX)?;
        if matched == 0
            || matched != query_indices.len() as u64
            || !self.ids.insert(id)
            || !self.paths.insert(path.to_vec())
        {
            return Err(invalid());
        }
        let mut expected = 0_u64;
        for &index in query_indices {
            let frequency = *self.frequencies.get(index).ok_or_else(invalid)?;
            if frequency == 0 {
                return Err(invalid());
            }
            expected += (self.scoped + 1) * RARITY_SCALE / (frequency + 1);
            self.observed[index] += 1;
            if self.observed[index] > frequency {
                return Err(invalid());
            }
        }
        if rarity != expected
            || self
                .previous
                .as_ref()
                .is_some_and(|(terms, weight, previous)| {
                    matched > *terms
                        || (matched == *terms && rarity > *weight)
                        || (matched == *terms && rarity == *weight && path <= previous.as_slice())
                })
        {
            return Err(invalid());
        }
        self.previous = Some((matched, rarity, path.to_vec()));
        Ok(())
    }

    pub(super) fn finish(
        &self,
        returned: u64,
        limit: u64,
        complete: bool,
        next: Option<u64>,
    ) -> Result<(), ToolError> {
        if next.is_some()
            || returned != self.matched.min(limit)
            || complete != (returned == self.matched)
            || (complete && self.observed != self.frequencies)
        {
            return Err(invalid());
        }
        Ok(())
    }
}
