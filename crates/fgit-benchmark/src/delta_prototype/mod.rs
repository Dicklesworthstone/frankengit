//! Offline, read-only delta and block storage prototype (`frankengit-epic-zy8q.50`).
//!
//! Evaluates four stored-object layout families (whole FGOB baseline, Git-style
//! deltas at bounded chain depths 10/50 raw & `fgit-deflate`, Gear-hash CDC
//! deduplicated blocks at 4/16/64 KiB, and per-object `fgit-deflate` control)
//! with 100% native SHA-1/SHA-256 OID reconstruction verification, clone-pack
//! delta reuse shares, and A-A timing controls (`AGENTS.md` §7).

pub mod candidates;
pub mod codec;
pub mod source;

#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::path::Path;

use candidates::{CandidateMeasurement, EncodingSpec, measure_candidate};
use source::ObjectCorpus;

/// Configuration for running all candidate encodings on one repository source.
#[derive(Clone, Debug)]
pub struct PrototypeRunConfig {
    pub sha: String,
    pub repo: String,
    pub corpus_class: String,
    pub commit: String,
    pub threads: usize,
    /// Number of complete timing passes (`>= 2` provides the mandatory A-A control).
    pub aa_passes: usize,
}

/// Aggregated result for one `(repo, encoding)` across baseline + A-A passes.
#[derive(Clone, Debug)]
pub struct CandidateAaResult {
    pub primary: CandidateMeasurement,
    pub aa_encode_ms_samples: Vec<String>,
    pub aa_reconstruct_p99_ms_samples: Vec<String>,
    pub aa_encode_noise_ns: u64,
    pub aa_reconstruct_p99_noise_ns: u64,
    pub bytes_exact_across_passes: bool,
}

// The paired reader compares these counts. Equal aggregate sizes can hide
// a different payload split, delta chain or reuse decision.
fn same_storage(primary: &CandidateMeasurement, sample: &CandidateMeasurement) -> bool {
    sample.verified_objects == primary.objects
        && sample.objects == primary.objects
        && sample.oid_mismatches == 0
        && sample.stored_bytes == primary.stored_bytes
        && sample.payload_bytes == primary.payload_bytes
        && sample.index_and_envelope_bytes == primary.index_and_envelope_bytes
        && sample.direct_delta_reusable_entries == primary.direct_delta_reusable_entries
        && sample.chain_depth_p50 == primary.chain_depth_p50
        && sample.chain_depth_p99 == primary.chain_depth_p99
        && sample.chain_depth_max == primary.chain_depth_max
        && sample.unique_blocks == primary.unique_blocks
        && sample.total_chunk_refs == primary.total_chunk_refs
}

/// Runs all 9 encoding configurations on `corpus` for `config.aa_passes` passes
/// (pass 0 = primary, pass 1.. = A-A repeat controls verifying byte-identical
/// storage sizes and measuring timing noise floors).
pub fn run_all_candidates(
    corpus: &ObjectCorpus,
    config: &PrototypeRunConfig,
) -> Result<Vec<CandidateAaResult>, String> {
    let passes = config.aa_passes;
    if passes < 2 {
        return Err("A/A requires at least two passes".into());
    }
    let mut results = Vec::new();
    for spec in EncodingSpec::all() {
        let mut samples = Vec::new();
        samples
            .try_reserve_exact(passes)
            .map_err(|_| "cannot reserve A/A samples")?;
        for pass_idx in 0..passes {
            let m = measure_candidate(corpus, spec, config.threads)?;
            eprintln!(
                "[delta-proto] repo={} encoding={} params={} pass={}/{} a_obj={}x encode_ms={} elapsed_ms={} rss_mib={}",
                config.repo,
                spec.encoding_name(),
                spec.params_label(),
                pass_idx + 1,
                passes,
                format_ppm_as_decimal(m.a_obj_ppm),
                format_ns_as_ms(m.encode_ns),
                format_ns_as_ms(m.elapsed_ns),
                m.peak_rss_bytes / (1024 * 1024),
            );
            samples.push(m);
        }
        let primary = samples[0].clone();
        let bytes_exact = samples.iter().all(|sample| same_storage(&primary, sample));
        if !bytes_exact {
            return Err(format!(
                "incomplete verification or inconsistent storage counts across A/A passes for {} {}",
                config.repo,
                spec.encoding_name()
            ));
        }
        let aa_encode_ms_samples: Vec<String> = samples
            .iter()
            .map(|s| format_ns_as_ms(s.encode_ns))
            .collect();
        let aa_reconstruct_p99_ms_samples: Vec<String> = samples
            .iter()
            .map(|s| format_ns_as_ms(s.reconstruct_ns_p99))
            .collect();
        let aa_encode_noise_ns = samples[0].encode_ns.abs_diff(samples[1].encode_ns);
        let aa_reconstruct_p99_noise_ns = samples[0]
            .reconstruct_ns_p99
            .abs_diff(samples[1].reconstruct_ns_p99);
        results.push(CandidateAaResult {
            primary,
            aa_encode_ms_samples,
            aa_reconstruct_p99_ms_samples,
            aa_encode_noise_ns,
            aa_reconstruct_p99_noise_ns,
            bytes_exact_across_passes: bytes_exact,
        });
    }
    Ok(results)
}

/// Computes a deterministic SHA-256 digest over all relative file paths, modes,
/// and contents under `root` without modifying any file (used to prove AC3
/// read-only invariance of storage roots and mirrors).
pub fn recursive_tree_digest_hex(root: &Path) -> Result<String, String> {
    use fgit_crypto::{DigestHasher, Sha256Hasher};
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    collect_files_recursive(root, root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256Hasher::new();
    for (rel, path) in files {
        hasher.update(rel.as_bytes());
        hasher.update(&[0u8]);
        let bytes = std::fs::read(&path)
            .map_err(|e| format!("read {} for tree digest: {e}", path.display()))?;
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    }
    let digest = hasher.finish();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn collect_files_recursive(
    base: &Path,
    dir: &Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) -> Result<(), String> {
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("dir entry: {e}"))?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("lstat {}: {e}", path.display()))?;
        if meta.is_dir() {
            collect_files_recursive(base, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|_| "strip_prefix failed".to_owned())?
                .to_string_lossy()
                .into_owned();
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Renders one `CandidateAaResult` as a single deterministic NDJSON line carrying
/// every required `frankengit-epic-zy8q.50` log field (zero floating-point arithmetic).
#[must_use]
pub fn result_to_ndjson_line(config: &PrototypeRunConfig, res: &CandidateAaResult) -> String {
    let m = &res.primary;
    let a_obj_decimal = format_ppm_as_decimal(m.a_obj_ppm);
    let reuse_pct_decimal = format_ppm_as_pct(m.direct_delta_reuse_ppm);
    let encode_samples_json = res
        .aa_encode_ms_samples
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let rec_samples_json = res
        .aa_reconstruct_p99_ms_samples
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let unique_blocks_json = m
        .unique_blocks
        .map_or_else(|| "null".to_owned(), |v| v.to_string());
    let chunk_refs_json = m
        .total_chunk_refs
        .map_or_else(|| "null".to_owned(), |v| v.to_string());

    format!(
        "{{\"schema\":\"frankengit.delta-prototype.v1\",\"schema_version\":1,\
\"sha\":\"{}\",\"repo\":\"{}\",\"corpus_class\":\"{}\",\"commit\":\"{}\",\
\"encoding\":\"{}\",\"params\":\"{}\",\"objects\":{},\"expanded_bytes\":{},\
\"stored_bytes\":{},\"payload_bytes\":{},\"index_and_envelope_bytes\":{},\
\"packed_bytes\":{},\"a_obj\":{},\"a_obj_ppm\":{},\
\"encode_ms\":{},\"reconstruct_ms_p50\":{},\"reconstruct_ms_p99\":{},\"reconstruct_ms_max\":{},\
\"reconstruct_bytes_read_p50\":{},\"reconstruct_bytes_read_p99\":{},\"reconstruct_bytes_read_max\":{},\
\"chain_depth_p50\":{},\"chain_depth_p99\":{},\"chain_depth_max\":{},\
\"worst_object_oid\":\"{}\",\"worst_object_bytes\":{},\"worst_object_depth\":{},\
\"clone_pack_entries\":{},\"direct_delta_reusable_entries\":{},\"new_delta_needed_entries\":{},\
\"direct_delta_reuse_pct\":{},\"direct_delta_reuse_ppm\":{},\
\"unique_blocks\":{},\"total_chunk_refs\":{},\
\"verified_objects\":{},\"cold_timed_objects\":{},\"oid_mismatches\":{},\
\"peak_rss_bytes\":{},\"elapsed_ms\":{},\"outcome\":\"{}\",\
\"aa_passes\":{},\"aa_encode_ms_samples\":[{}],\"aa_reconstruct_p99_ms_samples\":[{}],\
\"aa_encode_noise_ms\":{},\"aa_reconstruct_p99_noise_ms\":{},\"aa_bytes_exact\":{}}}",
        json_escape(&config.sha),
        json_escape(&config.repo),
        json_escape(&config.corpus_class),
        json_escape(&config.commit),
        m.spec.encoding_name(),
        json_escape(&m.spec.params_label()),
        m.objects,
        m.expanded_bytes,
        m.stored_bytes,
        m.payload_bytes,
        m.index_and_envelope_bytes,
        m.packed_bytes,
        a_obj_decimal,
        m.a_obj_ppm,
        format_ns_as_ms(m.encode_ns),
        format_ns_as_ms(m.reconstruct_ns_p50),
        format_ns_as_ms(m.reconstruct_ns_p99),
        format_ns_as_ms(m.reconstruct_ns_max),
        m.reconstruct_bytes_read_p50,
        m.reconstruct_bytes_read_p99,
        m.reconstruct_bytes_read_max,
        m.chain_depth_p50,
        m.chain_depth_p99,
        m.chain_depth_max,
        json_escape(&m.worst_object_oid),
        m.worst_object_bytes,
        m.worst_object_depth,
        m.clone_pack_entries,
        m.direct_delta_reusable_entries,
        m.new_delta_needed_entries,
        reuse_pct_decimal,
        m.direct_delta_reuse_ppm,
        unique_blocks_json,
        chunk_refs_json,
        m.verified_objects,
        m.cold_timed_objects,
        m.oid_mismatches,
        m.peak_rss_bytes,
        format_ns_as_ms(m.elapsed_ns),
        if m.oid_mismatches == 0 {
            "pass"
        } else {
            "fail"
        },
        res.aa_encode_ms_samples.len(),
        encode_samples_json,
        rec_samples_json,
        format_ns_as_ms(res.aa_encode_noise_ns),
        format_ns_as_ms(res.aa_reconstruct_p99_noise_ns),
        res.bytes_exact_across_passes,
    )
}

/// Formats parts-per-million (`1_000_000` == `1.000000`) as an exact decimal number.
#[must_use]
pub fn format_ppm_as_decimal(ppm: u64) -> String {
    format!("{}.{:06}", ppm / 1_000_000, ppm % 1_000_000)
}

/// Formats parts-per-million as percentage (`1_000_000` == `100.00`).
#[must_use]
pub fn format_ppm_as_pct(ppm: u64) -> String {
    let hundredths = ppm / 100;
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

/// Formats nanoseconds as milliseconds with microsecond precision (`1_234_567` ns == `1.234`).
#[must_use]
pub fn format_ns_as_ms(ns: u64) -> String {
    let us = ns / 1_000;
    format!("{}.{:03}", us / 1_000, us % 1_000)
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}
