#!/usr/bin/env python3
"""FG-090 executable compatibility-ledger generator, FG-055 claim gate, and live E2E driver.

Consumes real `docs/GIT_COMPATIBILITY_MATRIX.md` target rows (all 57 rows across
Git semantics, ATP-Git, and Forge/ecosystem tables), `registries/compatibility_ledger.tsv`,
and real executable producer artifacts (`e2e.ndjson` logs from `scripts/e2e/lib.sh`
and `tier_a_receipt.json` receipts from `scripts/e2e/helpers/tier_a_receipt.py`).

Exit codes:
  0: Structurally valid and every row claimed by the selected release profile is admissible.
  1: Structural defect (missing/duplicate/orphan row, target drift, Rust parity drift,
     malformed artifact, hand-edited optimistic status, or improperly promoted planned row).
  2: INCOMPLETE — structurally valid ledger, but >= 1 claimed row is missing/partial/regressed
     and therefore blocks release-claim emission.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Any

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_INCOMPLETE = 2

COMPAT_LEDGER_MARKER = "# franken-registry-v1"
COMPAT_LEDGER_HEADER = [
    "id",
    "section",
    "surface",
    "target_status",
    "cohort",
    "release_profiles",
    "producer_suites",
    "tier_a_binding",
    "accepted_divergences",
    "owning_bead",
    "status",
]

SECTION_HEADINGS = {
    "Git transport, object, and repository semantics": "git_semantics",
    "Native ATP-Git transport": "atp_git",
    "Forge and ecosystem surfaces": "forge_ecosystem",
}

KNOWN_TARGET_BASES = {
    "required-v1",
    "planned",
    "experimental-v1",
    "experimental-later",
    "explicitly-out-of-scope",
    "explicitly-out-of-scope-v1",
}

KNOWN_COHORTS = {
    "object",
    "pack",
    "upload",
    "receive",
    "diff",
    "ssh",
    "lfs",
    "notes",
    "submodules",
    "workflows",
    "tags",
    "atp",
    "forge",
    "out_of_scope",
    "planned_other",
}

KNOWN_PROFILES = {"single-node", "v1-full"}
KNOWN_BINDINGS = {"none", "tier_a", "e2e_ndjson", "both"}

STATUS_ORDER = {
    "missing": 0,
    "unsupported": 1,
    "partial": 2,
    "accepted_divergence": 3,
    "present": 4,
}
ADMISSIBLE_STATUSES = {"present", "accepted_divergence"}
GCM_ID_RE = re.compile(r"^GCM-[0-9]{3}$")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class StructuralDefect(Exception):
    """Raised on any structural, schema, parity, or optimistic-edit violation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    return sha256_bytes(path.read_bytes())


def sanitize_token(raw: str) -> str:
    cleaned = "".join(ch if 33 <= ord(ch) <= 126 else "-" for ch in raw)
    return cleaned or "none"


def parse_target_base(raw: str) -> tuple[str, str | None]:
    parts = raw.strip().split(None, 1)
    if not parts or parts[0] not in KNOWN_TARGET_BASES:
        raise StructuralDefect("unknown_target_status", f"unknown target_status `{raw}`")
    return parts[0], (parts[1].strip() if len(parts) == 2 else None)


def is_planned_or_unsupported(target_base: str) -> bool:
    return target_base != "required-v1"


def parse_markdown_matrix(md_text: str) -> list[dict[str, Any]]:
    section: str | None = None
    in_table = False
    seen: set[tuple[str, str]] = set()
    rows: list[dict[str, Any]] = []

    for line_no, line in enumerate(md_text.splitlines(), 1):
        trimmed = line.strip()
        if trimmed.startswith("## "):
            heading = trimmed[3:].strip()
            section = SECTION_HEADINGS.get(heading)
            in_table = False
            continue
        if section is None:
            continue
        if trimmed.startswith("| Surface |"):
            in_table = True
            continue
        if not in_table:
            continue
        if not trimmed.startswith("|"):
            in_table = False
            continue
        cols = [col.strip() for col in trimmed.strip("|").split("|")]
        if len(cols) != 3 or not cols[0] or cols[0].startswith("---"):
            continue
        surface, target_raw = cols[0], cols[1]
        target_base, qualifier = parse_target_base(target_raw)
        key = (section, surface)
        if key in seen:
            raise StructuralDefect(
                "duplicate_matrix_surface",
                f"duplicate surface `{surface}` in `{section}` at line {line_no}",
            )
        seen.add(key)
        rows.append(
            {
                "section": section,
                "surface": surface,
                "target_status_raw": target_raw,
                "target_base": target_base,
                "target_qualifier": qualifier,
            }
        )

    if not rows:
        raise StructuralDefect("empty_matrix", "docs/GIT_COMPATIBILITY_MATRIX.md parsed zero rows")
    return rows


def parse_semicolon_list(raw: str) -> list[str]:
    trimmed = raw.strip()
    if not trimmed or trimmed == "none":
        return []
    return [item.strip() for item in trimmed.split(";") if item.strip()]


@dataclass
class TargetRow:
    id: str
    section: str
    surface: str
    target_status_raw: str
    target_base: str
    cohort: str
    claimed_by_profiles: set[str]
    producer_suites: list[str]
    tier_a_binding: str
    accepted_divergences: set[str]
    owning_bead: str
    registry_status: str


def parse_and_verify_target_matrix(
    tsv_text: str,
    md_text: str,
    repo_root: pathlib.Path | None = None,
) -> tuple[list[TargetRow], str]:
    matrix_rows = parse_markdown_matrix(md_text)
    matrix_by_key = {(r["section"], r["surface"]): r for r in matrix_rows}

    non_empty = [
        (idx, line) for idx, line in enumerate(tsv_text.splitlines(), 1) if line.strip()
    ]
    if not non_empty or non_empty[0][1].strip() != COMPAT_LEDGER_MARKER:
        raise StructuralDefect(
            "invalid_marker",
            f"compatibility_ledger.tsv must begin with `{COMPAT_LEDGER_MARKER}`",
        )

    header_idx = None
    for idx_pos, (line_no, line) in enumerate(non_empty[1:], 1):
        if not line.lstrip().startswith("#"):
            header_idx = idx_pos
            cols = line.split("\t")
            if cols != COMPAT_LEDGER_HEADER:
                raise StructuralDefect(
                    "invalid_header",
                    f"line {line_no}: header mismatch {cols!r} != {COMPAT_LEDGER_HEADER!r}",
                )
            break
    if header_idx is None:
        raise StructuralDefect("invalid_header", "missing header row")

    rows: list[TargetRow] = []
    seen_ids: set[str] = set()
    matched_keys: set[tuple[str, str]] = set()
    prev_id: str | None = None

    for line_no, line in non_empty[header_idx + 1 :]:
        if line.lstrip().startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) != len(COMPAT_LEDGER_HEADER):
            raise StructuralDefect(
                "column_count_mismatch",
                f"line {line_no}: expected {len(COMPAT_LEDGER_HEADER)} columns, observed {len(cols)}",
            )
        for col_idx, val in enumerate(cols):
            if not val.strip():
                raise StructuralDefect(
                    "empty_field",
                    f"line {line_no}: empty field `{COMPAT_LEDGER_HEADER[col_idx]}`",
                )

        row_id = cols[0].strip()
        if not GCM_ID_RE.match(row_id):
            raise StructuralDefect("invalid_row_id", f"line {line_no}: invalid id `{row_id}`")
        if row_id in seen_ids:
            raise StructuralDefect("duplicate_row_id", f"line {line_no}: duplicate id `{row_id}`")
        if prev_id is not None and row_id < prev_id:
            raise StructuralDefect(
                "unsorted_row_id", f"line {line_no}: `{row_id}` out of order after `{prev_id}`"
            )
        seen_ids.add(row_id)
        prev_id = row_id

        section = cols[1].strip()
        if section not in SECTION_HEADINGS.values():
            raise StructuralDefect("unknown_section", f"line {line_no}: unknown section `{section}`")
        surface = cols[2].strip()
        target_raw = cols[3].strip()
        target_base, _ = parse_target_base(target_raw)
        cohort = cols[4].strip()
        if cohort not in KNOWN_COHORTS:
            raise StructuralDefect("unknown_cohort", f"line {line_no}: unknown cohort `{cohort}`")

        profiles_raw = cols[5].strip()
        profiles: set[str] = set()
        if profiles_raw != "none":
            for token in profiles_raw.split(","):
                tok = token.strip()
                if tok not in KNOWN_PROFILES:
                    raise StructuralDefect(
                        "unknown_profile", f"line {line_no}: unknown profile `{tok}`"
                    )
                profiles.add(tok)
        if is_planned_or_unsupported(target_base) and profiles:
            raise StructuralDefect(
                "non_v1_claimed",
                f"line {line_no}: non-v1 row `{row_id}` (`{target_raw}`) cannot claim `{profiles_raw}`",
            )

        suites = parse_semicolon_list(cols[6])
        if repo_root is not None:
            for suite in suites:
                if not (repo_root / suite).is_file():
                    raise StructuralDefect(
                        "missing_producer_suite",
                        f"line {line_no}: `{row_id}` names missing suite `{suite}`",
                    )

        binding = cols[7].strip()
        if binding not in KNOWN_BINDINGS:
            raise StructuralDefect(
                "unknown_binding", f"line {line_no}: unknown tier_a_binding `{binding}`"
            )
        divergences = set(parse_semicolon_list(cols[8]))

        key = (section, surface)
        if key not in matrix_by_key:
            raise StructuralDefect(
                "orphan_ledger_row",
                f"line {line_no}: orphan row `{row_id}` (`{section}` / `{surface}`) not in matrix",
            )
        if key in matched_keys:
            raise StructuralDefect(
                "duplicate_matrix_surface",
                f"line {line_no}: duplicate binding for `{section}` / `{surface}`",
            )
        matched_keys.add(key)
        expected_target = matrix_by_key[key]["target_status_raw"]
        if expected_target != target_raw:
            raise StructuralDefect(
                "target_status_mismatch",
                f"line {line_no}: `{row_id}` target `{target_raw}` != matrix `{expected_target}`",
            )

        rows.append(
            TargetRow(
                id=row_id,
                section=section,
                surface=surface,
                target_status_raw=target_raw,
                target_base=target_base,
                cohort=cohort,
                claimed_by_profiles=profiles,
                producer_suites=suites,
                tier_a_binding=binding,
                accepted_divergences=divergences,
                owning_bead=cols[9].strip(),
                registry_status=cols[10].strip(),
            )
        )

    missing = sorted(set(matrix_by_key.keys()) - matched_keys)
    if missing:
        raise StructuralDefect(
            "missing_target_rows",
            f"compatibility_ledger.tsv missing {len(missing)} matrix row(s), first: {missing[0]}",
        )

    preimage = bytearray(b"frankengit/compat-ledger-target/v1\0")
    for row in rows:
        preimage.extend(
            f"{row.id}\t{row.section}\t{row.surface}\t{row.target_status_raw}\t{row.cohort}\n".encode(
                "utf-8"
            )
        )
    return rows, sha256_bytes(bytes(preimage))


def extract_rust_const_tag_set(rust_src: str, enum_name: str) -> set[str]:
    impl_pat = re.compile(rf"impl\s+{re.escape(enum_name)}\s*\{{")
    match = impl_pat.search(rust_src)
    if not match:
        raise StructuralDefect("rust_enum_missing", f"missing `impl {enum_name}` in compat_ledger.rs")
    fn_pos = rust_src.find("pub const fn tag(", match.end())
    if fn_pos == -1:
        raise StructuralDefect("rust_tag_missing", f"missing `pub const fn tag` for {enum_name}")
    brace_start = rust_src.find("{", fn_pos)
    depth = 0
    end = brace_start
    for idx in range(brace_start, len(rust_src)):
        ch = rust_src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = idx
                break
    body = rust_src[brace_start : end + 1]
    return set(re.findall(r'=>\s*"([^"]+)"', body))


def verify_three_way_rust_parity(repo_root: pathlib.Path) -> dict[str, Any]:
    md_text = (repo_root / "docs/GIT_COMPATIBILITY_MATRIX.md").read_text(encoding="utf-8")
    tsv_text = (repo_root / "registries/compatibility_ledger.tsv").read_text(encoding="utf-8")
    rust_text = (repo_root / "crates/fgit-evidence/src/compat_ledger.rs").read_text(
        encoding="utf-8"
    )

    rows, target_digest = parse_and_verify_target_matrix(tsv_text, md_text, repo_root=repo_root)
    rust_sections = extract_rust_const_tag_set(rust_text, "MatrixSection")
    rust_profiles = extract_rust_const_tag_set(rust_text, "ReleaseProfile")
    rust_cohorts = extract_rust_const_tag_set(rust_text, "CompatCohort")
    rust_statuses = extract_rust_const_tag_set(rust_text, "CompatStatus")
    rust_bindings = extract_rust_const_tag_set(rust_text, "TierABinding")

    if rust_sections != set(SECTION_HEADINGS.values()):
        raise StructuralDefect(
            "rust_parity_drift", f"MatrixSection tags mismatch: {rust_sections}"
        )
    if rust_profiles != KNOWN_PROFILES:
        raise StructuralDefect(
            "rust_parity_drift", f"ReleaseProfile tags mismatch: {rust_profiles}"
        )
    if rust_cohorts != KNOWN_COHORTS:
        raise StructuralDefect(
            "rust_parity_drift", f"CompatCohort tags mismatch: {rust_cohorts}"
        )
    if rust_statuses != set(STATUS_ORDER.keys()):
        raise StructuralDefect(
            "rust_parity_drift", f"CompatStatus tags mismatch: {rust_statuses}"
        )
    if rust_bindings != KNOWN_BINDINGS:
        raise StructuralDefect(
            "rust_parity_drift", f"TierABinding tags mismatch: {rust_bindings}"
        )

    return {
        "row_count": len(rows),
        "target_row_set_digest": target_digest,
        "matrix_sha256": sha256_bytes(md_text.encode("utf-8")),
        "registry_sha256": sha256_bytes(tsv_text.encode("utf-8")),
    }


@dataclass
class ProducerVerdict:
    row_id: str
    producer_id: str
    verdict_kind: str
    revision: str
    toolchain: str
    profile: str
    oracle_pin: str
    client_version: str
    artifact_path: str
    artifact_sha256: str
    assertions_total: int
    assertions_passed: int
    assertions_failed: int
    assertions_skipped: int
    assertions_unsupported: int
    observed_divergences: set[str] = field(default_factory=set)
    bead_closed_hint: bool = False


def parse_e2e_ndjson_artifact(
    ndjson_path: pathlib.Path,
    target_rows: list[TargetRow],
    profile: str,
    default_oracle: str = "git-2.54.0",
) -> list[ProducerVerdict]:
    """Parses a real `scripts/e2e/lib.sh` NDJSON log into ProducerVerdict records."""
    if not ndjson_path.is_file():
        raise StructuralDefect("missing_artifact", f"NDJSON artifact does not exist: {ndjson_path}")
    raw_bytes = ndjson_path.read_bytes()
    art_sha = sha256_bytes(raw_bytes)

    script_path: str | None = None
    revision = ""
    toolchain = ""
    client_version = default_oracle
    oracle_pin = default_oracle
    terminal: dict[str, Any] | None = None
    divergences: set[str] = set()

    for line_no, raw_line in enumerate(raw_bytes.decode("utf-8").splitlines(), 1):
        if not raw_line.strip():
            continue
        try:
            rec = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            raise StructuralDefect(
                "malformed_ndjson", f"{ndjson_path}:{line_no} invalid JSON: {exc}"
            ) from exc
        kind = rec.get("kind")
        env = rec.get("env") or {}
        fields = rec.get("fields") or {}
        if rec.get("script") and script_path is None:
            script_path = str(rec["script"])
        if env.get("revision") and not revision:
            revision = str(env["revision"])
        if env.get("toolchain") and not toolchain:
            toolchain = str(env["toolchain"])
        if fields.get("git_version"):
            client_version = str(fields["git_version"]).strip()
        if fields.get("oracle_pin"):
            oracle_pin = str(fields["oracle_pin"]).strip()
        if isinstance(fields.get("divergences"), list):
            divergences.update(str(d) for d in fields["divergences"])
        if kind in ("terminal", "run_end") and isinstance(rec.get("terminal"), dict):
            terminal = rec["terminal"]

    if script_path is None or terminal is None:
        raise StructuralDefect(
            "incomplete_ndjson",
            f"{ndjson_path} lacks required run_begin/run_end terminal record",
        )

    total = int(terminal.get("assertions_discovered", 0))
    passed = int(terminal.get("passed", 0))
    failed = int(terminal.get("failed", 0))
    skipped = int(terminal.get("skipped", 0))
    unsupported = int(terminal.get("unsupported", 0))
    zero_assertions = bool(terminal.get("zero_assertions", total == 0))
    # Preserve first-attempt verdict per FG-090 E2E LOGGING: a passing retry never hides a failed first attempt.
    first_status = str(terminal.get("first_attempt_status") or terminal.get("status") or "fail")
    term_status = str(terminal.get("status") or "fail")

    if zero_assertions or total == 0:
        verdict_kind = "zero_run"
    elif first_status != "pass" or term_status != "pass" or failed > 0:
        if term_status == "unsupported" and failed == 0:
            verdict_kind = "unsupported"
        else:
            verdict_kind = "fail"
    elif skipped > 0:
        verdict_kind = "skipped"
    elif unsupported > 0:
        verdict_kind = "unsupported"
    elif divergences:
        verdict_kind = "pass_with_accepted_divergence"
    else:
        verdict_kind = "pass"

    verdicts: list[ProducerVerdict] = []
    for row in target_rows:
        if script_path in row.producer_suites:
            verdicts.append(
                ProducerVerdict(
                    row_id=row.id,
                    producer_id=script_path,
                    verdict_kind=verdict_kind,
                    revision=revision,
                    toolchain=toolchain,
                    profile=profile,
                    oracle_pin=oracle_pin,
                    client_version=client_version,
                    artifact_path=str(ndjson_path),
                    artifact_sha256=art_sha,
                    assertions_total=total,
                    assertions_passed=passed,
                    assertions_failed=failed,
                    assertions_skipped=skipped,
                    assertions_unsupported=unsupported,
                    observed_divergences=set(divergences),
                )
            )
    return verdicts


def parse_tier_a_receipt_artifact(
    receipt_path: pathlib.Path,
    target_rows: list[TargetRow],
    toolchain: str,
    profile: str,
) -> list[ProducerVerdict]:
    """Parses a real `tier_a_receipt.json` into per-GCM-row ProducerVerdicts."""
    if not receipt_path.is_file():
        raise StructuralDefect("missing_artifact", f"Tier A receipt missing: {receipt_path}")
    raw_bytes = receipt_path.read_bytes()
    art_sha = sha256_bytes(raw_bytes)
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise StructuralDefect("malformed_tier_a_receipt", str(exc)) from exc
    if doc.get("schema") != "frankengit.tier-a-receipt.v1":
        raise StructuralDefect(
            "invalid_tier_a_schema", f"unexpected schema `{doc.get('schema')}`"
        )
    revision = str(doc.get("revision") or "")
    dirty = bool(doc.get("dirty", False))
    rows_by_surface: dict[str, list[dict[str, Any]]] = {}
    for trow in doc.get("rows") or []:
        for surf in str(trow.get("gcm_surfaces") or "").split(";"):
            s = surf.strip()
            if s:
                rows_by_surface.setdefault(s, []).append(trow)

    verdicts: list[ProducerVerdict] = []
    for row in target_rows:
        if row.tier_a_binding not in ("tier_a", "both"):
            continue
        matched = rows_by_surface.get(row.surface, [])
        if not matched:
            continue
        total = len(matched)
        passed = sum(1 for r in matched if r.get("status") == "pass")
        failed = sum(1 for r in matched if r.get("status") in ("fail", "not_run", "error"))
        unsupported = sum(1 for r in matched if r.get("status") == "unsupported")
        skipped = sum(1 for r in matched if r.get("status") == "skip")
        suites = sorted({str(r.get("owning_suite") or "") for r in matched if r.get("owning_suite")})
        oracle_pins = sorted({str(r.get("oracle_pin") or "git-2.54.0") for r in matched})
        producer_id = suites[0] if suites else "scripts/e2e/suites/tier-a/git_daemon_differential.sh"
        if dirty:
            vkind = "fail"
            failed = max(failed, 1)
        elif total == 0:
            vkind = "zero_run"
        elif failed > 0:
            vkind = "fail"
        elif skipped > 0:
            vkind = "skipped"
        elif unsupported > 0:
            vkind = "unsupported"
        else:
            vkind = "pass"
        verdicts.append(
            ProducerVerdict(
                row_id=row.id,
                producer_id=producer_id,
                verdict_kind=vkind,
                revision=revision,
                toolchain=toolchain,
                profile=profile,
                oracle_pin=",".join(oracle_pins),
                client_version=",".join(oracle_pins),
                artifact_path=str(receipt_path),
                artifact_sha256=art_sha,
                assertions_total=total,
                assertions_passed=passed,
                assertions_failed=failed,
                assertions_skipped=skipped,
                assertions_unsupported=unsupported,
            )
        )
    return verdicts


def generate_ledger(
    target_rows: list[TargetRow],
    target_digest: str,
    *,
    expected_revision: str,
    expected_toolchain: str,
    selected_profile: str,
    matrix_sha256: str,
    verdicts: list[ProducerVerdict],
    prior_snapshot: list[dict[str, Any]] | None = None,
    default_oracle: str = "git-2.54.0",
    default_client: str = "git-2.54.0",
) -> dict[str, Any]:
    if selected_profile not in KNOWN_PROFILES:
        raise StructuralDefect("unknown_profile", f"unknown release profile `{selected_profile}`")

    target_ids = {r.id for r in target_rows}
    by_row: dict[str, dict[str, ProducerVerdict]] = {}
    for v in verdicts:
        if v.row_id not in target_ids:
            raise StructuralDefect(
                "orphan_verdict_row",
                f"verdict from `{v.producer_id}` references unknown row `{v.row_id}`",
            )
        by_row.setdefault(v.row_id, {})[v.producer_id] = v

    prior_map: dict[str, dict[str, Any]] = {}
    if prior_snapshot is not None:
        for snap in prior_snapshot:
            sid = str(snap.get("id") or "")
            if sid not in target_ids:
                raise StructuralDefect("orphan_prior_row", f"prior snapshot has orphan `{sid}`")
            if sid in prior_map:
                raise StructuralDefect("duplicate_prior_row", f"prior snapshot duplicates `{sid}`")
            prior_map[sid] = snap

    generated_rows: list[dict[str, Any]] = []
    blocking_rows: list[dict[str, Any]] = []
    claim_records: list[dict[str, Any]] = []
    non_claimed_visible: list[str] = []

    for spec in target_rows:
        claimed = selected_profile in spec.claimed_by_profiles
        row_vmap = by_row.get(spec.id, {})
        reasons: list[str] = []
        artifacts: list[dict[str, str]] = []
        oracles: set[str] = set()
        clients: set[str] = set()

        if not spec.producer_suites:
            if is_planned_or_unsupported(spec.target_base):
                status = "unsupported"
            else:
                reasons.append("no_producer_bound")
                status = "missing"
        else:
            passed_clean = 0
            passed_div = 0
            unsupported_cnt = 0
            req_cnt = len(spec.producer_suites)
            for prod in spec.producer_suites:
                v = row_vmap.get(prod)
                if v is None:
                    reasons.append(f"missing_required_producer:{prod}")
                    continue
                if v.oracle_pin:
                    oracles.add(v.oracle_pin)
                if v.client_version:
                    clients.add(v.client_version)

                ok = True
                if v.revision != expected_revision:
                    reasons.append(
                        f"stale_revision:{prod}:expected={expected_revision}:observed={v.revision}"
                    )
                    ok = False
                if v.toolchain != expected_toolchain:
                    reasons.append(
                        f"toolchain_mismatch:{prod}:expected={expected_toolchain}:observed={v.toolchain}"
                    )
                    ok = False
                if v.profile != selected_profile:
                    reasons.append(
                        f"profile_mismatch:{prod}:expected={selected_profile}:observed={v.profile}"
                    )
                    ok = False
                if not HEX_SHA256_RE.match(v.artifact_sha256):
                    reasons.append(f"invalid_artifact_digest:{prod}")
                    ok = False
                else:
                    artifacts.append(
                        {
                            "producer_id": prod,
                            "artifact_path": v.artifact_path,
                            "artifact_sha256": v.artifact_sha256,
                        }
                    )

                if v.verdict_kind == "zero_run":
                    reasons.append(f"zero_run_verdict:{prod}")
                    ok = False
                elif v.verdict_kind == "fail":
                    reasons.append(f"producer_failed:{prod}:failed={max(v.assertions_failed, 1)}")
                    ok = False
                elif v.verdict_kind == "skipped":
                    reasons.append(f"producer_skipped:{prod}:skipped={max(v.assertions_skipped, 1)}")
                    ok = False
                elif v.verdict_kind == "unsupported":
                    reasons.append(f"producer_unsupported:{prod}")
                    unsupported_cnt += 1
                    ok = False
                elif v.verdict_kind in ("pass", "pass_with_accepted_divergence"):
                    if v.assertions_total == 0 or v.assertions_passed == 0:
                        reasons.append(f"zero_run_verdict:{prod}")
                        ok = False
                    if v.assertions_failed > 0:
                        reasons.append(f"producer_failed:{prod}:failed={v.assertions_failed}")
                        ok = False
                    if v.assertions_skipped > 0:
                        reasons.append(f"producer_skipped:{prod}:skipped={v.assertions_skipped}")
                        ok = False
                    if v.assertions_unsupported > 0:
                        reasons.append(f"producer_unsupported:{prod}")
                        ok = False
                else:
                    reasons.append(f"unknown_verdict_kind:{prod}:{v.verdict_kind}")
                    ok = False

                had_reg_div = False
                for div in sorted(v.observed_divergences):
                    if div in spec.accepted_divergences:
                        had_reg_div = True
                    else:
                        reasons.append(f"unregistered_divergence:{prod}:{div}")
                        ok = False

                if ok:
                    if had_reg_div or v.verdict_kind == "pass_with_accepted_divergence":
                        passed_div += 1
                    else:
                        passed_clean += 1

            passed_total = passed_clean + passed_div
            if passed_total == req_cnt:
                status = "accepted_divergence" if passed_div > 0 else "present"
            elif passed_total > 0:
                reasons.append(f"partial_coverage:{passed_total}/{req_cnt}")
                status = "partial"
            elif is_planned_or_unsupported(spec.target_base) or unsupported_cnt == req_cnt:
                status = "unsupported"
            else:
                status = "missing"

        artifacts.sort(key=lambda a: (a["producer_id"], a["artifact_path"], a["artifact_sha256"]))
        blocking = claimed and status not in ADMISSIBLE_STATUSES
        prior_status = prior_map[spec.id]["status"] if spec.id in prior_map else None

        if not claimed:
            transition = "not_claimed"
        elif prior_status is not None:
            if STATUS_ORDER[status] > STATUS_ORDER[prior_status]:
                transition = "promoted"
            elif STATUS_ORDER[status] < STATUS_ORDER[prior_status] or (
                prior_status in ADMISSIBLE_STATUSES and status not in ADMISSIBLE_STATUSES
            ):
                transition = "demoted"
            else:
                transition = "maintained"
        else:
            transition = "promoted" if status in ADMISSIBLE_STATUSES else "demoted"

        oracle_pin = ",".join(sorted(oracles)) if oracles else default_oracle
        client_ver = ",".join(sorted(clients)) if clients else default_client
        last_verified = expected_revision if status in ADMISSIBLE_STATUSES else "unverified"
        applicability = (
            f"applicability:profile={selected_profile}:"
            f"revision={sanitize_token(expected_revision)}:"
            f"toolchain={sanitize_token(expected_toolchain)}"
        )
        non_claims = (
            f"non-claim:bounded-to-admitted-corpus-and-oracle={sanitize_token(oracle_pin)}:"
            "no-unmeasured-client-or-profile-claim"
        )

        row_obj = {
            "id": spec.id,
            "section": spec.section,
            "surface": spec.surface,
            "target_status": spec.target_status_raw,
            "target_base": spec.target_base,
            "cohort": spec.cohort,
            "status": status,
            "prior_status": prior_status,
            "claim_transition": transition,
            "claimed_by_selected_profile": claimed,
            "blocking_release": blocking,
            "oracle_pin": oracle_pin,
            "client_version": client_ver,
            "toolchain": expected_toolchain,
            "profile": selected_profile,
            "last_verified_revision": last_verified,
            "verdict_artifacts": artifacts,
            "demotion_reasons": reasons,
            "applicability": applicability,
            "non_claims": non_claims,
        }
        generated_rows.append(row_obj)

        if not claimed:
            non_claimed_visible.append(f"{spec.id}:{status}")
        elif blocking:
            blocking_rows.append({"id": spec.id, "status": status, "reasons": reasons})
        else:
            claim_records.append(
                {
                    "claim_id": f"COMPAT-{spec.id}",
                    "claim_class": "CLAIM-006",
                    "evidence_class": "CLAIM-003",
                    "claim_scope": f"{selected_profile}:{spec.id}",
                    "status": status,
                    "revision": expected_revision,
                    "toolchain": expected_toolchain,
                    "applicability": applicability,
                    "non_claims": non_claims,
                    "artifacts": artifacts,
                    "fallback": "demote-to-missing-and-block-release",
                }
            )

    gen_pre = bytearray(b"frankengit/compat-ledger-generated/v1\0")
    gen_pre.extend(
        f"{expected_revision}\t{expected_toolchain}\t{selected_profile}\n".encode("utf-8")
    )
    for row in generated_rows:
        arts_str = "".join(
            f"{a['producer_id']}:{a['artifact_sha256']};" for a in row["verdict_artifacts"]
        )
        gen_pre.extend(
            f"{row['id']}\t{row['status']}\t{row['claim_transition']}\t"
            f"{row['last_verified_revision']}\t{arts_str}\n".encode("utf-8")
        )
    generated_digest = sha256_bytes(bytes(gen_pre))

    counts: dict[str, int] = {}
    for row in generated_rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1

    release_gate = "pass" if not blocking_rows else "incomplete"
    return {
        "schema": "frankengit.compat-ledger.v1",
        "revision": expected_revision,
        "toolchain": expected_toolchain,
        "release_profile": selected_profile,
        "matrix_sha256": matrix_sha256,
        "target_row_set_digest": target_digest,
        "generated_row_set_digest": generated_digest,
        "release_gate": release_gate,
        "row_count": len(generated_rows),
        "counts": dict(sorted(counts.items())),
        "blocking_count": len(blocking_rows),
        "blocking_rows": blocking_rows,
        "fg055_claim_records": claim_records,
        "non_claimed_visible_rows": non_claimed_visible,
        "rows": generated_rows,
    }


def verify_checked_in_projection(
    generated_ledger: dict[str, Any],
    claimed_rows: list[dict[str, Any]],
) -> None:
    """Refuses missing/duplicate/orphan rows, optimistic hand edits, stale revisions,
    and improperly promoted planned rows."""
    by_id = {row["id"]: row for row in generated_ledger["rows"]}
    seen: set[str] = set()
    for snap in claimed_rows:
        rid = str(snap.get("id") or "")
        if rid in seen:
            raise StructuralDefect("duplicate_projection_row", f"duplicate row `{rid}`")
        seen.add(rid)
        if rid not in by_id:
            raise StructuralDefect("orphan_projection_row", f"orphan row `{rid}`")
        comp = by_id[rid]
        claimed_status = str(snap.get("status") or "")
        if claimed_status not in STATUS_ORDER:
            raise StructuralDefect("unknown_status", f"unknown status `{claimed_status}` on `{rid}`")
        if (
            is_planned_or_unsupported(comp["target_base"])
            and claimed_status in ADMISSIBLE_STATUSES
            and comp["status"] not in ADMISSIBLE_STATUSES
        ):
            raise StructuralDefect(
                "planned_row_promoted",
                f"planned/non-v1 row `{rid}` (`{comp['target_status']}`) improperly promoted to `{claimed_status}`",
            )
        if STATUS_ORDER[claimed_status] > STATUS_ORDER[comp["status"]]:
            raise StructuralDefect(
                "hand_edited_optimistic_status",
                f"`{rid}` claims `{claimed_status}` > computed `{comp['status']}`",
            )
        if claimed_status in ADMISSIBLE_STATUSES and snap.get("revision") != generated_ledger["revision"]:
            raise StructuralDefect(
                "stale_projection_revision",
                f"`{rid}` revision `{snap.get('revision')}` != `{generated_ledger['revision']}`",
            )
        if (
            claimed_status in ADMISSIBLE_STATUSES
            and snap.get("profile") != generated_ledger["release_profile"]
        ):
            raise StructuralDefect(
                "wrong_projection_profile",
                f"`{rid}` profile `{snap.get('profile')}` != `{generated_ledger['release_profile']}`",
            )
    missing = sorted(set(by_id.keys()) - seen)
    if missing:
        raise StructuralDefect(
            "missing_projection_row",
            f"checked-in projection missing {len(missing)} row(s), first: {missing[0]}",
        )


def resolve_git_bin(oracle_root: pathlib.Path | None) -> tuple[pathlib.Path, dict[str, str]]:
    env = dict(os.environ)
    if oracle_root is not None:
        pinned = oracle_root / "installs" / "git-2.54.0" / "bin" / "git"
        if pinned.is_file() and os.access(pinned, os.X_OK):
            return pinned, env
    return pathlib.Path("git"), env


def read_toolchain(repo_root: pathlib.Path) -> str:
    tc_path = repo_root / "rust-toolchain.toml"
    if tc_path.is_file():
        m = re.search(r'channel\s*=\s*"([^"]+)"', tc_path.read_text(encoding="utf-8"))
        if m:
            return m.group(1)
    return "nightly-2026-08-31"


def read_head_sha(repo_root: pathlib.Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def run_live_suite_to_ndjson(
    repo_root: pathlib.Path,
    suite_rel: str,
    fg_bin: pathlib.Path,
    artifact_dir: pathlib.Path,
    env_base: dict[str, str],
    oracle_root: pathlib.Path | None = None,
) -> tuple[int, pathlib.Path, str]:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in env_base.items() if not k.startswith("FGE_")}
    env["FG_BIN"] = str(fg_bin)
    env["FGE_RUN_DIR"] = str(artifact_dir)
    # This campaign evaluates only single-node. Preserve the separate Cargo profile.
    env["FGE_RELEASE_PROFILE"] = "single-node"
    env["FGE_QUIET"] = "1"
    if oracle_root is not None:
        env["FGIT_ORACLE_ROOT"] = str(oracle_root)
    proc = subprocess.run(
        ["bash", str(repo_root / suite_rel)],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    stderr_path = artifact_dir / "stderr.log"
    stderr_path.write_text(proc.stderr, encoding="utf-8")
    ndjson_path = artifact_dir / "e2e.ndjson"
    return proc.returncode, ndjson_path, proc.stderr


def run_live_campaign(
    repo_root: pathlib.Path,
    fg_bin: pathlib.Path,
    workdir: pathlib.Path,
    oracle_root: pathlib.Path | None,
) -> dict[str, Any]:
    """Runs the real FG-090 live acceptance campaign (zero Cargo invocations)."""
    workdir.mkdir(parents=True, exist_ok=True)
    parity = verify_three_way_rust_parity(repo_root)
    revision = read_head_sha(repo_root)
    toolchain = read_toolchain(repo_root)
    git_bin, env_base = resolve_git_bin(oracle_root)
    git_ver = subprocess.run(
        [str(git_bin), "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    fg_sha = sha256_file(fg_bin)

    md_text = (repo_root / "docs/GIT_COMPATIBILITY_MATRIX.md").read_text(encoding="utf-8")
    tsv_text = (repo_root / "registries/compatibility_ledger.tsv").read_text(encoding="utf-8")
    target_rows, target_digest = parse_and_verify_target_matrix(tsv_text, md_text, repo_root=repo_root)

    # 1. Execute real production `e2e-binary` differential suites against the live `fg` binary
    #    to generate authentic `e2e.ndjson` verdict artifacts on disk.
    live_suites = [
        "scripts/e2e/suites/node/first_clone.sh",
        "scripts/e2e/suites/node/first_push.sh",
        "scripts/e2e/suites/node/sha256_repo_roundtrip.sh",
        "scripts/e2e/suites/node/tag_lifecycle.sh",
        "scripts/e2e/suites/transport/smart_http_smoke.sh",
    ]
    producer_runs: list[dict[str, Any]] = []
    live_verdicts: list[ProducerVerdict] = []
    for suite_rel in live_suites:
        slug = suite_rel.replace("/", "_").replace(".sh", "")
        art_dir = workdir / "producers" / slug
        rc, ndjson_path, stderr_txt = run_live_suite_to_ndjson(
            repo_root, suite_rel, fg_bin, art_dir, env_base, oracle_root=oracle_root
        )
        if rc != 0 or not ndjson_path.is_file():
            raise RuntimeError(
                f"live producer suite {suite_rel} failed (exit={rc}): {stderr_txt[:400]}"
            )
        parsed = parse_e2e_ndjson_artifact(
            ndjson_path, target_rows, profile="single-node", default_oracle=git_ver
        )
        live_verdicts.extend(parsed)
        producer_runs.append(
            {
                "suite": suite_rel,
                "exit_code": rc,
                "ndjson_path": str(ndjson_path),
                "ndjson_sha256": sha256_file(ndjson_path),
                "verdicts_bound": len(parsed),
            }
        )

    # 2. Run the production generator on those partial real artifacts:
    #    - Bound multi-producer rows like GCM-008/GCM-009/GCM-026/GCM-001 become `partial`
    #      (never invented `present` when sibling suites did not run).
    #    - No-corpus required row GCM-035 (`Archive generation`) is `missing` and blocking.
    #    - Planned (`GCM-018`) & explicitly-out-of-scope (`GCM-007`) are visible as `unsupported`
    #      and NOT blocking!
    partial_ledger = generate_ledger(
        target_rows,
        target_digest,
        expected_revision=revision,
        expected_toolchain=toolchain,
        selected_profile="single-node",
        matrix_sha256=parity["matrix_sha256"],
        verdicts=live_verdicts,
        default_oracle=git_ver,
        default_client=git_ver,
    )
    partial_ledger_path = workdir / "live_partial_ledger.json"
    partial_ledger_path.write_text(json.dumps(partial_ledger, indent=2, sort_keys=True), encoding="utf-8")

    rows_by_id = {r["id"]: r for r in partial_ledger["rows"]}
    partial_checks = {
        "row_count_57": partial_ledger["row_count"] == 57,
        "partial_exit_is_incomplete": partial_ledger["release_gate"] == "incomplete",
        "gcm_008_partial_not_invented": rows_by_id["GCM-008"]["status"] == "partial",
        "gcm_009_partial_not_invented": rows_by_id["GCM-009"]["status"] == "partial",
        "gcm_026_partial_not_invented": rows_by_id["GCM-026"]["status"] == "partial",
        "gcm_035_no_corpus_is_missing_and_blocking": (
            rows_by_id["GCM-035"]["status"] == "missing"
            and rows_by_id["GCM-035"]["blocking_release"] is True
        ),
        "gcm_007_out_of_scope_visible_nonblocking": (
            rows_by_id["GCM-007"]["status"] == "unsupported"
            and rows_by_id["GCM-007"]["blocking_release"] is False
        ),
        "gcm_018_planned_visible_nonblocking": (
            rows_by_id["GCM-018"]["status"] == "unsupported"
            and rows_by_id["GCM-018"]["blocking_release"] is False
        ),
        "gcm_043_lfs_not_claimed_by_single_node": (
            rows_by_id["GCM-043"]["claimed_by_selected_profile"] is False
            and rows_by_id["GCM-043"]["blocking_release"] is False
        ),
    }

    # 3. Fixture roundtrip consuming the ACTUAL live `tag_lifecycle.sh` + `sha256_repo_roundtrip.sh`
    #    artifacts in a scoped 4-row matrix (2 required-v1 rows + 1 planned + 1 out-of-scope):
    #    (a) Clean live run promotes both required rows to `present` and emits FG-055 claims (exit 0)
    #        while planned/out-of-scope rows stay visible as `unsupported` without false V1 failure.
    #    (b) Seeded live behavior regression (running `tag_lifecycle.sh` against a sabotaged fake
    #        fg wrapper that refuses tag creation -> genuine failing `e2e.ndjson` on disk!)
    #        demotes `GCM-001` from `present` -> `missing` (`claim_transition == "demoted"`)
    #        and blocks its release claim (`release_gate == "incomplete"`).
    scoped_md = (
        "## Git transport, object, and repository semantics\n\n"
        "| Surface | V1 target | Required semantics / oracle |\n"
        "|---|---:|---|\n"
        "| Annotated and lightweight tags | required-v1 | tags |\n"
        "| SHA-256 repositories | required-v1 | sha256 |\n"
        "| Signed push certificates | planned | planned |\n"
        "| “Protocol v2 push” | explicitly-out-of-scope | out |\n"
    )
    scoped_tsv = (
        "# franken-registry-v1\n"
        "id\tsection\tsurface\ttarget_status\tcohort\trelease_profiles\tproducer_suites\ttier_a_binding\taccepted_divergences\towning_bead\tstatus\n"
        "GCM-001\tgit_semantics\tAnnotated and lightweight tags\trequired-v1\ttags\tsingle-node,v1-full\tscripts/e2e/suites/node/tag_lifecycle.sh\te2e_ndjson\tnone\tfg097\tactive\n"
        "GCM-002\tgit_semantics\tSHA-256 repositories\trequired-v1\tobject\tsingle-node,v1-full\tscripts/e2e/suites/node/sha256_repo_roundtrip.sh\te2e_ndjson\tnone\tfg090\tactive\n"
        "GCM-003\tgit_semantics\tSigned push certificates\tplanned\tplanned_other\tnone\tnone\tnone\tnone\tfg098\tactive\n"
        "GCM-004\tgit_semantics\t“Protocol v2 push”\texplicitly-out-of-scope\tout_of_scope\tnone\tnone\tnone\tnone\tfg090\tactive\n"
    )
    scoped_rows, scoped_digest = parse_and_verify_target_matrix(scoped_tsv, scoped_md, repo_root=repo_root)
    tag_ndjson = workdir / "producers" / "scripts_e2e_suites_node_tag_lifecycle" / "e2e.ndjson"
    sha256_ndjson = workdir / "producers" / "scripts_e2e_suites_node_sha256_repo_roundtrip" / "e2e.ndjson"

    clean_scoped_verdicts = parse_e2e_ndjson_artifact(
        tag_ndjson, scoped_rows, profile="single-node", default_oracle=git_ver
    ) + parse_e2e_ndjson_artifact(
        sha256_ndjson, scoped_rows, profile="single-node", default_oracle=git_ver
    )
    clean_scoped_ledger = generate_ledger(
        scoped_rows,
        scoped_digest,
        expected_revision=revision,
        expected_toolchain=toolchain,
        selected_profile="single-node",
        matrix_sha256=sha256_bytes(scoped_md.encode("utf-8")),
        verdicts=clean_scoped_verdicts,
        default_oracle=git_ver,
        default_client=git_ver,
    )
    (workdir / "scoped_clean_ledger.json").write_text(
        json.dumps(clean_scoped_ledger, indent=2, sort_keys=True), encoding="utf-8"
    )

    # Create a seeded-regression fg wrapper that deliberately breaks `import` (so tag_lifecycle.sh
    # genuinely fails its tag import/advertisement differential checks) while delegating `init`
    # to real `fg`, then run the real `tag_lifecycle.sh` suite!
    sabotaged_fg = workdir / "fg_seeded_tag_regression.sh"
    sabotaged_fg.write_text(
        f"#!/usr/bin/env bash\n"
        f"if [ \"${{1:-}}\" = \"import\" ]; then\n"
        f"  echo 'seeded behavior regression: tag import refused' >&2\n"
        f"  exit 42\n"
        f"fi\n"
        f"exec {str(fg_bin)!r} \"$@\"\n",
        encoding="utf-8",
    )
    sabotaged_fg.chmod(0o755)
    reg_art_dir = workdir / "producers" / "seeded_tag_regression"
    reg_rc, reg_ndjson, _ = run_live_suite_to_ndjson(
        repo_root,
        "scripts/e2e/suites/node/tag_lifecycle.sh",
        sabotaged_fg,
        reg_art_dir,
        env_base,
        oracle_root=oracle_root,
    )
    reg_verdicts = parse_e2e_ndjson_artifact(
        reg_ndjson, scoped_rows, profile="single-node", default_oracle=git_ver
    ) + parse_e2e_ndjson_artifact(
        sha256_ndjson, scoped_rows, profile="single-node", default_oracle=git_ver
    )
    prior_snap = [
        {
            "id": r["id"],
            "status": r["status"],
            "revision": revision,
            "profile": "single-node",
        }
        for r in clean_scoped_ledger["rows"]
    ]
    regressed_ledger = generate_ledger(
        scoped_rows,
        scoped_digest,
        expected_revision=revision,
        expected_toolchain=toolchain,
        selected_profile="single-node",
        matrix_sha256=sha256_bytes(scoped_md.encode("utf-8")),
        verdicts=reg_verdicts,
        prior_snapshot=prior_snap,
        default_oracle=git_ver,
        default_client=git_ver,
    )
    (workdir / "scoped_regressed_ledger.json").write_text(
        json.dumps(regressed_ledger, indent=2, sort_keys=True), encoding="utf-8"
    )
    reg_by_id = {r["id"]: r for r in regressed_ledger["rows"]}

    # 4. Planted structural & lattice negative controls.
    negatives: dict[str, dict[str, Any]] = {}

    # (a) Planted zero-run verdict -> marked missing & blocks release.
    zero_v = ProducerVerdict(
        row_id="GCM-001",
        producer_id="scripts/e2e/suites/node/tag_lifecycle.sh",
        verdict_kind="pass",
        revision=revision,
        toolchain=toolchain,
        profile="single-node",
        oracle_pin=git_ver,
        client_version=git_ver,
        artifact_path=str(tag_ndjson),
        artifact_sha256=sha256_file(tag_ndjson),
        assertions_total=0,
        assertions_passed=0,
        assertions_failed=0,
        assertions_skipped=0,
        assertions_unsupported=0,
        bead_closed_hint=True,
    )
    zero_ledger = generate_ledger(
        scoped_rows,
        scoped_digest,
        expected_revision=revision,
        expected_toolchain=toolchain,
        selected_profile="single-node",
        matrix_sha256=sha256_bytes(scoped_md.encode("utf-8")),
        verdicts=[zero_v],
        default_oracle=git_ver,
        default_client=git_ver,
    )
    negatives["zero_run_verdict"] = {
        "caught": (
            zero_ledger["rows"][0]["status"] == "missing"
            and zero_ledger["release_gate"] == "incomplete"
        ),
        "status": zero_ledger["rows"][0]["status"],
        "reasons": zero_ledger["rows"][0]["demotion_reasons"],
    }

    # (b) Planted missing row (drop GCM-004 from scoped TSV) -> StructuralDefect.
    missing_row_tsv = "\n".join(
        line for line in scoped_tsv.splitlines() if not line.startswith("GCM-004\t")
    )
    try:
        parse_and_verify_target_matrix(missing_row_tsv, scoped_md, repo_root=repo_root)
        negatives["missing_target_row"] = {"caught": False, "code": "none"}
    except StructuralDefect as exc:
        negatives["missing_target_row"] = {"caught": exc.code == "missing_target_rows", "code": exc.code}

    # (c) Planted planned row incorrectly promoted -> StructuralDefect.
    promoted_planned = [dict(row) for row in prior_snap]
    for item in promoted_planned:
        if item["id"] == "GCM-003":
            item["status"] = "present"
    try:
        verify_checked_in_projection(clean_scoped_ledger, promoted_planned)
        negatives["planned_row_promoted"] = {"caught": False, "code": "none"}
    except StructuralDefect as exc:
        negatives["planned_row_promoted"] = {
            "caught": exc.code == "planned_row_promoted",
            "code": exc.code,
        }

    # (d) Planted hand-edited optimistic status (claiming GCM-001 present after regression) -> StructuralDefect.
    try:
        verify_checked_in_projection(regressed_ledger, prior_snap)
        negatives["hand_edited_optimistic"] = {"caught": False, "code": "none"}
    except StructuralDefect as exc:
        negatives["hand_edited_optimistic"] = {
            "caught": exc.code == "hand_edited_optimistic_status",
            "code": exc.code,
        }

    # (e) Planted stale revision verdict -> demoted & blocks release.
    stale_v = ProducerVerdict(
        row_id="GCM-001",
        producer_id="scripts/e2e/suites/node/tag_lifecycle.sh",
        verdict_kind="pass",
        revision="0000000000000000000000000000000000000000",
        toolchain=toolchain,
        profile="single-node",
        oracle_pin=git_ver,
        client_version=git_ver,
        artifact_path=str(tag_ndjson),
        artifact_sha256=sha256_file(tag_ndjson),
        assertions_total=5,
        assertions_passed=5,
        assertions_failed=0,
        assertions_skipped=0,
        assertions_unsupported=0,
    )
    stale_ledger = generate_ledger(
        scoped_rows,
        scoped_digest,
        expected_revision=revision,
        expected_toolchain=toolchain,
        selected_profile="single-node",
        matrix_sha256=sha256_bytes(scoped_md.encode("utf-8")),
        verdicts=[stale_v],
        prior_snapshot=prior_snap,
        default_oracle=git_ver,
        default_client=git_ver,
    )
    negatives["stale_revision_demotes"] = {
        "caught": (
            stale_ledger["rows"][0]["status"] == "missing"
            and stale_ledger["rows"][0]["claim_transition"] == "demoted"
            and stale_ledger["release_gate"] == "incomplete"
        ),
        "status": stale_ledger["rows"][0]["status"],
        "transition": stale_ledger["rows"][0]["claim_transition"],
    }

    scoped_checks = {
        "clean_release_gate_pass": clean_scoped_ledger["release_gate"] == "pass",
        "clean_fg055_claims_2": len(clean_scoped_ledger["fg055_claim_records"]) == 2,
        "clean_non_claimed_visible_2": len(clean_scoped_ledger["non_claimed_visible_rows"]) == 2,
        "seeded_regression_suite_failed_nonzero": reg_rc != 0,
        "seeded_regression_demoted_gcm_001": (
            reg_by_id["GCM-001"]["status"] == "missing"
            and reg_by_id["GCM-001"]["claim_transition"] == "demoted"
            and reg_by_id["GCM-001"]["blocking_release"] is True
        ),
        "seeded_regression_blocked_release_gate": regressed_ledger["release_gate"] == "incomplete",
        "unregressed_gcm_002_remained_present": reg_by_id["GCM-002"]["status"] == "present",
    }

    report = {
        "schema": "frankengit.fg090-live-report.v1",
        "revision": revision,
        "toolchain": toolchain,
        "release_profile": "single-node",
        "fg_sha256": fg_sha,
        "git_version": git_ver,
        "parity": parity,
        "producer_runs": producer_runs,
        "partial_ledger_digest": partial_ledger["generated_row_set_digest"],
        "partial_counts": partial_ledger["counts"],
        "partial_checks": partial_checks,
        "scoped_clean_digest": clean_scoped_ledger["generated_row_set_digest"],
        "scoped_regressed_digest": regressed_ledger["generated_row_set_digest"],
        "scoped_checks": scoped_checks,
        "negatives": negatives,
        "all_passed": (
            all(partial_checks.values())
            and all(scoped_checks.values())
            and all(v["caught"] for v in negatives.values())
        ),
    }
    (workdir / "fg090_live_report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
    )
    return report


def cmd_generate(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    md_text = (repo_root / "docs/GIT_COMPATIBILITY_MATRIX.md").read_text(encoding="utf-8")
    tsv_text = (repo_root / "registries/compatibility_ledger.tsv").read_text(encoding="utf-8")
    try:
        rows, target_digest = parse_and_verify_target_matrix(tsv_text, md_text, repo_root=repo_root)
        revision = args.revision or read_head_sha(repo_root)
        toolchain = args.toolchain or read_toolchain(repo_root)
        verdicts: list[ProducerVerdict] = []
        for ndjson_str in args.ndjson or []:
            verdicts.extend(
                parse_e2e_ndjson_artifact(pathlib.Path(ndjson_str), rows, profile=args.profile)
            )
        for receipt_str in args.tier_a_receipt or []:
            verdicts.extend(
                parse_tier_a_receipt_artifact(
                    pathlib.Path(receipt_str), rows, toolchain=toolchain, profile=args.profile
                )
            )
        prior_snap = None
        if args.prior_ledger:
            prior_doc = json.loads(pathlib.Path(args.prior_ledger).read_text(encoding="utf-8"))
            prior_snap = [
                {
                    "id": r["id"],
                    "status": r["status"],
                    "revision": r.get("last_verified_revision", prior_doc.get("revision", "")),
                    "profile": r.get("profile", prior_doc.get("release_profile", args.profile)),
                }
                for r in prior_doc.get("rows", [])
            ]
        ledger = generate_ledger(
            rows,
            target_digest,
            expected_revision=revision,
            expected_toolchain=toolchain,
            selected_profile=args.profile,
            matrix_sha256=sha256_bytes(md_text.encode("utf-8")),
            verdicts=verdicts,
            prior_snapshot=prior_snap,
        )
        if args.check_projection:
            proj_doc = json.loads(pathlib.Path(args.check_projection).read_text(encoding="utf-8"))
            verify_checked_in_projection(ledger, proj_doc.get("rows", []))
    except StructuralDefect as exc:
        err = {"status": "fail", "code": exc.code, "detail": exc.message}
        sys.stderr.write(json.dumps(err) + "\n")
        return EXIT_FAIL

    rendered = json.dumps(ledger, indent=2, sort_keys=True) + "\n"
    if args.out:
        pathlib.Path(args.out).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return EXIT_OK if ledger["release_gate"] == "pass" else EXIT_INCOMPLETE


def cmd_live_campaign(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    fg_bin = pathlib.Path(args.fg_bin).resolve()
    workdir = (
        pathlib.Path(args.workdir).resolve()
        if args.workdir
        else pathlib.Path(tempfile.mkdtemp(prefix="fg090-live-"))
    )
    oracle_root = pathlib.Path(args.oracle_root).resolve() if args.oracle_root else None
    try:
        report = run_live_campaign(repo_root, fg_bin, workdir, oracle_root)
    except StructuralDefect as exc:
        sys.stderr.write(json.dumps({"status": "fail", "code": exc.code, "detail": exc.message}) + "\n")
        return EXIT_FAIL
    if args.report_out:
        pathlib.Path(args.report_out).write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    else:
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return EXIT_OK if report["all_passed"] else EXIT_FAIL


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FG-090 compatibility ledger generator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", help="Generate compatibility ledger from verdict artifacts")
    p_gen.add_argument("--repo-root", default=".")
    p_gen.add_argument("--profile", default="single-node", choices=sorted(KNOWN_PROFILES))
    p_gen.add_argument("--revision", default=None)
    p_gen.add_argument("--toolchain", default=None)
    p_gen.add_argument("--ndjson", action="append", default=[])
    p_gen.add_argument("--tier-a-receipt", action="append", default=[])
    p_gen.add_argument("--prior-ledger", default=None)
    p_gen.add_argument("--check-projection", default=None)
    p_gen.add_argument("--out", default=None)

    p_live = sub.add_parser("live-campaign", help="Run live FG-090 differential & regression campaign")
    p_live.add_argument("--repo-root", default=".")
    p_live.add_argument("--fg-bin", required=True)
    p_live.add_argument("--workdir", default=None)
    p_live.add_argument("--oracle-root", default=None)
    p_live.add_argument("--report-out", default=None)

    args = parser.parse_args(argv)
    if args.cmd == "generate":
        return cmd_generate(args)
    return cmd_live_campaign(args)


if __name__ == "__main__":
    raise SystemExit(main())
