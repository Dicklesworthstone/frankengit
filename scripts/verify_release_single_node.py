#!/usr/bin/env python3
"""Single-node release profile lane and FG-091 owner-graph checker (frankengit-epic-zy8q.56, frankengit-d8bn).

Validates:
  1. `registries/release_profiles.tsv` (exact schema, dispositions, non-claims).
  2. `scripts/e2e/manifests/<profile>.tsv` (exact schema, derived suite IDs, no duplicates,
     closed gate/target/proof-class/terminal vocabularies, attainable required terminals).
  3. Read-only bead-graph set equality between FG-091 (`frankengit-fg091-release-gate-vem2`)
     blocking dependencies, `registries/release_profiles.tsv`, and the manifest's required
     owner set — catching detached, substituted, tombstoned, duplicate, and unexpected owners
     each with its own typed refusal cause.
  4. Independently reviewed suite bindings (`scripts/e2e/manifests/<profile>.bindings.tsv`)
     reconciling every required suite's exact `(suite_id, owning_bead, gate, targets, proof_class)`
     tuple, allowed execution method (`FGE_KINDS`), static & runtime `fge_context bead`
     attribution (requiring explicit reviewed `attribution_reason` and `consumer` for every
     shared attribution), and target applicability / host-target compatibility.
  5. Executes prerequisite lanes (license gate, docs, constitution) and
     `scripts/e2e/run_all.sh --profile <profile>`, exiting 3 with every open kept owner
     listed only after successful suite checks, and exiting 0 only when every kept owner
     is closed and every required suite passes with verified per-suite evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from single_node_campaign import (
    CampaignError,
    CancelController,
    MAX_LOG,
    _summarize_partial_scripts,
    execute,
)

FG091_BEAD_ID = "frankengit-fg091-release-gate-vem2"
DEFAULT_PROFILE = "single-node"
REGISTRY_HEADER = "# franken-registry-v1"
RELEASE_PROFILES_COLUMNS = ["profile", "owner_bead", "disposition", "non_claim"]
VALID_DISPOSITIONS = frozenset({"kept", "excluded"})
VALID_CLASSIFICATIONS = frozenset({"required", "optional"})

VALID_REQUIRED_GATES = frozenset({"g0", "g1", "g2", "g3", "g4", "g5", "g6"})
VALID_OPTIONAL_GATES = VALID_REQUIRED_GATES | frozenset({"single-node"})
VALID_OS_TARGETS = frozenset({"linux", "macos", "windows"})
VALID_TARGET_CLASSES = VALID_OS_TARGETS | frozenset({"any"})
VALID_REQUIRED_PROOF_CLASSES = frozenset({"mechanism", "differential", "fault", "security"})
VALID_PROOF_CLASSES = VALID_REQUIRED_PROOF_CLASSES | frozenset({"benchmark"})
VALID_TERMINALS = frozenset({"pass", "fail", "skip", "unsupported"})

VALID_EVIDENCE_KINDS = frozenset({
    "e2e-binary",
    "real-browser",
    "pinned-oracle",
    "cargo-test-wrapper",
    "js-unit",
    "static-check",
    "benchmark",
})
ALLOWED_EVIDENCE_KINDS_BY_PROOF: dict[str, frozenset[str]] = {
    "mechanism": frozenset({
        "e2e-binary",
        "real-browser",
        "pinned-oracle",
        "cargo-test-wrapper",
        "js-unit",
        "static-check",
    }),
    "differential": frozenset({
        "pinned-oracle",
        "e2e-binary",
        "cargo-test-wrapper",
    }),
    "fault": frozenset({
        "e2e-binary",
        "cargo-test-wrapper",
        "pinned-oracle",
    }),
    "security": frozenset({
        "e2e-binary",
        "real-browser",
        "pinned-oracle",
        "cargo-test-wrapper",
        "js-unit",
    }),
    "benchmark": frozenset({"benchmark"}),
}

BINDINGS_HEADER = "# franken-suite-bindings-v1"
BINDINGS_COLUMNS = [
    "suite_id",
    "owning_bead",
    "gate",
    "targets",
    "proof_class",
    "expected_evidence_kind",
    "script_bead",
    "attribution_kind",
    "attribution_reason",
    "consumer",
]
VALID_ATTRIBUTION_KINDS = frozenset({"direct", "direct_script_unannotated", "shared"})
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_GRAPH_DEPTH = 128
MAX_ANOMALIES = 512

_TRIPLE_RE = re.compile(r"^[a-zA-Z0-9_]+(-[a-zA-Z0-9_]+){2,3}$")
VALID_TARGET_ARCHS = frozenset({
    "x86_64",
    "aarch64",
    "i686",
    "arm",
    "armv7",
    "riscv64gc",
    "powerpc64le",
    "s390x",
})
VALID_LINUX_ABIS = frozenset({
    "gnu",
    "musl",
    "gnueabi",
    "gnueabihf",
    "musleabi",
    "musleabihf",
    "android",
    "androideabi",
})
VALID_WINDOWS_ABIS = frozenset({"msvc", "gnu", "gnullvm"})
_HEREDOC_AFTER_OP_RE = re.compile(r"^(-?)\s*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*))")
_FGE_INIT_RE = re.compile(r"^\s*fge_init\b")
_FGE_KIND_LINE_RE = re.compile(r"^\s*fge_kind\s+(.+?)\s*(?:#.*)?$")
_FGE_KIND_LITERAL_RE = re.compile(r"^(['\"]?)([a-z0-9-]+)\1$")
_FGE_BEAD_LINE_RE = re.compile(r"^\s*fge_context\s+bead\s+(.+?)\s*(?:#.*)?$")
_FGE_BEAD_LITERAL_RE = re.compile(r"^(['\"]?)([^\s'\"$]+)\1$")
_VAR_SCALAR_ASSIGN_RE = re.compile(
    r"^(?:(?:readonly|local|export|declare(?:\s+-[a-zA-Z]+)*)\s+)*([A-Za-z_][A-Za-z0-9_]*)=(.*)$"
)
_VAR_ARRAY_ASSIGN_RE = re.compile(
    r"^(?:(?:readonly|local|export|declare(?:\s+-[a-zA-Z]+)*)\s+)*([A-Za-z_][A-Za-z0-9_]*)=\((.*)\)\s*$"
)
_RUST_TEST_FN_PATTERN_RE = re.compile(
    r"\bfn\s+[a-z_][a-z0-9_]*\b|^[a-z][a-z0-9]*(?:_[a-z0-9]+){2,}$"
)
_META_ONLY_FLAGS = frozenset({"--version", "-V", "--help", "-h", "version", "help"})
_SHELL_CONTROL_PREFIXES = frozenset({"if", "then", "elif", "else", "do", "!", "time", "exec", "command", "builtin"})
_GREP_COMMANDS = frozenset({"grep", "egrep", "fgrep", "rg"})
_INTERPRETER_COMMANDS = frozenset({"python3", "python", "node", "bun", "deno"})
_WRAPPER_ARG_COUNTS = {
    "fge_run": 1,
    "fge_run_ok": 1,
    "fge_capture": 1,
    "fge_run_timeout": 2,
    "fge_assert_cmd": 2,
}
_BINARY_VAR_NAMES = frozenset({
    "FG_BIN",
    "fg_bin",
    "fg",
    "FG",
    "FG_MCP_BIN",
    "fg_mcp_bin",
    "FG_AUTHORITYD_BIN",
    "FG_REGISTRY_CHECK_BIN",
    "ORACLE",
    "oracle",
    "BINARY",
    "BIN",
})


class ProfileValidationError(Exception):
    """Typed failure during manifest, registry, binding, target, or owner-graph validation."""

    def __init__(self, cause: str, message: str) -> None:
        super().__init__(message)
        self.cause = cause
        self.message = message


@dataclass(frozen=True)
class ProfileOwnerRow:
    profile: str
    owner_bead: str
    disposition: str
    non_claim: str


@dataclass(frozen=True)
class ManifestRow:
    suite_id: str
    owning_bead: str
    gate: str
    script_path: str
    targets: str
    classification: str
    proof_class: str
    expected_terminal: str


@dataclass(frozen=True)
class SuiteBindingRow:
    suite_id: str
    owning_bead: str
    gate: str
    targets: str
    target_classes: tuple[str, ...]
    proof_class: str
    expected_evidence_kinds: tuple[str, ...]
    script_bead: str
    attribution_kind: str
    attribution_reason: str
    consumer: str


@dataclass(frozen=True)
class TargetCheckResult:
    declared_target: str
    target_class: str
    host_target: str
    host_target_class: str
    is_triple: bool


@dataclass(frozen=True)
class GraphCheckResult:
    owners_expected: int
    owners_reached: int
    owners_open: list[tuple[str, str]]
    kept_owners: list[str]
    excluded_owners: list[str]
    transitive_scheduling_anomalies: list[dict] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.transitive_scheduling_anomalies is None:
            object.__setattr__(self, "transitive_scheduling_anomalies", [])


def derive_suite_id(script_path: str) -> str:
    """Derive the full-corpus suite ID identically to `ra_script_id` in run_all.sh."""
    rel = script_path
    if rel.startswith("scripts/e2e/"):
        rel = rel[len("scripts/e2e/") :]
    if rel.endswith(".sh"):
        rel = rel[:-3]
    return rel.replace("/", "-")


def sha256_file(path: Path, limit: int = MAX_INPUT_BYTES) -> str:
    hasher = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            total += len(chunk)
            if total > limit:
                raise ProfileValidationError(
                    "input_budget",
                    f"{path}: file exceeds bounded input limit ({limit} bytes)",
                )
            hasher.update(chunk)
    return hasher.hexdigest()


def _read_text_bounded(path: Path, limit: int = MAX_INPUT_BYTES) -> str:
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ProfileValidationError(
            "input_budget",
            f"{path}: file exceeds bounded input limit ({limit} bytes)",
        )
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProfileValidationError(
            "malformed_input",
            f"{path}: invalid UTF-8: {exc}",
        ) from exc


def parse_target_classes(raw: str, *, context: str = "targets") -> tuple[str, ...]:
    """Validate and canonicalize a manifest/binding target-class expression."""
    tokens = [tok.strip() for tok in raw.split(",")]
    if not tokens or any(not tok for tok in tokens):
        raise ProfileValidationError(
            "invalid_target",
            f"{context}: empty target token in {raw!r}",
        )
    seen: set[str] = set()
    for tok in tokens:
        if tok not in VALID_TARGET_CLASSES:
            raise ProfileValidationError(
                "invalid_target",
                f"{context}: unknown target class {tok!r} (allowed: {sorted(VALID_TARGET_CLASSES)})",
            )
        if tok in seen:
            raise ProfileValidationError(
                "invalid_target",
                f"{context}: duplicate target class {tok!r} in {raw!r}",
            )
        seen.add(tok)
    if "any" in seen and len(seen) > 1:
        raise ProfileValidationError(
            "invalid_target",
            f"{context}: wildcard target 'any' cannot be combined with specific OS targets in {raw!r}",
        )
    return ("any",) if seen == {"any"} else tuple(sorted(seen))


def parse_declared_target(raw: str, *, context: str = "declared target") -> tuple[str, str, bool]:
    """Validate a declared target triple or target OS class -> (normalized, target_class, is_triple)."""
    val = raw.strip()
    if not val:
        raise ProfileValidationError("invalid_target", f"{context}: empty target value")
    if val in VALID_OS_TARGETS:
        return val, val, False
    if val == "any":
        raise ProfileValidationError(
            "invalid_target",
            f"{context}: 'any' is a suite wildcard, not a concrete execution target",
        )
    if not _TRIPLE_RE.match(val):
        raise ProfileValidationError(
            "invalid_target",
            f"{context}: invalid target {val!r} (expected linux/macos/windows or a Rust target triple)",
        )
    parts = val.split("-")
    arch = parts[0]
    if arch not in VALID_TARGET_ARCHS:
        raise ProfileValidationError(
            "invalid_target",
            f"{context}: unsupported architecture {arch!r} in triple {val!r}",
        )
    if len(parts) == 3 and parts[1].lower() == "apple" and parts[2].lower() == "darwin":
        return val, "macos", True
    if len(parts) == 4 and parts[2].lower() == "linux" and parts[3].lower() in VALID_LINUX_ABIS:
        return val, "linux", True
    if len(parts) == 4 and parts[2].lower() == "windows" and parts[3].lower() in VALID_WINDOWS_ABIS:
        return val, "windows", True
    raise ProfileValidationError(
        "invalid_target",
        f"{context}: unsupported target OS or ABI in triple {val!r}",
    )


def detect_host_target() -> str:
    """Detect the executing host target triple via `rustc -vV`, falling back to `platform`."""
    try:
        proc = subprocess.run(
            ["rustc", "-vV"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if line.startswith("host: "):
                    host = line[len("host: ") :].strip()
                    if _TRIPLE_RE.match(host):
                        return host
    except (OSError, subprocess.SubprocessError):
        pass
    machine = platform.machine().lower()
    arch = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "arm64": "aarch64",
        "aarch64": "aarch64",
    }.get(machine, machine or "unknown")
    system = platform.system().lower()
    if system == "linux":
        return f"{arch}-unknown-linux-gnu"
    if system == "darwin":
        return f"{arch}-apple-darwin"
    if system == "windows":
        return f"{arch}-pc-windows-msvc"
    return f"{arch}-unknown-{system or 'unknown'}"


def default_bindings_path(manifest_path: Path) -> Path:
    if manifest_path.name.endswith(".tsv"):
        return manifest_path.with_name(manifest_path.name[:-4] + ".bindings.tsv")
    return manifest_path.with_name(manifest_path.name + ".bindings.tsv")


def parse_release_profiles(path: Path, profile: str) -> list[ProfileOwnerRow]:
    if not path.is_file():
        raise ProfileValidationError(
            "missing_release_profiles_registry",
            f"release profiles registry not found: {path}",
        )
    lines = _read_text_bounded(path).splitlines()
    if not lines or lines[0].strip() != REGISTRY_HEADER:
        raise ProfileValidationError(
            "malformed_release_profiles_registry",
            f"{path}: missing required header {REGISTRY_HEADER!r}",
        )
    header_found = False
    seen_pairs: set[tuple[str, str]] = set()
    rows: list[ProfileOwnerRow] = []
    for lineno, raw in enumerate(lines[1:], start=2):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = raw.split("\t")
        if not header_found:
            if fields != RELEASE_PROFILES_COLUMNS:
                raise ProfileValidationError(
                    "malformed_release_profiles_registry",
                    f"{path}:{lineno}: expected columns {RELEASE_PROFILES_COLUMNS!r}, got {fields!r}",
                )
            header_found = True
            continue
        if len(fields) != 4:
            raise ProfileValidationError(
                "malformed_release_profiles_registry",
                f"{path}:{lineno}: expected 4 tab-separated columns, got {len(fields)}",
            )
        row_profile, owner_bead, disposition, non_claim = (f.strip() for f in fields)
        if not row_profile or not owner_bead:
            raise ProfileValidationError(
                "malformed_release_profiles_registry",
                f"{path}:{lineno}: empty profile or owner_bead",
            )
        if disposition not in VALID_DISPOSITIONS:
            raise ProfileValidationError(
                "invalid_disposition",
                f"{path}:{lineno}: invalid disposition {disposition!r} for {owner_bead}",
            )
        if disposition == "excluded" and (not non_claim or non_claim == "-"):
            raise ProfileValidationError(
                "missing_exclusion_non_claim",
                f"{path}:{lineno}: excluded owner {owner_bead} must state a non-empty non_claim",
            )
        if disposition == "kept" and non_claim != "-":
            raise ProfileValidationError(
                "unexpected_kept_non_claim",
                f"{path}:{lineno}: kept owner {owner_bead} must have non_claim='-', got {non_claim!r}",
            )
        pair = (row_profile, owner_bead)
        if pair in seen_pairs:
            raise ProfileValidationError(
                "duplicate_owner",
                f"{path}:{lineno}: duplicate owner_bead {owner_bead!r} for profile {row_profile!r}",
            )
        seen_pairs.add(pair)
        if row_profile == profile:
            rows.append(
                ProfileOwnerRow(
                    profile=row_profile,
                    owner_bead=owner_bead,
                    disposition=disposition,
                    non_claim=non_claim,
                )
            )
    if not header_found:
        raise ProfileValidationError(
            "malformed_release_profiles_registry",
            f"{path}: missing column header row",
        )
    if not rows:
        raise ProfileValidationError(
            "unknown_profile",
            f"{path}: no rows found for profile {profile!r}",
        )
    return rows


def parse_manifest(path: Path) -> list[ManifestRow]:
    if not path.is_file():
        raise ProfileValidationError(
            "missing_manifest",
            f"profile manifest not found: {path}",
        )
    rows: list[ManifestRow] = []
    seen_ids: set[str] = set()
    for lineno, raw in enumerate(_read_text_bounded(path).splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = raw.split("\t")
        if len(fields) != 8 or any(not f.strip() for f in fields):
            raise ProfileValidationError(
                "malformed_manifest",
                f"{path}:{lineno}: expected 8 non-empty tab-separated columns",
            )
        (
            suite_id,
            owning_bead,
            gate,
            script_path,
            targets,
            classification,
            proof_class,
            expected_terminal,
        ) = (f.strip() for f in fields)
        if classification not in VALID_CLASSIFICATIONS:
            raise ProfileValidationError(
                "malformed_manifest",
                f"{path}:{lineno}: invalid classification {classification!r} for {suite_id}",
            )
        derived = derive_suite_id(script_path)
        if derived != suite_id:
            raise ProfileValidationError(
                "manifest_id_mismatch",
                f"{path}:{lineno}: path {script_path!r} derives {derived!r}, row declares {suite_id!r}",
            )
        if suite_id in seen_ids:
            raise ProfileValidationError(
                "duplicate_suite_id",
                f"{path}:{lineno}: duplicate suite_id {suite_id!r}",
            )
        seen_ids.add(suite_id)

        allowed_gates = VALID_REQUIRED_GATES if classification == "required" else VALID_OPTIONAL_GATES
        if gate not in allowed_gates:
            raise ProfileValidationError(
                "invalid_gate",
                f"{path}:{lineno}: invalid gate {gate!r} for {classification} suite {suite_id!r}",
            )
        parse_target_classes(targets, context=f"{path}:{lineno} ({suite_id})")
        allowed_proofs = (
            VALID_REQUIRED_PROOF_CLASSES if classification == "required" else VALID_PROOF_CLASSES
        )
        if proof_class not in allowed_proofs:
            raise ProfileValidationError(
                "invalid_proof_class",
                f"{path}:{lineno}: invalid proof_class {proof_class!r} for {classification} suite {suite_id!r}",
            )
        if expected_terminal not in VALID_TERMINALS:
            raise ProfileValidationError(
                "invalid_expected_terminal",
                f"{path}:{lineno}: unknown expected_terminal {expected_terminal!r} for {suite_id!r}",
            )
        if classification == "required" and expected_terminal != "pass":
            raise ProfileValidationError(
                "unattainable_expected_terminal",
                f"{path}:{lineno}: required suite {suite_id!r} declares non-pass expected_terminal {expected_terminal!r}",
            )

        rows.append(
            ManifestRow(
                suite_id=suite_id,
                owning_bead=owning_bead,
                gate=gate,
                script_path=script_path,
                targets=targets,
                classification=classification,
                proof_class=proof_class,
                expected_terminal=expected_terminal,
            )
        )
    if not any(r.classification == "required" for r in rows):
        raise ProfileValidationError(
            "empty_required_manifest",
            f"{path}: manifest declares no required suites",
        )
    return rows


def parse_suite_bindings(path: Path) -> dict[str, SuiteBindingRow]:
    if not path.is_file():
        raise ProfileValidationError(
            "missing_suite_bindings",
            f"reviewed suite bindings table not found: {path}",
        )
    lines = _read_text_bounded(path).splitlines()
    if not lines or lines[0].strip() != BINDINGS_HEADER:
        raise ProfileValidationError(
            "malformed_suite_bindings",
            f"{path}: missing required header {BINDINGS_HEADER!r}",
        )
    header_found = False
    bindings: dict[str, SuiteBindingRow] = {}
    for lineno, raw in enumerate(lines[1:], start=2):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = raw.split("\t")
        if not header_found:
            if fields != BINDINGS_COLUMNS:
                raise ProfileValidationError(
                    "malformed_suite_bindings",
                    f"{path}:{lineno}: expected columns {BINDINGS_COLUMNS!r}, got {fields!r}",
                )
            header_found = True
            continue
        if len(fields) != len(BINDINGS_COLUMNS) or any(not f.strip() for f in fields):
            raise ProfileValidationError(
                "malformed_suite_bindings",
                f"{path}:{lineno}: expected {len(BINDINGS_COLUMNS)} non-empty tab-separated columns",
            )
        (
            suite_id,
            owning_bead,
            gate,
            targets,
            proof_class,
            expected_evidence_raw,
            script_bead,
            attribution_kind,
            attribution_reason,
            consumer,
        ) = (f.strip() for f in fields)
        if suite_id in bindings:
            raise ProfileValidationError(
                "duplicate_suite_binding",
                f"{path}:{lineno}: duplicate binding for suite_id {suite_id!r}",
            )
        if gate not in VALID_REQUIRED_GATES:
            raise ProfileValidationError(
                "invalid_gate",
                f"{path}:{lineno}: invalid gate {gate!r} in binding for {suite_id!r}",
            )
        target_classes = parse_target_classes(targets, context=f"{path}:{lineno} ({suite_id})")
        if proof_class not in VALID_REQUIRED_PROOF_CLASSES:
            raise ProfileValidationError(
                "invalid_proof_class",
                f"{path}:{lineno}: invalid proof_class {proof_class!r} in binding for {suite_id!r}",
            )
        kind_tokens = [tok.strip() for tok in expected_evidence_raw.split(",")]
        if not kind_tokens or any(not tok for tok in kind_tokens) or len(kind_tokens) != len(set(kind_tokens)):
            raise ProfileValidationError(
                "invalid_evidence_mapping",
                f"{path}:{lineno}: malformed expected_evidence_kind {expected_evidence_raw!r} for {suite_id!r}",
            )
        allowed_for_proof = ALLOWED_EVIDENCE_KINDS_BY_PROOF[proof_class]
        for kind in kind_tokens:
            if kind not in VALID_EVIDENCE_KINDS or kind not in allowed_for_proof:
                raise ProfileValidationError(
                    "invalid_evidence_mapping",
                    f"{path}:{lineno}: evidence kind {kind!r} is not valid for proof_class {proof_class!r} ({suite_id!r})",
                )
        if attribution_kind not in VALID_ATTRIBUTION_KINDS:
            raise ProfileValidationError(
                "invalid_shared_attribution",
                f"{path}:{lineno}: invalid attribution_kind {attribution_kind!r} for {suite_id!r}",
            )
        if attribution_kind == "direct":
            if script_bead != owning_bead or attribution_reason != "-" or consumer != "-":
                raise ProfileValidationError(
                    "invalid_shared_attribution",
                    f"{path}:{lineno}: direct binding {suite_id!r} must have script_bead==owning_bead and '-' reason/consumer",
                )
        elif attribution_kind == "direct_script_unannotated":
            if script_bead != "-" or attribution_reason != "-" or consumer != "-":
                raise ProfileValidationError(
                    "invalid_shared_attribution",
                    f"{path}:{lineno}: unannotated direct binding {suite_id!r} must use '-' for script_bead, reason, and consumer",
                )
        else:  # shared
            if (
                script_bead == "-"
                or script_bead == owning_bead
                or attribution_reason == "-"
                or consumer == "-"
            ):
                raise ProfileValidationError(
                    "invalid_shared_attribution",
                    f"{path}:{lineno}: shared binding {suite_id!r} must declare distinct script_bead, attribution_reason, and consumer",
                )
        bindings[suite_id] = SuiteBindingRow(
            suite_id=suite_id,
            owning_bead=owning_bead,
            gate=gate,
            targets=targets,
            target_classes=target_classes,
            proof_class=proof_class,
            expected_evidence_kinds=tuple(kind_tokens),
            script_bead=script_bead,
            attribution_kind=attribution_kind,
            attribution_reason=attribution_reason,
            consumer=consumer,
        )
    if not header_found or not bindings:
        raise ProfileValidationError(
            "malformed_suite_bindings",
            f"{path}: missing column header or empty suite bindings table",
        )
    return bindings


def _find_heredoc_delimiter(line: str) -> tuple[str, bool] | None:
    """Find an unquoted, uncommented bash heredoc operator (`<<` / `<<-`) and return (delimiter, strip_tabs)."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1].isspace() or line[i - 1] in ";|&()"):
            break
        if ch == "<" and i + 1 < n and line[i + 1] == "<":
            if i + 2 < n and line[i + 2] == "<":
                i += 3
                continue
            hm = _HEREDOC_AFTER_OP_RE.match(line[i + 2 :])
            if hm:
                strip_tabs = hm.group(1) == "-"
                delim = hm.group(2) or hm.group(3) or hm.group(4)
                return delim, strip_tabs
            i += 2
            continue
        i += 1
    return None


def _scan_script_metadata(path: Path) -> tuple[bool, list[str], bool, list[str], bool]:
    """Statically inspect non-heredoc lines of a shell suite for fge_init, fge_kind, and fge_context bead."""
    text = _read_text_bounded(path)
    has_fge_init = False
    literal_kinds: set[str] = set()
    has_dynamic_kind = False
    literal_beads: set[str] = set()
    has_dynamic_bead = False
    heredoc_end: str | None = None
    heredoc_strip_tabs = False

    for line in text.splitlines():
        if heredoc_end is not None:
            candidate = line.lstrip("\t") if heredoc_strip_tabs else line
            if candidate == heredoc_end:
                heredoc_end = None
                heredoc_strip_tabs = False
            continue
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        hd = _find_heredoc_delimiter(line)
        if hd is not None:
            heredoc_end, heredoc_strip_tabs = hd
        if _FGE_INIT_RE.match(line):
            has_fge_init = True
        km = _FGE_KIND_LINE_RE.match(line)
        if km:
            raw_arg = km.group(1).strip()
            lm = _FGE_KIND_LITERAL_RE.match(raw_arg)
            if lm:
                literal_kinds.add(lm.group(2))
            else:
                has_dynamic_kind = True
        bm = _FGE_BEAD_LINE_RE.match(line)
        if bm:
            raw_arg = bm.group(1).strip()
            lm = _FGE_BEAD_LITERAL_RE.match(raw_arg)
            if lm:
                literal_beads.add(lm.group(2))
            else:
                has_dynamic_bead = True
    return (
        has_fge_init,
        sorted(literal_kinds),
        has_dynamic_kind,
        sorted(literal_beads),
        has_dynamic_bead,
    )


def _split_shell_statements(line: str) -> list[str]:
    """Split a logical bash line into simple command statements on unquoted separators."""
    statements: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'":
            buf.append(ch)
            in_single = True
            i += 1
            continue
        if ch == '"':
            buf.append(ch)
            in_double = True
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1].isspace() or line[i - 1] in ";|&()"):
            break
        if ch in ";|&":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            if i + 1 < n and line[i + 1] == ch and ch in "|&":
                i += 2
            else:
                i += 1
            continue
        buf.append(ch)
        i += 1
    stmt = "".join(buf).strip()
    if stmt:
        statements.append(stmt)
    return statements


def _tokenize_shell_statement(stmt: str) -> list[tuple[str, bool]]:
    """Tokenize one simple shell statement into (unquoted_value, had_quotes) pairs."""
    tokens: list[tuple[str, bool]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    had_quotes = False
    in_token = False
    i = 0
    n = len(stmt)
    while i < n:
        ch = stmt[i]
        if escaped:
            buf.append(ch)
            escaped = False
            in_token = True
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            in_token = True
            i += 1
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            else:
                buf.append(ch)
            in_token = True
            i += 1
            continue
        if ch == "\\":
            escaped = True
            in_token = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            had_quotes = True
            in_token = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            had_quotes = True
            in_token = True
            i += 1
            continue
        if ch.isspace():
            if in_token:
                tokens.append(("".join(buf), had_quotes))
                buf = []
                had_quotes = False
                in_token = False
            i += 1
            continue
        buf.append(ch)
        in_token = True
        i += 1
    if in_token:
        tokens.append(("".join(buf), had_quotes))
    return tokens


def _extract_var_ref(token: str) -> str | None:
    """Return variable name if token is `$VAR`, `${VAR}`, `${VAR[@]}`, or `${VAR[*]}`."""
    m = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)(?:\[[@*]\]|:-?[^}]*)?\}?$", token)
    return m.group(1) if m else None


def _expand_tokens(tokens: list[str], var_values: dict[str, list[str]]) -> list[str]:
    """Expand simple single-level shell variable references for static anti-theater checks."""
    out: list[str] = []
    for tok in tokens:
        ref = _extract_var_ref(tok)
        if ref is not None and ref in var_values:
            out.extend(var_values[ref])
        else:
            out.append(tok)
    return out


def _strip_redirections(tokens: list[str]) -> list[str]:
    """Drop shell redirection operators and their targets from command arguments."""
    out: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if re.match(r"^(?:\d*>>?|\d*<&|\d*>&|&>>?|<)$", tok):
            skip_next = True
            continue
        if re.match(r"^(?:\d*>>?|\d*<&|\d*>&|&>>?|<).+", tok):
            continue
        out.append(tok)
    return out


def _unwrap_command(tokens: list[str]) -> list[str]:
    """Strip bash control keywords, env assignments, timeout, and fge_* command wrappers."""
    cur = _strip_redirections(tokens)
    while cur:
        head = cur[0]
        if head in _SHELL_CONTROL_PREFIXES:
            cur = cur[1:]
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", head):
            cur = cur[1:]
            continue
        if head == "env":
            cur = cur[1:]
            while cur and (cur[0].startswith("-") or "=" in cur[0]):
                cur = cur[1:]
            continue
        if head in ("timeout", "gtimeout"):
            cur = cur[1:]
            while cur and cur[0].startswith("-"):
                flag = cur[0]
                cur = cur[1:]
                if flag in ("-s", "-k", "--signal", "--kill-after") and cur:
                    cur = cur[1:]
            if cur:
                cur = cur[1:]  # duration
            continue
        if head in _WRAPPER_ARG_COUNTS:
            skip = 1 + _WRAPPER_ARG_COUNTS[head]
            if len(cur) > skip:
                cur = cur[skip:]
                continue
            return []
        if head in ("bash", "sh") and len(cur) >= 2 and not cur[1].startswith("-"):
            cur = cur[1:]
            continue
        break
    return cur


def _is_binary_executable(cmd: str, binary_vars: set[str] | None = None) -> bool:
    """Return True if command head invokes the product binary or pinned oracle."""
    ref = _extract_var_ref(cmd)
    if ref is not None and (ref in _BINARY_VAR_NAMES or (binary_vars and ref in binary_vars)):
        return True
    base = Path(cmd).name
    if base in ("fg", "fg-mcp", "fgit-registry-check", "oracle.sh", "verify.sh"):
        return True
    if base.startswith("fgit-") and not base.endswith(".rs"):
        return True
    return False


def _built_program_vars(statements: list[str]) -> set[str]:
    """Names under which a suite runs a program that `fge_cargo_bin` (lib.sh) built from this source.

    Running it counts like `cargo run`. Building it alone is no execution. A name that the suite
    also sets to something else is not trusted, nor is FGE_CARGO_BIN when the suite sets it itself.
    """
    built = False
    values: dict[str, set[str]] = {}
    for stmt in statements:
        assigned = _VAR_SCALAR_ASSIGN_RE.match(stmt)
        if assigned:
            values.setdefault(assigned.group(1), set()).add(assigned.group(2).strip().strip('"'))
            continue
        command = _unwrap_command([token for token, _ in _tokenize_shell_statement(stmt)])
        built = built or (command[:1] == ["fge_cargo_bin"] and len(command) >= 4)
    if not built or "FGE_CARGO_BIN" in values:
        return set()
    program = {"$FGE_CARGO_BIN", "${FGE_CARGO_BIN}"}
    return {"FGE_CARGO_BIN"} | {name for name, given in values.items() if given <= program}


def _is_executable_script(cmd: str) -> bool:
    """Return True if command head invokes a helper script (.sh/.py/.mjs) other than lib.sh."""
    base = Path(cmd).name
    if base in ("lib.sh", "campaign.bash"):
        return False
    return base.endswith((".sh", ".py", ".mjs"))


def _scan_script_vacuous_theater(
    path: Path,
    expected_evidence_kinds: tuple[str, ...] = (),
) -> str | None:
    """Detect vacuous required-suite theater:
    - `cargo test` or `cargo_test.py` with `--list` or `--no-run` (directly or via variables),
    - `grep`/`rg` checking Rust test names without real execution,
    - any non-`static-check` required suite that executes no compiled tests, product binary
      subcommand (excluding `--version`/`--help`), or executable verifier.
    """
    text = _read_text_bounded(path)
    heredoc_end: str | None = None
    heredoc_strip_tabs = False
    logical_lines: list[str] = []
    pending = ""

    for raw_line in text.splitlines():
        if heredoc_end is not None:
            candidate = raw_line.lstrip("\t") if heredoc_strip_tabs else raw_line
            if candidate == heredoc_end:
                heredoc_end = None
                heredoc_strip_tabs = False
            continue
        stripped = raw_line.lstrip()
        if not pending and stripped.startswith("#"):
            continue
        hd = _find_heredoc_delimiter(raw_line)
        if hd is not None:
            heredoc_end, heredoc_strip_tabs = hd
        if raw_line.rstrip().endswith("\\"):
            pending += raw_line.rstrip()[:-1] + " "
            continue
        logical = (pending + raw_line).strip()
        pending = ""
        if logical and not logical.startswith("#"):
            logical_lines.append(logical)
    if pending.strip():
        logical_lines.append(pending.strip())

    # Collect scalar and array variable assignments (including inside functions/readonly/local).
    var_values: dict[str, list[str]] = {}
    rs_vars: set[str] = set()
    binary_vars: set[str] = set(_BINARY_VAR_NAMES)
    all_statements: list[str] = []
    for line in logical_lines:
        for stmt in _split_shell_statements(line):
            all_statements.append(stmt)
            # Also inspect command substitutions `$(...)` so embedded commands cannot hide.
            for sub in re.findall(r"\$\(([^()]+)\)", stmt):
                for sub_stmt in _split_shell_statements(sub):
                    all_statements.append(sub_stmt)
            am = _VAR_ARRAY_ASSIGN_RE.match(stmt)
            if am:
                name = am.group(1)
                vals = [v for v, _ in _tokenize_shell_statement(am.group(2))]
                var_values[name] = vals
                if any(".rs" in v for v in vals):
                    rs_vars.add(name)
                continue
            sm = _VAR_SCALAR_ASSIGN_RE.match(stmt)
            if sm:
                name = sm.group(1)
                raw_val = sm.group(2).strip()
                vals = [v for v, _ in _tokenize_shell_statement(raw_val)]
                # Split unquoted multi-word scalar strings (e.g. `FLAGS="-- --list"`).
                expanded_vals: list[str] = []
                for v in vals:
                    if " " in v and not v.endswith(".rs") and "/" not in v:
                        expanded_vals.extend(v.split())
                    else:
                        expanded_vals.append(v)
                var_values[name] = expanded_vals
                if any(".rs" in v for v in vals):
                    rs_vars.add(name)
                if any(
                    tok in raw_val
                    for tok in (
                        "FG_BIN",
                        "FGIT_REGISTRY_CHECK_BIN",
                        "fgit-registry-check",
                        "FG_MCP_BIN",
                        "FG_AUTHORITYD_BIN",
                        "oracle.sh",
                    )
                ):
                    binary_vars.add(name)
    binary_vars |= _built_program_vars(all_statements)

    has_real_execution = False
    has_grep_or_rg = False
    has_grep_rust_test = False
    has_meta_only_binary = False
    has_harness_call = False

    for stmt in all_statements:
        raw_pairs = _tokenize_shell_statement(stmt)
        if not raw_pairs:
            continue
        raw_tokens = [tok for tok, _ in raw_pairs]
        if raw_tokens[0].startswith("fge_"):
            has_harness_call = True
        cmd_tokens = _unwrap_command(raw_tokens)
        if not cmd_tokens:
            continue
        cmd = cmd_tokens[0]
        cmd_base = Path(cmd).name
        args = cmd_tokens[1:]
        expanded_args = _expand_tokens(args, var_values)

        # 0. `fge_cargo_test` (lib.sh wrapper invoking cargo_test.py / cargo test).
        if cmd == "fge_cargo_test":
            if "--list" in expanded_args:
                return (
                    "invokes `fge_cargo_test` with `--list` (enumerates tests without executing assertions)"
                )
            if "--no-run" in expanded_args:
                return (
                    "invokes `fge_cargo_test` with `--no-run` (compiles tests without executing assertions)"
                )
            if len(expanded_args) >= 2:
                has_real_execution = True
            continue

        # 1. `cargo` invocations (including `$CARGO` / `${CARGO}`).
        is_cargo = cmd_base == "cargo" or _extract_var_ref(cmd) in ("CARGO", "cargo")
        if is_cargo:
            subcmd = next((a for a in expanded_args if not a.startswith("-")), "")
            if subcmd == "test":
                if "--list" in expanded_args:
                    return (
                        "invokes `cargo test` with `--list` (enumerates tests without executing assertions)"
                    )
                if "--no-run" in expanded_args:
                    return (
                        "invokes `cargo test` with `--no-run` (compiles tests without executing assertions)"
                    )
                has_real_execution = True
            elif subcmd in ("run", "build"):
                if not all(a in _META_ONLY_FLAGS for a in expanded_args):
                    has_real_execution = True
            continue

        # 2. Interpreter invocations (`python3`, `node`, `bun`, `deno`), including `cargo_test.py`.
        if cmd_base in _INTERPRETER_COMMANDS:
            is_cargo_test_helper = any(
                Path(a).name == "cargo_test.py" or a.endswith("/cargo_test.py")
                for a in expanded_args
            )
            if is_cargo_test_helper:
                if "--list" in expanded_args:
                    return (
                        "invokes `cargo_test.py` with `--list` (enumerates tests without executing assertions)"
                    )
                if "--no-run" in expanded_args:
                    return (
                        "invokes `cargo_test.py` with `--no-run` (compiles tests without executing assertions)"
                    )
                has_real_execution = True
                continue
            # Reject `--version` / `--help` interpreter probes as real execution.
            meaningful_args = [a for a in expanded_args if a not in _META_ONLY_FLAGS]
            if meaningful_args:
                has_real_execution = True
            continue

        # 3. `fge_smoke_campaign` (shared driver in `suites/smokes/campaign.bash`).
        if cmd == "fge_smoke_campaign" and args:
            has_real_execution = True
            continue

        # 4. Product binary (`$FG_BIN`, `fg`, `fg-mcp`, `$ORACLE`, `fgit-registry-check`, etc.).
        if _is_binary_executable(cmd, binary_vars):
            non_meta = [a for a in expanded_args if a not in _META_ONLY_FLAGS]
            if non_meta:
                has_real_execution = True
            else:
                has_meta_only_binary = True
            continue

        # 5. Direct executable helper scripts (`*.sh`, `*.py`, `*.mjs`).
        if _is_executable_script(cmd):
            if Path(cmd).name == "cargo_test.py":
                if "--list" in expanded_args:
                    return (
                        "invokes `cargo_test.py` with `--list` (enumerates tests without executing assertions)"
                    )
                if "--no-run" in expanded_args:
                    return (
                        "invokes `cargo_test.py` with `--no-run` (compiles tests without executing assertions)"
                    )
            has_real_execution = True
            continue

        # 6. `grep` / `egrep` / `fgrep` / `rg` inspection checks.
        if cmd_base in _GREP_COMMANDS:
            has_grep_or_rg = True
            targets_rs = any(
                a.endswith(".rs")
                or ".rs" in a
                or (_extract_var_ref(a) in rs_vars)
                for a in args
            )
            checks_test_fn = any(
                _RUST_TEST_FN_PATTERN_RE.search(a)
                for a in expanded_args
                if not a.startswith("-")
            )
            if targets_rs and checks_test_fn:
                has_grep_rust_test = True

    if not has_real_execution:
        if has_grep_rust_test:
            return (
                "relies solely on `grep`/`rg` Rust test-name checks without executing compiled "
                "tests, the `fg` binary, or an executable verifier"
            )
        if expected_evidence_kinds != ("static-check",) and (
            has_harness_call or has_grep_or_rg or has_meta_only_binary
        ):
            if has_meta_only_binary:
                return (
                    "only invokes product binary metadata flags (`--version`/`--help`) without "
                    "executing compiled tests or real product subcommands"
                )
            if has_grep_or_rg:
                return (
                    "relies solely on `grep`/`rg` source checks without executing compiled tests, "
                    "the `fg` binary, or an executable verifier"
                )
            return (
                "non-static-check required suite executes no compiled tests, product binary "
                "subcommand, or executable verifier"
            )
    return None


def verify_suite_bindings(
    manifest_rows: list[ManifestRow],
    bindings: dict[str, SuiteBindingRow],
    beads: dict[str, dict],
    repo_root: Path,
) -> None:
    """Reconcile every required suite against its reviewed binding, owner, evidence kind, and attribution."""
    required_by_id = {r.suite_id: r for r in manifest_rows if r.classification == "required"}
    missing_bindings = sorted(set(required_by_id) - set(bindings))
    if missing_bindings:
        raise ProfileValidationError(
            "missing_suite_binding",
            f"required suite(s) absent from reviewed bindings table: {missing_bindings}",
        )
    unexpected_bindings = sorted(set(bindings) - set(required_by_id))
    if unexpected_bindings:
        raise ProfileValidationError(
            "unexpected_suite_binding",
            f"reviewed bindings table names suite(s) not required by manifest: {unexpected_bindings}",
        )

    for sid, row in sorted(required_by_id.items()):
        binding = bindings[sid]
        if binding.owning_bead != row.owning_bead:
            raise ProfileValidationError(
                "owner_binding_mismatch",
                f"suite {sid!r} manifest owner {row.owning_bead!r} disagrees with reviewed binding owner {binding.owning_bead!r}",
            )
        manifest_targets = parse_target_classes(row.targets, context=sid)
        if (binding.gate, binding.target_classes, binding.proof_class) != (
            row.gate,
            manifest_targets,
            row.proof_class,
        ):
            raise ProfileValidationError(
                "binding_tuple_mismatch",
                f"suite {sid!r} manifest tuple {(row.gate, manifest_targets, row.proof_class)!r} "
                f"disagrees with reviewed binding {(binding.gate, binding.target_classes, binding.proof_class)!r}",
            )
        if binding.attribution_kind == "shared":
            script_rec = beads.get(binding.script_bead)
            if script_rec is None or str(script_rec.get("status", "")) == "tombstone":
                raise ProfileValidationError(
                    "invalid_shared_attribution",
                    f"shared binding {sid!r} script_bead {binding.script_bead!r} is absent or tombstoned",
                )
            consumer_rec = beads.get(binding.consumer)
            if consumer_rec is None or str(consumer_rec.get("status", "")) == "tombstone":
                raise ProfileValidationError(
                    "invalid_shared_attribution",
                    f"shared binding {sid!r} consumer {binding.consumer!r} is absent or tombstoned",
                )

        script_file = repo_root / row.script_path
        if not script_file.is_file():
            continue
        has_init, lit_kinds, dyn_kind, lit_beads, dyn_bead = _scan_script_metadata(script_file)
        allowed_for_proof = ALLOWED_EVIDENCE_KINDS_BY_PROOF[row.proof_class]
        if lit_kinds:
            if len(lit_kinds) != 1 or any(
                k not in binding.expected_evidence_kinds or k not in allowed_for_proof
                for k in lit_kinds
            ):
                raise ProfileValidationError(
                    "evidence_kind_mismatch",
                    f"suite {sid!r} declares fge_kind {lit_kinds!r}, incompatible with reviewed "
                    f"expected_evidence_kind {list(binding.expected_evidence_kinds)!r} and proof_class {row.proof_class!r}",
                )
        elif has_init and not dyn_kind:
            raise ProfileValidationError(
                "evidence_kind_mismatch",
                f"suite {sid!r} initializes fge_init without declaring an allowed fge_kind",
            )

        if lit_beads:
            if len(lit_beads) != 1:
                raise ProfileValidationError(
                    "unreviewed_shared_attribution",
                    f"suite {sid!r} declares multiple distinct fge_context bead IDs: {lit_beads!r}",
                )
            declared_bead = lit_beads[0]
            if binding.attribution_kind == "direct_script_unannotated":
                if declared_bead != binding.owning_bead:
                    raise ProfileValidationError(
                        "unreviewed_shared_attribution",
                        f"suite {sid!r} emits fge_context bead {declared_bead!r} differing from owner "
                        f"{binding.owning_bead!r} without a reviewed shared attribution",
                    )
            elif declared_bead != binding.script_bead:
                raise ProfileValidationError(
                    "unreviewed_shared_attribution",
                    f"suite {sid!r} emits fge_context bead {declared_bead!r}, expected reviewed "
                    f"{binding.attribution_kind} script_bead {binding.script_bead!r}",
                )
        elif has_init and not dyn_bead and binding.attribution_kind in {"direct", "shared"}:
            raise ProfileValidationError(
                "unreviewed_shared_attribution",
                f"suite {sid!r} ({binding.attribution_kind}) omits expected fge_context bead {binding.script_bead!r}",
            )
        theater_reason = _scan_script_vacuous_theater(
            script_file,
            expected_evidence_kinds=binding.expected_evidence_kinds,
        )
        if theater_reason is not None:
            raise ProfileValidationError(
                "vacuous_suite_theater",
                f"required suite {sid!r} ({row.script_path}) rejected by anti-theater guard: {theater_reason}",
            )


def verify_compatibility_ledger_coverage(
    compat_registry_path: Path,
    manifest_rows: list[ManifestRow],
    profile: str,
) -> dict[str, list[str]]:
    """Fail closed if any active compatibility_ledger row claiming `profile` has no producer
    or relies on a producer suite that is absent or not marked `required` in the profile manifest
    (`frankengit-p1rs`)."""
    if not compat_registry_path.is_file():
        raise ProfileValidationError(
            "compat_ledger_registry_missing",
            f"compatibility ledger registry missing: {compat_registry_path}",
        )
    required_scripts = {
        r.script_path for r in manifest_rows if r.classification == "required"
    }
    claimed_producers: dict[str, list[str]] = {}
    in_header = True
    for line_no, raw in enumerate(
        compat_registry_path.read_text(encoding="utf-8").splitlines(), 1
    ):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if in_header:
            in_header = False
            continue
        cols = raw.split("\t")
        if len(cols) != 11:
            raise ProfileValidationError(
                "compat_ledger_malformed",
                f"{compat_registry_path}:{line_no}: expected 11 columns, got {len(cols)}",
            )
        row_id, _sec, _surf, _tstat, _cohort, profiles_raw, suites_raw, _tiera, _divs, _bead, status = (
            c.strip() for c in cols
        )
        if status != "active" or profiles_raw == "none":
            continue
        profiles = [p.strip() for p in profiles_raw.split(",") if p.strip()]
        if profile not in profiles:
            continue
        if suites_raw == "none" or not suites_raw:
            raise ProfileValidationError(
                "compat_ledger_unbound_producer",
                f"{compat_registry_path}:{line_no}: claimed {profile} row {row_id} has producer_suites=none",
            )
        producers = [s.strip() for s in suites_raw.split(";") if s.strip()]
        if not producers:
            raise ProfileValidationError(
                "compat_ledger_unbound_producer",
                f"{compat_registry_path}:{line_no}: claimed {profile} row {row_id} has empty producer_suites",
            )
        unrequired = [s for s in producers if s not in required_scripts]
        if unrequired:
            raise ProfileValidationError(
                "compat_ledger_unrequired_producer",
                f"{compat_registry_path}:{line_no}: claimed {profile} row {row_id} references producer(s) "
                f"not marked required in manifest: {unrequired}",
            )
        claimed_producers[row_id] = producers
    return claimed_producers


DEFAULT_ORACLE_PIN = "git-2.54.0"
# Exceeds every required single-node suite's cumulative internal fge_run_timeout
# ceiling (notably transport/stock_transport_capabilities.sh at 2x3600s = 7200s
# and tier-a/git_daemon_differential.sh at 5400s), plus 300s setup/verify margin.
DEFAULT_SUITE_TIMEOUT = 7500


def resolve_oracle_root(env: dict[str, str] | None = None) -> Path:
    """Resolve the pinned Git oracle root identically to scripts/e2e/oracle/oracle.sh."""
    source = os.environ if env is None else env
    configured = source.get("FGIT_ORACLE_ROOT", "").strip()
    if configured:
        return Path(configured)
    xdg_cache = source.get("XDG_CACHE_HOME", "").strip()
    if xdg_cache:
        return Path(xdg_cache) / "frankengit" / "git-oracle"
    home = source.get("HOME", "").strip()
    base = Path(home) if home else Path.home()
    return base / ".cache" / "frankengit" / "git-oracle"


def resolve_oracle_receipt(env: dict[str, str] | None = None) -> Path:
    """Return the pinned oracle receipt path under resolve_oracle_root()."""
    source = os.environ if env is None else env
    oracle_pin = source.get("FGIT_ORACLE_PIN", "").strip() or DEFAULT_ORACLE_PIN
    return resolve_oracle_root(source) / "installs" / oracle_pin / "receipt.tsv"


def evaluate_compatibility_ledger_gate(
    repo_root: Path,
    compat_registry_path: Path,
    profile: str,
    sha: str,
    receipt_path: Path,
    fg_binary: Path,
    required_rows: list[ManifestRow],
    campaign: dict,
) -> str | None:
    """Invoke the authoritative native Rust `fg compat-ledger generate|verify` CLI against
    the candidate campaign's actual `receipt.ndjson` (`frankengit-p1rs`). Returns `None` on
    admissible claims (exit 0) or a typed refusal cause on any blocked/invalid ledger."""
    out_root = receipt_path.parent
    ledger_dir = out_root / "compat-ledger"

    # If the campaign ran the Tier A differential suite, materialize sibling tier_a_receipt.json
    # using the repository-owned receipt generator so `fg compat-ledger` can verify Tier A rows.
    has_tier_a = any(
        r.script_path.startswith("scripts/e2e/suites/tier-a/") for r in required_rows
    )
    if has_tier_a:
        tier_registry = repo_root / "registries" / "compatibility_tiers.tsv"
        tier_helper = repo_root / "scripts" / "e2e" / "helpers" / "tier_a_receipt.py"
        oracle_receipt = resolve_oracle_receipt()
        if not oracle_receipt.is_file():
            campaign["compat_ledger"] = {
                "status": "refused",
                "reason": "tier_a_oracle_receipt_missing",
                "oracle_receipt": str(oracle_receipt),
            }
            return "compat_ledger_tier_a_failed"
        tier_proc = subprocess.run(
            [
                sys.executable,
                "-IB",
                str(tier_helper),
                str(tier_registry),
                str(receipt_path),
                str(fg_binary),
                str(oracle_receipt),
            ],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if tier_proc.returncode != 0 or not tier_proc.stdout.strip():
            campaign["compat_ledger"] = {
                "status": "refused",
                "reason": "tier_a_receipt_failed",
                "tier_a_exit": tier_proc.returncode,
            }
            return "compat_ledger_tier_a_failed"
        (out_root / "tier_a_receipt.json").write_text(tier_proc.stdout, encoding="utf-8")

    base_args = [
        "--profile",
        profile,
        "--revision",
        sha,
        "--receipts",
        str(receipt_path),
        "--registry",
        str(compat_registry_path),
        "--out",
        str(ledger_dir),
    ]
    gen = subprocess.run(
        [str(fg_binary), "compat-ledger", "generate", *base_args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    info: dict = {
        "out_dir": str(ledger_dir),
        "generate_exit": gen.returncode,
    }
    claims_file = ledger_dir / "claims.json"
    if claims_file.is_file():
        try:
            claims_bytes = claims_file.read_bytes()
            info["claims_sha256"] = hashlib.sha256(claims_bytes).hexdigest()
            claims_doc = json.loads(claims_bytes.decode("utf-8"))
            info["blocked"] = bool(claims_doc.get("blocked", True))
            info["blocking_rows"] = [
                row["id"]
                for row in claims_doc.get("rows", [])
                if row.get("blocking")
            ]
        except (OSError, ValueError, KeyError, TypeError):
            info["claims_parse_error"] = True
    if gen.returncode == 1:
        info["status"] = "blocked"
        campaign["compat_ledger"] = info
        return "compat_ledger_blocked"
    if gen.returncode != 0:
        info["status"] = "refused"
        info["stderr"] = gen.stderr.strip()[:512]
        campaign["compat_ledger"] = info
        return "compat_ledger_refused"

    ver = subprocess.run(
        [str(fg_binary), "compat-ledger", "verify", *base_args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    info["verify_exit"] = ver.returncode
    if ver.returncode != 0:
        info["status"] = "verify_refused"
        info["stderr"] = ver.stderr.strip()[:512]
        campaign["compat_ledger"] = info
        return "compat_ledger_refused"

    info["status"] = "admissible"
    campaign["compat_ledger"] = info
    return None


def verify_target_applicability(
    manifest_rows: list[ManifestRow],
    declared_target_raw: str | None,
    host_target_raw: str,
) -> TargetCheckResult:
    """Validate declared target applicability against every required suite and host compatibility."""
    host_target, host_target_class, _ = parse_declared_target(
        host_target_raw, context="host target"
    )
    if declared_target_raw is None:
        declared_target, target_class, is_triple = host_target, host_target_class, True
    else:
        declared_target, target_class, is_triple = parse_declared_target(
            declared_target_raw, context="--target"
        )

    inapplicable: list[str] = []
    for row in manifest_rows:
        if row.classification != "required":
            continue
        supported = parse_target_classes(row.targets, context=row.suite_id)
        if "any" not in supported and target_class not in supported:
            inapplicable.append(f"{row.suite_id}(targets={row.targets})")
    if inapplicable:
        raise ProfileValidationError(
            "inapplicable_target",
            f"declared target {declared_target!r} (class {target_class!r}) is not supported by "
            f"required suite(s): {inapplicable}",
        )

    if is_triple:
        if declared_target != host_target:
            raise ProfileValidationError(
                "incompatible_host_target",
                f"declared target triple {declared_target!r} is incompatible with executing host {host_target!r}",
            )
    else:
        if target_class != host_target_class:
            raise ProfileValidationError(
                "incompatible_host_target",
                f"declared target class {target_class!r} is incompatible with executing host "
                f"{host_target!r} (class {host_target_class!r})",
            )

    return TargetCheckResult(
        declared_target=declared_target,
        target_class=target_class,
        host_target=host_target,
        host_target_class=host_target_class,
        is_triple=is_triple,
    )


def load_beads_jsonl(path: Path) -> dict[str, dict]:
    if not path.is_file():
        raise ProfileValidationError(
            "missing_beads_jsonl",
            f"beads JSONL not found: {path}",
        )
    issues: dict[str, dict] = {}
    for lineno, raw in enumerate(_read_text_bounded(path).splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ProfileValidationError(
                "malformed_beads_jsonl",
                f"{path}:{lineno}: invalid JSON: {exc}",
            ) from exc
        if not isinstance(rec, dict) or not isinstance(rec.get("id"), str):
            raise ProfileValidationError(
                "malformed_beads_jsonl",
                f"{path}:{lineno}: bead record missing string 'id'",
            )
        bid = rec["id"]
        if bid in issues:
            raise ProfileValidationError(
                "duplicate_owner",
                f"{path}:{lineno}: duplicate bead record {bid!r}",
            )
        issues[bid] = rec
    return issues


def verify_owner_graph(
    profile_rows: list[ProfileOwnerRow],
    manifest_rows: list[ManifestRow],
    beads: dict[str, dict],
    *,
    gate_bead_id: str = FG091_BEAD_ID,
) -> GraphCheckResult:
    """Verify exact owner-set equality and classify every planted FG-091 defect."""
    gate = beads.get(gate_bead_id)
    if gate is None:
        raise ProfileValidationError(
            "missing_gate_bead",
            f"release gate bead {gate_bead_id!r} not found in beads JSONL",
        )

    # 1. Inspect FG-091 blocking dependencies for duplicate edges.
    gate_blockers_list: list[str] = []
    seen_gate_blockers: set[str] = set()
    for dep in gate.get("dependencies") or []:
        if dep.get("type") != "blocks":
            continue
        target = dep.get("depends_on_id")
        if not isinstance(target, str) or not target:
            continue
        if target in seen_gate_blockers:
            raise ProfileValidationError(
                "duplicate_owner",
                f"duplicate blocking dependency {target!r} on {gate_bead_id}",
            )
        seen_gate_blockers.add(target)
        gate_blockers_list.append(target)

    kept_set = {r.owner_bead for r in profile_rows if r.disposition == "kept"}
    excluded_set = {r.owner_bead for r in profile_rows if r.disposition == "excluded"}
    declared_set = kept_set | excluded_set
    manifest_req_owners = {
        r.owning_bead for r in manifest_rows if r.classification == "required"
    }

    # 2. Check manifest required owners vs registry kept owners.
    manifest_only = sorted(manifest_req_owners - kept_set)
    kept_without_manifest = sorted(kept_set - manifest_req_owners)
    if manifest_only and kept_without_manifest:
        raise ProfileValidationError(
            "substituted_owner",
            f"manifest required owners substitute {manifest_only} for kept owners {kept_without_manifest}",
        )
    if manifest_only:
        raise ProfileValidationError(
            "unexpected_owner",
            f"manifest required rows name owner(s) not kept in release_profiles.tsv: {manifest_only}",
        )
    if kept_without_manifest:
        raise ProfileValidationError(
            "detached_owner",
            f"kept owner(s) have no required suite in manifest: {kept_without_manifest}",
        )

    # 3. Compare FG-091 blocking dependencies against declared (kept U excluded) owners.
    detached_from_gate = sorted(declared_set - seen_gate_blockers)
    unexpected_on_gate = sorted(seen_gate_blockers - declared_set)
    if detached_from_gate and unexpected_on_gate:
        raise ProfileValidationError(
            "substituted_owner",
            f"FG-091 blocker substitution detected: declared-but-detached={detached_from_gate} "
            f"vs unexpected-on-gate={unexpected_on_gate}",
        )
    if detached_from_gate:
        raise ProfileValidationError(
            "detached_owner",
            f"owner(s) declared in release_profiles.tsv are detached from {gate_bead_id}: {detached_from_gate}",
        )
    if unexpected_on_gate:
        raise ProfileValidationError(
            "unexpected_owner",
            f"{gate_bead_id} has unexpected blocking dependency owner(s) absent from release_profiles.tsv: {unexpected_on_gate}",
        )

    # 4. Verify every kept owner exists, is not tombstoned, and collect open owners.
    owners_open: list[tuple[str, str]] = []
    for owner in sorted(kept_set):
        bead = beads.get(owner)
        if bead is None:
            raise ProfileValidationError(
                "detached_owner",
                f"kept owner {owner!r} does not exist in beads JSONL",
            )
        status = str(bead.get("status", ""))
        if status == "tombstone":
            raise ProfileValidationError(
                "tombstoned_owner",
                f"kept owner {owner!r} is tombstoned in beads JSONL",
            )
        if status != "closed":
            owners_open.append((owner, status))

    anomalies = detect_transitive_scheduling_anomalies(
        sorted(kept_set),
        sorted(excluded_set),
        beads,
    )

    return GraphCheckResult(
        owners_expected=len(kept_set),
        owners_reached=len(kept_set & seen_gate_blockers),
        owners_open=owners_open,
        kept_owners=sorted(kept_set),
        excluded_owners=sorted(excluded_set),
        transitive_scheduling_anomalies=anomalies,
    )


def detect_transitive_scheduling_anomalies(
    kept_owners: Sequence[str],
    excluded_owners: Sequence[str],
    beads: dict[str, dict],
    *,
    max_depth: int = MAX_GRAPH_DEPTH,
    max_anomalies: int = MAX_ANOMALIES,
) -> list[dict]:
    """Walk transitive `blocks` edges from every kept owner under explicit cycle & depth bounds.

    Emits deterministically sorted anomalies for:
      - `excluded_owner_transitive_block`: kept owner reaches an unclosed excluded profile owner;
      - `superseded_blocked_node_transitive_block`: kept owner reaches an unclosed `blocked` node;
      - `transitive_cycle_detected`: malformed/cyclic `blocks` graph encountered;
      - `transitive_depth_exceeded`: traversal hit `max_depth` ceiling.
    """
    excluded_set = set(excluded_owners)
    seen_keys: set[tuple[str, str, tuple[str, ...]]] = set()
    anomalies: list[dict] = []

    def record(kept_owner: str, kind: str, target: str, target_status: str, chain: list[str]) -> None:
        key = (kept_owner, kind, tuple(chain))
        if key in seen_keys or len(anomalies) >= max_anomalies:
            return
        seen_keys.add(key)
        anomalies.append(
            {
                "kept_owner_id": kept_owner,
                "anomaly_kind": kind,
                "blocking_target_id": target,
                "blocking_target_status": target_status,
                "blocking_chain": list(chain),
            }
        )

    for owner in sorted(kept_owners):
        if owner not in beads:
            continue
        # Explicit iterative DFS using (node, path_list, path_set) with per-root
        # visited-node pruning for acyclic nodes while preserving exact active-stack
        # cycle detection (`nxt in path_set`).
        expanded_non_cycle: set[str] = set()
        # Stack frame: (current_node, next_dep_index, sorted_blockers)
        def blockers_of(nid: str) -> list[str]:
            deps = beads.get(nid, {}).get("dependencies") or []
            out = sorted(
                {
                    str(d.get("depends_on_id", ""))
                    for d in deps
                    if d.get("type") == "blocks" and isinstance(d.get("depends_on_id"), str) and d.get("depends_on_id")
                }
            )
            return out

        path: list[str] = [owner]
        path_set: set[str] = {owner}
        frames: list[tuple[str, int, list[str]]] = [(owner, 0, blockers_of(owner))]

        while frames and len(anomalies) < max_anomalies:
            cur, idx, targets = frames[-1]
            if idx >= len(targets):
                frames.pop()
                expanded_non_cycle.add(cur)
                path.pop()
                path_set.remove(cur)
                continue
            frames[-1] = (cur, idx + 1, targets)
            nxt = targets[idx]
            nxt_bead = beads.get(nxt)
            if nxt_bead is None:
                continue
            nxt_status = str(nxt_bead.get("status", ""))
            if nxt_status == "closed":
                continue

            if nxt in path_set:
                record(owner, "transitive_cycle_detected", nxt, nxt_status, path + [nxt])
                continue

            next_chain = path + [nxt]
            if nxt in excluded_set:
                record(owner, "excluded_owner_transitive_block", nxt, nxt_status, next_chain)
            if nxt_status == "blocked":
                record(owner, "superseded_blocked_node_transitive_block", nxt, nxt_status, next_chain)

            if len(next_chain) - 1 >= max_depth:
                record(owner, "transitive_depth_exceeded", nxt, nxt_status, next_chain)
                continue

            if nxt in expanded_non_cycle:
                continue

            path.append(nxt)
            path_set.add(nxt)
            frames.append((nxt, 0, blockers_of(nxt)))

    anomalies.sort(
        key=lambda a: (
            a["kept_owner_id"],
            a["anomaly_kind"],
            a["blocking_chain"],
        )
    )
    return anomalies


def git_head_sha(repo_root: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "--no-optional-locks", "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return "unknown"


def emit_log(
    *,
    sha: str,
    profile: str,
    manifest_digest: str,
    bindings_digest: str = "missing",
    declared_target: str | None = None,
    target_class: str | None = None,
    host_target: str | None = None,
    owners_expected: int,
    owners_reached: int,
    owners_open: list[str],
    suites_required: int,
    suites_passed: int,
    suites_missing: int,
    outcome: str,
    refusal_cause: str | None,
    elapsed_ms: int,
    mode: str = "preflight",
    campaign: dict | None = None,
    transitive_scheduling_anomalies: list[dict] | None = None,
) -> dict:
    record = {
        "type": "single_node_release_profile",
        "mode": mode,
        "release_evidence": mode == "release" and outcome == "pass",
        "campaign": campaign,
        "schema_version": 1,
        "sha": sha,
        "profile": profile,
        "manifest_digest": manifest_digest,
        "bindings_digest": bindings_digest,
        "declared_target": declared_target,
        "target_class": target_class,
        "host_target": host_target,
        "owners_expected": owners_expected,
        "owners_reached": owners_reached,
        "owners_open": owners_open,
        "transitive_scheduling_anomalies": (
            list(transitive_scheduling_anomalies)
            if transitive_scheduling_anomalies is not None
            else []
        ),
        "suites_required": suites_required,
        "suites_passed": suites_passed,
        "suites_missing": suites_missing,
        "outcome": outcome,
        "refusal_cause": refusal_cause,
        "elapsed_ms": elapsed_ms,
    }
    print(json.dumps(record, sort_keys=True))
    return record


def run_lane(args: argparse.Namespace) -> int:
    started = time.monotonic()
    repo_root = args.repo_root.resolve()
    profile = args.profile
    manifest_path = (
        args.manifest.resolve()
        if args.manifest
        else repo_root / "scripts" / "e2e" / "manifests" / f"{profile}.tsv"
    )
    bindings_path = (
        args.bindings.resolve()
        if args.bindings
        else default_bindings_path(manifest_path)
    )
    profiles_path = (
        args.profiles_registry.resolve()
        if args.profiles_registry
        else repo_root / "registries" / "release_profiles.tsv"
    )
    compat_registry_path = (
        args.compat_registry.resolve()
        if args.compat_registry
        else repo_root / "registries" / "compatibility_ledger.tsv"
    )
    beads_path = (
        args.beads_jsonl.resolve()
        if args.beads_jsonl
        else repo_root / ".beads" / "issues.jsonl"
    )
    run_all_path = (
        args.run_all.resolve()
        if args.run_all
        else repo_root / "scripts" / "e2e" / "run_all.sh"
    )
    sha = args.sha or git_head_sha(repo_root)
    mode = "graph_only" if args.graph_only else "diagnostic" if args.skip_prereqs else "release"

    def elapsed() -> int:
        return int((time.monotonic() - started) * 1000)

    def safe_digest(p: Path) -> str:
        if not p.is_file():
            return "missing"
        try:
            return sha256_file(p)
        except (ProfileValidationError, OSError):
            return "unreadable"

    manifest_digest = safe_digest(manifest_path)
    bindings_digest = safe_digest(bindings_path)
    host_target_raw = args.host_target if args.host_target is not None else detect_host_target()

    # 0. In release mode, refuse any diagnostic/test input override before running prerequisites.
    if mode == "release" and (
        args.run_all
        or args.manifest
        or args.bindings
        or args.profiles_registry
        or args.compat_registry
        or args.beads_jsonl
        or args.host_target is not None
        or args.max_log_bytes != MAX_LOG
        or args.gate_bead != FG091_BEAD_ID
        or profile != DEFAULT_PROFILE
    ):
        print(
            "verify: release-single-node: refusal [release_input_override]: "
            "custom manifest/bindings/registry/host-target/log-budget overrides are forbidden in release mode",
            file=sys.stderr,
        )
        emit_log(
            sha=sha,
            profile=profile,
            manifest_digest=manifest_digest,
            bindings_digest=bindings_digest,
            declared_target=args.target or host_target_raw,
            host_target=host_target_raw,
            owners_expected=0,
            owners_reached=0,
            owners_open=[],
            suites_required=0,
            suites_passed=0,
            suites_missing=0,
            outcome="refused",
            mode=mode,
            refusal_cause="release_input_override",
            elapsed_ms=elapsed(),
        )
        return 1

    # 1. Prerequisite lanes (license_gate, docs). Strict observed-linkage
    #    constitution runs in release mode immediately after the lane builds fg
    #    in its own isolated target directory and before any suite starts, so a
    #    shared ambient CARGO_TARGET_DIR cannot poison the check and an unbuilt
    #    target fails closed with IncompleteObservedLinkage.
    if not args.skip_prereqs and not args.graph_only:
        prereqs = [
            ("license_gate", [str(repo_root / "scripts" / "license_gate.sh")]),
            ("docs", [str(repo_root / "scripts" / "verify.sh"), "--no-artifact", "docs"]),
        ]
        for name, cmd in prereqs:
            proc = subprocess.run(cmd, cwd=str(repo_root), check=False)
            if proc.returncode != 0:
                print(
                    f"verify: release-single-node: prerequisite {name} failed (exit {proc.returncode})",
                    file=sys.stderr,
                )
                emit_log(
                    sha=sha,
                    profile=profile,
                    manifest_digest=manifest_digest,
                    bindings_digest=bindings_digest,
                    declared_target=args.target or host_target_raw,
                    host_target=host_target_raw,
                    owners_expected=0,
                    owners_reached=0,
                    owners_open=[],
                    suites_required=0,
                    suites_passed=0,
                    suites_missing=0,
                    outcome="failed",
                    mode=mode,
                    refusal_cause=f"prerequisite_{name}_failed",
                    elapsed_ms=elapsed(),
                )
                return 1

    # 2. Structural validation: registry, manifest vocabulary, bead owner graph, reviewed
    #    bindings (owner/tuple/evidence/shared-attribution), and target applicability.
    try:
        profile_rows = parse_release_profiles(profiles_path, profile)
        manifest_rows = parse_manifest(manifest_path)
        beads = load_beads_jsonl(beads_path)
        graph = verify_owner_graph(
            profile_rows, manifest_rows, beads, gate_bead_id=args.gate_bead
        )
        bindings = parse_suite_bindings(bindings_path)
        verify_suite_bindings(manifest_rows, bindings, beads, repo_root)
        if args.compat_registry is not None or compat_registry_path.is_file():
            verify_compatibility_ledger_coverage(
                compat_registry_path, manifest_rows, profile
            )
        target_check = verify_target_applicability(
            manifest_rows, args.target, host_target_raw
        )
    except ProfileValidationError as exc:
        print(
            f"verify: release-single-node: refusal [{exc.cause}]: {exc.message}",
            file=sys.stderr,
        )
        refused_declared = args.target or host_target_raw
        try:
            _, refused_target_class, _ = parse_declared_target(refused_declared)
        except ProfileValidationError:
            refused_target_class = None
        emit_log(
            sha=sha,
            profile=profile,
            manifest_digest=manifest_digest,
            bindings_digest=bindings_digest,
            declared_target=refused_declared,
            target_class=refused_target_class,
            host_target=host_target_raw,
            owners_expected=0,
            owners_reached=0,
            owners_open=[],
            suites_required=0,
            suites_passed=0,
            suites_missing=0,
            outcome="refused",
            mode=mode,
            refusal_cause=exc.cause,
            elapsed_ms=elapsed(),
        )
        return 1

    required_rows = [r for r in manifest_rows if r.classification == "required"]
    suites_required = len(required_rows)
    suites_passed = 0
    missing = [r.suite_id for r in required_rows if not (repo_root / r.script_path).is_file()]
    suites_missing = len(missing)
    campaign: dict = {
        "missing": missing,
        "optional": [r.suite_id for r in manifest_rows if r.classification == "optional"],
        "bindings_digest": bindings_digest,
        "declared_target": target_check.declared_target,
        "target_class": target_check.target_class,
        "host_target": target_check.host_target,
    }
    open_ids = [bid for bid, _ in graph.owners_open]
    cause = "manifest_missing" if missing else None

    if not args.graph_only:
        cancel_ctrl = CancelController()
        cancel_ctrl.install()
        try:
            if cancel_ctrl.cancelled:
                campaign["cancelled_stage"] = cancel_ctrl.stage or "pre_execution"
                cause = "campaign_cancelled"
            else:
                # Require the real discovery set before preparing an executable. A
                # renamed script can be both missing and unregistered in one run.
                proc = subprocess.run(
                    [run_all_path, "--profile", profile, "--list"],
                    cwd=repo_root,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                sys.stderr.write(proc.stderr)
                if cancel_ctrl.cancelled:
                    campaign["cancelled_stage"] = cancel_ctrl.stage or "pre_execution"
                    cause = "campaign_cancelled"
                elif "unregistered:[" in proc.stderr and "unregistered:[]" not in proc.stderr:
                    cause = "manifest_unregistered"
                elif not missing:
                    selected = [line.split("\t", 1)[0] for line in proc.stdout.splitlines()]
                    if proc.returncode or sorted(selected) != sorted(r.suite_id for r in required_rows):
                        cause = "manifest_discovery"
                    else:
                        has_tier_a = any(
                            r.script_path.startswith("scripts/e2e/suites/tier-a/")
                            for r in required_rows
                        )
                        if has_tier_a and compat_registry_path.is_file():
                            oracle_receipt = resolve_oracle_receipt()
                            if not oracle_receipt.is_file():
                                campaign["compat_ledger"] = {
                                    "status": "refused",
                                    "reason": "tier_a_oracle_receipt_missing",
                                    "oracle_receipt": str(oracle_receipt),
                                    "stage": "pre_execution",
                                }
                                cause = "compat_ledger_tier_a_failed"
                        if not cause:
                            execute(
                                repo_root,
                                run_all_path,
                                args,
                                manifest_rows,
                                sha,
                                campaign,
                                bindings=bindings,
                                allowed_kinds_by_proof=ALLOWED_EVIDENCE_KINDS_BY_PROOF,
                                target_check=target_check,
                                cancel_ctrl=cancel_ctrl,
                                max_log=args.max_log_bytes,
                            )
                            if not manifest_path.is_file() or sha256_file(manifest_path) != manifest_digest:
                                cause = "manifest_changed"
                            elif not bindings_path.is_file() or sha256_file(bindings_path) != bindings_digest:
                                cause = "bindings_changed"
                            else:
                                suites_passed = suites_required
                                if compat_registry_path.is_file() and (
                                    mode == "release" or campaign.get("fg_binary")
                                ):
                                    fg_bin_raw = campaign.get("fg_binary")
                                    if not fg_bin_raw:
                                        cause = "compat_ledger_refused"
                                    else:
                                        cause = evaluate_compatibility_ledger_gate(
                                            repo_root,
                                            compat_registry_path,
                                            profile,
                                            sha,
                                            Path(campaign["receipt"]),
                                            Path(fg_bin_raw),
                                            required_rows,
                                            campaign,
                                        )
        except CampaignError as exc:
            cause = str(exc)
            if cause == "run_all_failed" and "receipt_sha256" in campaign:
                # Partial dispositions are diagnostic only. Do not turn a
                # malformed or stale terminal into any successful execution.
                try:
                    passed_ok, partial_suites, aborted, orphans_total = _summarize_partial_scripts(
                        Path(campaign["receipt"]),
                        manifest_rows,
                        bindings,
                        max_log=args.max_log_bytes,
                    )
                    suites_passed = len(passed_ok)
                    campaign["suites"] = partial_suites
                    campaign["aborted_attempts"] = aborted
                    campaign["orphans_total"] = orphans_total
                except (CampaignError, OSError, TypeError):
                    campaign["partial_receipt"] = "unreadable"
        except (
            OSError,
            ValueError,
            TypeError,
            AttributeError,
            KeyError,
            subprocess.SubprocessError,
            ProfileValidationError,
        ) as exc:
            cause = "campaign_io"
            print(f"verify: release-single-node: {type(exc).__name__}", file=sys.stderr)
        finally:
            cancel_ctrl.restore()

    # Dormancy is meaningful only for an intact profile. A missing suite, a
    # cancelled runner or an incomplete receipt must survive an open owner.
    complete = not cause and not suites_missing and (
        args.graph_only or suites_passed == suites_required
    )
    if graph.owners_open and complete:
        print(
            f"verify: release-single-node: dormant at {sha} — "
            f"{len(graph.owners_open)}/{graph.owners_expected} kept single-node owners remain open:",
            file=sys.stderr,
        )
        for bid, status in graph.owners_open:
            print(f"  - {bid} ({status})", file=sys.stderr)
        emit_log(
            sha=sha,
            profile=profile,
            manifest_digest=manifest_digest,
            bindings_digest=bindings_digest,
            declared_target=target_check.declared_target,
            target_class=target_check.target_class,
            host_target=target_check.host_target,
            owners_expected=graph.owners_expected,
            owners_reached=graph.owners_reached,
            owners_open=open_ids,
            transitive_scheduling_anomalies=graph.transitive_scheduling_anomalies,
            suites_required=suites_required,
            suites_passed=suites_passed,
            suites_missing=suites_missing,
            outcome="dormant_open_owners",
            mode=mode,
            campaign=campaign,
            refusal_cause="open_kept_owners",
            elapsed_ms=elapsed(),
        )
        return 3

    if not complete:
        cause = cause or "run_all_failed"
        print(
            f"verify: release-single-node: failed [{cause}] "
            f"(run_all_exit={campaign.get('exit')}, suites_passed={suites_passed}/{suites_required}, suites_missing={suites_missing})",
            file=sys.stderr,
        )
        emit_log(
            sha=sha,
            profile=profile,
            manifest_digest=manifest_digest,
            bindings_digest=bindings_digest,
            declared_target=target_check.declared_target,
            target_class=target_check.target_class,
            host_target=target_check.host_target,
            owners_expected=graph.owners_expected,
            owners_reached=graph.owners_reached,
            owners_open=open_ids,
            transitive_scheduling_anomalies=graph.transitive_scheduling_anomalies,
            suites_required=suites_required,
            suites_passed=suites_passed,
            suites_missing=suites_missing,
            outcome="failed",
            mode=mode,
            campaign=campaign,
            refusal_cause=cause,
            elapsed_ms=elapsed(),
        )
        return 1

    emit_log(
        sha=sha,
        profile=profile,
        manifest_digest=manifest_digest,
        bindings_digest=bindings_digest,
        declared_target=target_check.declared_target,
        target_class=target_check.target_class,
        host_target=target_check.host_target,
        owners_expected=graph.owners_expected,
        owners_reached=graph.owners_reached,
        owners_open=[],
        transitive_scheduling_anomalies=graph.transitive_scheduling_anomalies,
        suites_required=suites_required,
        suites_passed=suites_passed,
        suites_missing=0,
        outcome="graph_checked" if args.graph_only else "pass",
        mode=mode,
        campaign=campaign,
        refusal_cause=None,
        elapsed_ms=elapsed(),
    )
    return 0


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Single-node release profile verifier and FG-091 owner-graph checker."
    )
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--profile", default=DEFAULT_PROFILE)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument(
        "--bindings",
        type=Path,
        default=None,
        help="Reviewed suite bindings TSV (defaults to <manifest_stem>.bindings.tsv; refused as override in release mode).",
    )
    parser.add_argument("--profiles-registry", type=Path, default=None)
    parser.add_argument(
        "--compat-registry",
        type=Path,
        default=None,
        help="FG-090 compatibility ledger registry TSV (defaults to registries/compatibility_ledger.tsv; refused as override in release mode).",
    )
    parser.add_argument("--beads-jsonl", type=Path, default=None)
    parser.add_argument("--run-all", type=Path, default=None)
    parser.add_argument("--gate-bead", default=FG091_BEAD_ID)
    parser.add_argument("--sha", default=None)
    parser.add_argument(
        "--target",
        default=None,
        help="Declared target triple (e.g. x86_64-unknown-linux-gnu) or OS class (linux/macos/windows). Defaults to host target.",
    )
    parser.add_argument(
        "--host-target",
        default=None,
        help="Simulated executing host target for controlled diagnostic/unit tests (refused in release mode).",
    )
    parser.add_argument("--timeout", type=int, default=DEFAULT_SUITE_TIMEOUT)
    parser.add_argument(
        "--max-log-bytes",
        type=int,
        default=MAX_LOG,
        help=f"Finite log budget cap in bytes (1..{MAX_LOG}; refused as override in release mode).",
    )
    parser.add_argument("--diagnostic-fg", type=Path, help="Explicit prebuilt executable for --skip-prereqs only.")
    parser.add_argument("--diagnostic-sha256", help="Expected SHA-256 of --diagnostic-fg.")
    parser.add_argument(
        "--skip-prereqs",
        action="store_true",
        help="Skip license_gate/docs/constitution prerequisites (for isolated fixture runs).",
    )
    parser.add_argument(
        "--graph-only",
        action="store_true",
        help="Check manifest, registry, bindings, target applicability, and bead graph without executing run_all.sh.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    return run_lane(parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
