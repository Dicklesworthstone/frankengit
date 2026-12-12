#!/usr/bin/env python3
"""Single-node release profile lane and FG-091 owner-graph checker (frankengit-epic-zy8q.56).

Validates:
  1. `registries/release_profiles.tsv` (exact schema, dispositions, non-claims).
  2. `scripts/e2e/manifests/<profile>.tsv` (exact schema, derived suite IDs, no duplicates).
  3. Read-only bead-graph set equality between FG-091 (`frankengit-fg091-release-gate-vem2`)
     blocking dependencies, `registries/release_profiles.tsv`, and the manifest's required
     owner set — catching detached, substituted, tombstoned, duplicate, and unexpected owners
     each with its own typed refusal cause.
  4. Executes prerequisite lanes (license gate, docs, constitution) and
     `scripts/e2e/run_all.sh --profile <profile>`, exiting 3 with every open kept owner
     listed only after successful suite checks, and exiting 0 only when every kept owner
     is closed and every required suite passes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from single_node_campaign import CampaignError, execute, read_records, MAX_RECEIPT

FG091_BEAD_ID = "frankengit-fg091-release-gate-vem2"
DEFAULT_PROFILE = "single-node"
REGISTRY_HEADER = "# franken-registry-v1"
RELEASE_PROFILES_COLUMNS = ["profile", "owner_bead", "disposition", "non_claim"]
VALID_DISPOSITIONS = {"kept", "excluded"}
VALID_CLASSIFICATIONS = {"required", "optional"}


class ProfileValidationError(Exception):
    """Typed failure during manifest, registry, or owner-graph validation."""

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
class GraphCheckResult:
    owners_expected: int
    owners_reached: int
    owners_open: list[tuple[str, str]]
    kept_owners: list[str]
    excluded_owners: list[str]


def derive_suite_id(script_path: str) -> str:
    """Derive the full-corpus suite ID identically to `ra_script_id` in run_all.sh."""
    rel = script_path
    if rel.startswith("scripts/e2e/"):
        rel = rel[len("scripts/e2e/") :]
    if rel.endswith(".sh"):
        rel = rel[:-3]
    return rel.replace("/", "-")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_release_profiles(path: Path, profile: str) -> list[ProfileOwnerRow]:
    if not path.is_file():
        raise ProfileValidationError(
            "missing_release_profiles_registry",
            f"release profiles registry not found: {path}",
        )
    lines = path.read_text(encoding="utf-8").splitlines()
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
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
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


def load_beads_jsonl(path: Path) -> dict[str, dict]:
    if not path.is_file():
        raise ProfileValidationError(
            "missing_beads_jsonl",
            f"beads JSONL not found: {path}",
        )
    issues: dict[str, dict] = {}
    with path.open("r", encoding="utf-8") as handle:
        for lineno, raw in enumerate(handle, start=1):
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

    return GraphCheckResult(
        owners_expected=len(kept_set),
        owners_reached=len(kept_set & seen_gate_blockers),
        owners_open=owners_open,
        kept_owners=sorted(kept_set),
        excluded_owners=sorted(excluded_set),
    )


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
        "owners_expected": owners_expected,
        "owners_reached": owners_reached,
        "owners_open": owners_open,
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
    profiles_path = (
        args.profiles_registry.resolve()
        if args.profiles_registry
        else repo_root / "registries" / "release_profiles.tsv"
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
    manifest_digest = sha256_file(manifest_path) if manifest_path.is_file() else "missing"

    def elapsed() -> int:
        return int((time.monotonic() - started) * 1000)

    # 1. Prerequisite lanes (license_gate, docs, constitution).
    if not args.skip_prereqs and not args.graph_only:
        prereqs = [
            ("license_gate", [str(repo_root / "scripts" / "license_gate.sh")]),
            ("docs", [str(repo_root / "scripts" / "verify.sh"), "--no-artifact", "docs"]),
            (
                "constitution",
                [str(repo_root / "scripts" / "verify.sh"), "--no-artifact", "constitution"],
            ),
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
                    owners_expected=0,
                    owners_reached=0,
                    owners_open=[],
                    suites_required=0,
                    suites_passed=0,
                    suites_missing=0,
                    outcome="failed",
                    refusal_cause=f"prerequisite_{name}_failed",
                    elapsed_ms=elapsed(),
                )
                return 1

    # 2. Parse registry, manifest, and beads JSONL and enforce exact owner-graph equality.
    try:
        profile_rows = parse_release_profiles(profiles_path, profile)
        manifest_rows = parse_manifest(manifest_path)
        beads = load_beads_jsonl(beads_path)
        graph = verify_owner_graph(
            profile_rows, manifest_rows, beads, gate_bead_id=args.gate_bead
        )
    except ProfileValidationError as exc:
        print(
            f"verify: release-single-node: refusal [{exc.cause}]: {exc.message}",
            file=sys.stderr,
        )
        emit_log(
            sha=sha,
            profile=profile,
            manifest_digest=manifest_digest,
            owners_expected=0,
            owners_reached=0,
            owners_open=[],
            suites_required=0,
            suites_passed=0,
            suites_missing=0,
            outcome="refused",
            refusal_cause=exc.cause,
            elapsed_ms=elapsed(),
        )
        return 1

    required_rows = [r for r in manifest_rows if r.classification == "required"]
    suites_required = len(required_rows)
    suites_passed = 0
    missing = [r.suite_id for r in required_rows if not (repo_root / r.script_path).is_file()]
    suites_missing = len(missing)
    mode = "graph_only" if args.graph_only else "diagnostic" if args.skip_prereqs else "release"
    campaign = {"missing": missing, "optional": [r.suite_id for r in manifest_rows
                                                if r.classification == "optional"]}
    open_ids = [bid for bid, _ in graph.owners_open]
    cause = "manifest_missing" if missing else None
    if not args.graph_only:
        # Require the real discovery set before preparing an executable. A
        # renamed script can be both missing and unregistered in one run.
        try:
            proc = subprocess.run([run_all_path, "--profile", profile, "--list"],
                                  cwd=repo_root, capture_output=True, text=True, timeout=60)
            sys.stderr.write(proc.stderr)
            if "unregistered:[" in proc.stderr and "unregistered:[]" not in proc.stderr:
                cause = "manifest_unregistered"
            elif not missing:
                selected = [line.split("\t", 1)[0] for line in proc.stdout.splitlines()]
                if proc.returncode or sorted(selected) != sorted(r.suite_id for r in required_rows):
                    cause = "manifest_discovery"
                elif mode == "release" and (args.run_all or args.manifest or args.profiles_registry
                                            or args.beads_jsonl or args.gate_bead != FG091_BEAD_ID
                                            or profile != DEFAULT_PROFILE):
                    cause = "release_input_override"
                else:
                    execute(repo_root, run_all_path, args, manifest_rows, sha, campaign)
                    if sha256_file(manifest_path) != manifest_digest:
                        cause = "manifest_changed"
                    else:
                        suites_passed = suites_required
        except CampaignError as exc:
            cause = str(exc)
            if cause == "run_all_failed" and "receipt_sha256" in campaign:
                # Partial dispositions are diagnostic only. Do not turn a
                # malformed or stale terminal into any successful execution.
                try:
                    records, _ = read_records(Path(campaign["receipt"]), MAX_RECEIPT)
                    suites_passed = len({r["script_id"] for r in records
                                         if r.get("kind") == "suite_script" and
                                         r.get("disposition") == "ok" and "script_id" in r}
                                        & {r.suite_id for r in required_rows})
                except (CampaignError, OSError, TypeError):
                    campaign["partial_receipt"] = "unreadable"
        except (OSError, ValueError, TypeError, AttributeError, KeyError, subprocess.SubprocessError) as exc:
            cause = "campaign_io"
            print(f"verify: release-single-node: {type(exc).__name__}", file=sys.stderr)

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
            owners_expected=graph.owners_expected,
            owners_reached=graph.owners_reached,
            owners_open=open_ids,
            suites_required=suites_required,
            suites_passed=suites_passed,
            suites_missing=suites_missing,
            outcome="dormant_open_owners",
            mode=mode, campaign=campaign,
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
            owners_expected=graph.owners_expected,
            owners_reached=graph.owners_reached,
            owners_open=open_ids,
            suites_required=suites_required,
            suites_passed=suites_passed,
            suites_missing=suites_missing,
            outcome="failed",
            mode=mode, campaign=campaign,
            refusal_cause=cause,
            elapsed_ms=elapsed(),
        )
        return 1

    emit_log(
        sha=sha,
        profile=profile,
        manifest_digest=manifest_digest,
        owners_expected=graph.owners_expected,
        owners_reached=graph.owners_reached,
        owners_open=[],
        suites_required=suites_required,
        suites_passed=suites_passed,
        suites_missing=0,
        outcome="graph_checked" if args.graph_only else "pass",
        mode=mode, campaign=campaign,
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
    parser.add_argument("--profiles-registry", type=Path, default=None)
    parser.add_argument("--beads-jsonl", type=Path, default=None)
    parser.add_argument("--run-all", type=Path, default=None)
    parser.add_argument("--gate-bead", default=FG091_BEAD_ID)
    parser.add_argument("--sha", default=None)
    parser.add_argument("--timeout", type=int, default=1800)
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
        help="Check manifest, registry, and bead graph without executing run_all.sh.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    return run_lane(parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
