#!/usr/bin/env python3
"""Build the test programs of the required suites once, for all of them, and the
tools that those suites run.

The required suites build about 90 test programs in about 100 Cargo calls. On a busy
build fleet every call waits in the queue, and a refused one fails its suite
although no test ran. This command builds all programs in one job:

    rch exec --job --result-dir suite-programs --result-dest /abs/private/folder -- \\
        python3 -B scripts/e2e/helpers/suite_test_programs.py suite-programs

With FGE_TEST_PROGRAMS=/abs/private/folder/suite-programs, `cargo_test.py` runs
these programs instead of building its own. It takes a program only if

* every file that a build can read is byte for byte the one that was compiled,
* the compiler is the same, and
* the program itself has the recorded digest.

Anything else is an error, not a reason to use the program anyway. A target
that is not in the folder is built through Cargo as before.

A program that has the build job's path in it may contain tests that read files
below that path. It is taken only when the suite names the tests to run; a suite
that wants all of its tests gets a program built here.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

SCHEMA = 1
# What a build can read: manifests, crates, and the files that crates include.
# The build job checks this list against Cargo's own dependency files.
SOURCES = ("Cargo.toml", "Cargo.lock", "LICENSE", "rust-toolchain.toml", ".cargo", "crates", "tools",
           "registries", "docs", "tests")
MAX_INDEX = 16 * 1024 * 1024
# A target that a suite no longer uses, or one that is missing here, costs time
# and changes no result.
TARGETS = {
    "fgit-admission": "forge_merge_races pinned_snapshot_toctou planted_bypasses policy_snapshot_replay"
                      " receive_admission_adversarial receive_disconnect_and_race",
    "fgit-agent": "agent_adversarial broker ecc_independence",
    "fgit-atp-git": "bounded_limits_refusals payload_and_summary_refusals",
    "fgit-authority": "fault_campaign",
    "fgit-authority-fsqlite": "cancellation_error_probe cancellation_matrix checkpoint_under_load"
                              " crash_equivalence engine_conformance envelope_law_independent fault_conformance"
                              " lifecycle process_quiescence resource_ceilings retry_law_independent",
    "fgit-chronicle": "live_capsule_freeze recovery_rules",
    "fgit-crypto": "key_abuse sealing",
    "fgit-deflate": "loose_object_differential",
    "fgit-doc": "suite",
    "fgit-forge": "webhook_ssrf_corpus",
    "fgit-git-object": "adversarial_refusal differential_oracle notes_differential",
    "fgit-identity": "account_security auth_adversarial_oauth auth_adversarial_passkey"
                     " auth_adversarial_rate_limit auth_adversarial_recovery auth_adversarial_sessions",
    "fgit-lab": "crypto_key_abuse dpor_authority",
    "fgit-node": "--lib hidden_ref_policy_end_to_end receivepack_adversarial_races",
    "fgit-object-fabric": "artifact_planted_negatives fabric_fault_suite lfs_storage",
    "fgit-pack": "bombs_reader differential_oracle fuzz_deterministic writer_roundtrip",
    "fgit-policy": "break_glass_evidence reference_profile rollout_tests vocabulary_matrix",
    "fgit-projection": "--lib projection_crash_rebuild projection_substrate_campaign",
    "fgit-raptorq": "unrecoverable_region",
    "fgit-release": "release_attempt_runner source_and_key_boundary",
    "fgit-repair": "gc_epoch recovery_report scrub_scheduler",
    "fgit-resource": "obligation_kinds",
    "fgit-runner": "hostile_corpus reuse reuse_campaign settlement sparse_workspace workflow_conditions"
                   " workflow_coordinator workflow_execution",
    "fgit-runtime": "--lib live_outcomes live_supervised_node no_dependency_drift no_test_only_cx"
                    " runtime_lifecycle_evidence",
    "fgit-schema": "--lib workflow workflow_block_scalars workflow_conditions workflow_literal_scripts workflow_spans",
    "fgit-treefs": "crash_matrix export_budgets export_crash_driver export_differential"
                   " resource_ceiling_inventory submodule_nondelegation",
    "fgit-wire": "receivepack_adversarial receivepack_differential receivepack_limits_propagation"
                 " receivepack_push_differential shallow_partial_corpus submodule_gitlink uploadpack_differential",
}
# Ordinary programs that suites start with files of their own (`fge_cargo_bin`).
PROGRAMS = {
    "fgit-registry-check": "fgit-registry-check",
    "fgit-schema": "fgit-schema-gen fgit-workflow",
}


def require(condition, message):
    if not condition:
        raise ValueError(f"prepared test programs: {message}")


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def sources(root):
    """The digest of every file that a build can read, by its path in `root`."""
    found = {}
    for name in SOURCES:
        top = root / name
        if top.is_file() and not top.is_symlink():
            found[name] = digest(top)
        for folder, folders, files in os.walk(top):
            folders[:] = sorted(d for d in folders if d != "__pycache__")
            for entry in [*files, *(d for d in folders if (Path(folder) / d).is_symlink())]:
                path = Path(folder) / entry
                key = str(path.relative_to(root))
                if path.is_symlink():
                    found[key] = f"link:{os.readlink(path)}"
                elif path.is_file():
                    found[key] = digest(path)
    return found


def source_digest(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def unlisted_inputs(root, target):
    """Files of this source tree that rustc read although SOURCES does not name them."""
    lists = [path for path in target.rglob("*.d") if path.is_file()]
    require(lists, "the build left no dependency files")
    found = set()
    for path in lists:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            # "crates/a/src/lib.rs:" on its own line is one input. Spaces are escaped.
            if line.endswith(":") and not line.startswith("#"):
                name = Path(line[:-1].replace("\\ ", " "))
                name = Path(os.path.normpath(root / name))
                if name.is_relative_to(root) and not name.is_relative_to(target):
                    name = name.relative_to(root)
                    if name.parts[0] not in SOURCES:
                        found.add(str(name))
    return sorted(found)


def find(folder, root, package, wanted, compiler, named_tests):
    """The prepared programs for `wanted`, or None if they have to be built."""
    if not folder:
        return None
    folder = Path(folder)
    require(folder.is_absolute() and not folder.is_symlink() and folder.is_dir(),
            "FGE_TEST_PROGRAMS must name an absolute folder")
    index = folder / "programs.json"
    require(index.is_file() and index.stat().st_size <= MAX_INDEX, "missing or oversized programs.json")
    data = json.loads(index.read_text(encoding="utf-8"))
    require(data["schema"] == SCHEMA, "unknown schema")
    rows = {(row["package"], row["kind"], row["name"]): row for row in data["programs"]}
    require(len(rows) == len(data["programs"]), "a target is listed twice")
    require(data["compiler"] == compiler, "they were built by another compiler")
    require(source_digest(data["sources"]) == data["source_digest"], "the source list was changed")
    here = sources(root)
    other = sorted(p for p in here.keys() | data["sources"].keys() if here.get(p) != data["sources"].get(p))
    require(not other, f"they were built from another source; {len(other)} files differ, first {other[:1]}")
    if any((package, kind, name) not in rows for kind, name in wanted):
        return None
    if not named_tests and any(rows[package, kind, name]["build_path"] for kind, name in wanted):
        return None
    programs = []
    for kind, name in wanted:
        row = rows[package, kind, name]
        require(re.fullmatch(r"[a-z0-9_-]+", row["file"]), "invalid file name")
        path = folder / row["file"]
        require(path.is_file() and not path.is_symlink() and os.access(path, os.X_OK),
                f"{row['file']} is missing or not executable")
        require(digest(path) == row["sha256"], f"{row['file']} was changed after the build")
        programs.append(path)
    return programs


def build(root, out):
    """Build each package on its own, as the suites do, so features are the same."""
    require(re.fullmatch(r"[a-z0-9-]+", out.name) and out.parent == root, "the output is a new folder in the source tree")
    out.mkdir(mode=0o700)
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never", CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_TEST_DEBUG="0", CARGO_PROFILE_DEV_STRIP="symbols", CARGO_PROFILE_TEST_STRIP="symbols")
    if not shutil.which("cargo"):
        env["PATH"] = f"{Path.home() / '.cargo/bin'}:{env['PATH']}"
    target = Path(os.path.abspath(root / env.get("CARGO_TARGET_DIR", "target")))
    paths = [os.fsencode(root / "crates"), os.fsencode(target)]
    before = sources(root)
    compiler = subprocess.run(["rustc", "-vV"], env=env, cwd=root, stdout=subprocess.PIPE, check=True).stdout.decode()
    programs, failed = [], []
    wanted = [("test", package, names.split()) for package, names in sorted(TARGETS.items())]
    wanted += [("build", package, names.split()) for package, names in sorted(PROGRAMS.items())]
    for command, package, names in wanted:
        tests = command == "test"
        words = [word for name in names
                 for word in (["--lib"] if name == "--lib" else ["--test" if tests else "--bin", name])]
        begun = time.monotonic()
        done = subprocess.run(["cargo", command, "--locked", *(["--no-run"] if tests else []),
                               "--message-format=json-render-diagnostics", "-p", package, *words],
                              env=env, cwd=root, stdout=subprocess.PIPE)
        built = 0
        for line in done.stdout.splitlines():
            row = json.loads(line) if line.startswith(b"{") else {}
            if row.get("reason") != "compiler-artifact" or not row.get("executable") or row["profile"]["test"] is not tests:
                continue
            kind, name = row["target"]["kind"][0], row["target"]["name"]
            file = f"{package}-{kind}-{name}"
            shutil.copy(row["executable"], out / file)
            content = (out / file).read_bytes()
            programs.append(dict(package=package, kind=kind, name=name, file=file, sha256=digest(out / file),
                                 build_path=any(path in content for path in paths)))
            built += 1
        print(f"{package}: exit {done.returncode}, {built} of {len(names)} programs, {time.monotonic() - begun:.0f} s", flush=True)
        if done.returncode or built != len(names):
            failed.append(package)
    require(sources(root) == before, "a build changed its own source")
    require(not failed, f"not built: {failed}")
    unlisted = unlisted_inputs(root, target)
    require(not unlisted, f"SOURCES must also name {unlisted[:5]}")
    data = dict(schema=SCHEMA, compiler=compiler, source_digest=source_digest(before), sources=before,
                profile={k: v for k, v in env.items() if k.startswith("CARGO_PROFILE_")}, programs=programs)
    (out / "programs.json").write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    print(f"{len(programs)} programs, source {data['source_digest']}, with the build path:",
          *(row["file"] for row in programs if row["build_path"]))


if __name__ == "__main__":
    # An option is a mistake here, not the name of a folder to build into.
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        sys.exit("usage: suite_test_programs.py <new folder name in the source tree>")
    build(Path(__file__).resolve().parents[3], Path(__file__).resolve().parents[3] / sys.argv[1])
