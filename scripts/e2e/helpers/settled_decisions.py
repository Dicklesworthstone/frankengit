"""Check the ratified OD-1 and OD-4 statements against the resolved workspace."""

import csv
import re
import sys
import tomllib
from pathlib import Path


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def check(root: Path) -> None:
    def statement(file, decision, *terms):
        # Match one ratification paragraph or table row. Earlier alternatives
        # preserved for historical context must not satisfy an amendment.
        paragraphs = (root / file).read_text().split("\n\n")
        blocks = [line for p in paragraphs for line in (p.splitlines() if p.startswith("|") else [p])]
        require(any(decision in block and all(t in block for t in terms) for block in blocks),
                f"{decision} inconsistent in {file}")
        # A current table row must not mask a stale version in a second
        # ratification (in particular, the integration profile's header).
        if decision == "Owner Decision OD-4":
            for block in blocks:
                if decision in block:
                    for name, version in (("stacker", "0.1.25"), ("psm", "0.1.32"), ("cc", "1.4.3")):
                        versions = re.findall(rf"\b{name}\s+(\d+\.\d+\.\d+)", block)
                        require(all(v == version for v in versions),
                                f"OD-4 inconsistent in {file} for {name}")

    def registry(name):
        lines = (root / "registries" / name).read_text().splitlines()
        rows = list(csv.DictReader((s for s in lines if not s.startswith("#")), delimiter="\t"))
        by_id = {row["id"]: row for row in rows}
        require(len(by_id) == len(rows), f"duplicate id in {name}")
        return by_id

    plan = "COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md"
    constitution = "docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md"
    integration = "docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md"
    gateway = "pure-Rust HTTP gateway"
    for file in ("README.md", constitution, plan, integration):
        statement(file, "Owner Decision OD-1", gateway, "2026-11-11", "Plan §47 D1")
        statement(file, "Owner Decision OD-4", "stacker 0.1.25", "psm 0.1.32", "DEP-262",
                  "cc 1.4.3", "DEP-182", "Plan §47 D4")
    statement(constitution, "Owner Decision OD-1", "without linking", "fastapi_rust")
    statement("docs/ADR-0011-WEB1-GATEWAY-FRAMEWORK.md", "Owner Decision OD-1",
              "Amendment", gateway, "is not linked")
    statement("docs/ADR-0013-WEB3-PRIMARY-WEB-UI.md", "Owner Decision OD-1",
              "Amendment", gateway, "embedded vanilla real-DOM browser UI")
    statement(plan, "Identifier disambiguation", "Plan D1", "canonical codec",
              "Plan D4", "pure-Rust DEFLATE", "OD-1", "OD-4")
    statement("AGENTS.md", "Owner Decision OD-4", "psm_s", "DEP-262", "DEP-182")

    packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
    require(not any(p["name"] in {"fastapi-rust", "fastapi-core"} for p in packages),
            "OD-1 unexpected fastapi dependency")
    chain = [("fsqlite-core", "0.4.10"), ("stacker", "0.1.25"), ("psm", "0.1.32"), ("cc", "1.4.3")]
    previous = None
    for name, version in chain:
        matches = [p for p in packages if p["name"] == name and p["version"] == version]
        require(len(matches) == 1, f"OD-4 unresolved {name} {version}")
        if previous:
            require(any(d == name or d.split()[:2] == [name, version]
                        for d in previous["dependencies"]), f"OD-4 missing edge to {name}")
        previous = matches[0]

    policy = registry("dependency_policy.tsv")
    for key, name in (("DEP-262", "psm"), ("DEP-182", "cc")):
        row = policy.get(key, {})
        require(row.get("crate_pattern") == name and row["status"] == "active"
                and row["decision"] == "allow_transitive_admitted_fsqlite"
                and "stack_stub" in row["ffi_policy"]
                and all(t in row["rationale"] for t in ("psm_0.1.32", "cc_1.4.3", "psm_s")),
                f"OD-4 inconsistent {key}")
    lanes = registry("verification_lanes.tsv")
    for lane in ("e2e", "proof", "lab-admission"):
        require(sum(r["command"] == f"./scripts/verify.sh {lane}" and r["status"] == "active"
                    for r in lanes.values()) == 1, f"missing or repeated active lane {lane}")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
