#!/usr/bin/env python3
"""Unit tests for `scripts/verify_upgrade.py` (`frankengit-root-doctrine-x2mv.4.62`).

Exercises:
1. FGC1 frame parsing and exact 2-byte `schema_major` mutation (preserving magic,
   codec version, domain, family, minor, and payload bytes identically).
2. `plant_future_major_in_authority_db` updating both `fgit_head_slot` and
   `fgit_version_issuance` consistently and refusing missing/malformed frames.
3. Production `CanonicalBody` family extraction (literal, constant-aliased, and
   macro-generated families while ignoring `#[cfg(test)]` and `tests/`).
4. Schema major-version diffing:
   - undeclared `SCHEMA_MAJOR` change FAILS CLOSED (`undeclared_schema_major_change`);
   - declared `SCHEMA_MAJOR` change PASSES and surfaces exact `upgrade_class`
     (`compatible`, `migrate-forward`, `refuse-older`) in the receipt;
   - invalid `upgrade_class` in policy FAILS CLOSED (`invalid_upgrade_policy`).
5. Same-SHA refusal (`same_sha_refused`, exit 2) paired with distinct-SHA acceptance.
"""

from __future__ import annotations

import json
import sqlite3
import struct
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import verify_upgrade as vu  # noqa: E402


def encode_fgc1(
    domain: str,
    family: str,
    schema_major: int,
    schema_minor: int,
    payload: bytes,
    codec_major: int = 1,
    codec_minor: int = 0,
) -> bytes:
    dom_b = domain.encode("utf-8")
    fam_b = family.encode("utf-8")
    return (
        b"FGC1"
        + struct.pack(">HH", codec_major, codec_minor)
        + struct.pack(">I", len(dom_b))
        + dom_b
        + struct.pack(">I", len(fam_b))
        + fam_b
        + struct.pack(">HHI", schema_major, schema_minor, len(payload))
        + payload
    )


class VerifyUpgradeUnitTests(unittest.TestCase):
    def test_fgc1_parse_and_future_major_mutation_preserves_all_other_bytes(self) -> None:
        payload = b"\x01\x02\x03frankengit-canonical-payload"
        frame = encode_fgc1("frankengit/authority-head/v1", "authority-head", 1, 0, payload)
        hdr = vu.parse_fgc1_frame(frame)
        self.assertEqual(hdr.codec_major, 1)
        self.assertEqual(hdr.codec_minor, 0)
        self.assertEqual(hdr.domain, "frankengit/authority-head/v1")
        self.assertEqual(hdr.schema_family, "authority-head")
        self.assertEqual(hdr.schema_major, 1)
        self.assertEqual(hdr.schema_minor, 0)
        self.assertEqual(hdr.payload_len, len(payload))

        mutated = vu.mutate_fgc1_schema_major(frame, 99)
        self.assertEqual(len(mutated), len(frame))
        mut_hdr = vu.parse_fgc1_frame(mutated)
        self.assertEqual(mut_hdr.schema_major, 99)
        self.assertEqual(mut_hdr.schema_minor, 0)
        self.assertEqual(mut_hdr.domain, hdr.domain)
        self.assertEqual(mut_hdr.schema_family, hdr.schema_family)
        self.assertEqual(mutated[mut_hdr.payload_offset :], payload)

        with self.assertRaises(vu.UpgradeCampaignError) as ctx:
            vu.parse_fgc1_frame(b"NOPE1234567890")
        self.assertEqual(ctx.exception.cause, "invalid_fgc1_magic")

    def test_plant_future_major_updates_head_slot_and_matching_issuance(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fg-upgrade-unit-db-") as tmp:
            node_dir = Path(tmp)
            db_path = node_dir / "authority.fsqlite"
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE fgit_head_slot (head_key BLOB PRIMARY KEY, token BLOB, generation INTEGER, body_bytes BLOB)"
            )
            conn.execute(
                "CREATE TABLE fgit_version_issuance (token BLOB PRIMARY KEY, issued_seq INTEGER, head_key BLOB, generation INTEGER, body_bytes BLOB)"
            )
            frame = encode_fgc1("frankengit/authority-head/v1", "authority-head", 1, 0, b"payload-bytes")
            conn.execute(
                "INSERT INTO fgit_head_slot VALUES (?, ?, ?, ?)",
                (b"head-key", b"tok-1", 1, sqlite3.Binary(frame)),
            )
            conn.execute(
                "INSERT INTO fgit_version_issuance VALUES (?, ?, ?, ?, ?)",
                (b"tok-1", 1, b"head-key", 1, sqlite3.Binary(frame)),
            )
            conn.commit()
            conn.close()

            meta = vu.plant_future_major_in_authority_db(node_dir, 99)
            self.assertEqual(meta, {"family": "authority-head", "original_major": 1, "planted_major": 99})

            conn = sqlite3.connect(str(db_path))
            slot_bytes = bytes(conn.execute("SELECT body_bytes FROM fgit_head_slot").fetchone()[0])
            iss_bytes = bytes(conn.execute("SELECT body_bytes FROM fgit_version_issuance").fetchone()[0])
            conn.close()
            self.assertEqual(slot_bytes, iss_bytes)
            self.assertEqual(vu.parse_fgc1_frame(slot_bytes).schema_major, 99)

    def test_schema_family_extractor_and_major_diff_fail_closed_when_undeclared(self) -> None:
        old_sources = {
            "crates/fgit-codec/src/schema.rs": """
                impl CanonicalBody for RepositoryAuthorityHeadBody {
                    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/authority-head/v1");
                    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("authority-head");
                    const SCHEMA_MAJOR: u16 = 1;
                    const SCHEMA_MINOR: u16 = 0;
                }
                #[cfg(test)]
                mod tests {
                    impl CanonicalBody for FakeTestOnly {
                        const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("test-only-ignored");
                        const SCHEMA_MAJOR: u16 = 9;
                        const SCHEMA_MINOR: u16 = 0;
                    }
                }
            """,
            "crates/fgit-compaction/src/record.rs": """
                pub const COMPACTION_SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("compaction-record");
                pub const COMPACTION_SCHEMA_MAJOR: u16 = 1;
                pub const COMPACTION_SCHEMA_MINOR: u16 = 0;
                impl CanonicalBody for CompactionRecord {
                    const SCHEMA_FAMILY: SchemaFamily = COMPACTION_SCHEMA_FAMILY;
                    const SCHEMA_MAJOR: u16 = COMPACTION_SCHEMA_MAJOR;
                    const SCHEMA_MINOR: u16 = COMPACTION_SCHEMA_MINOR;
                }
            """,
        }
        new_sources_bumped = {
            "crates/fgit-codec/src/schema.rs": old_sources["crates/fgit-codec/src/schema.rs"].replace(
                "const SCHEMA_MAJOR: u16 = 1;",
                "const SCHEMA_MAJOR: u16 = 2;",
            ),
            "crates/fgit-compaction/src/record.rs": old_sources["crates/fgit-compaction/src/record.rs"],
        }

        old_fams = vu.extract_canonical_families_from_sources(old_sources)
        new_fams = vu.extract_canonical_families_from_sources(new_sources_bumped)
        self.assertNotIn("test-only-ignored", old_fams)
        self.assertEqual(old_fams["authority-head"]["majors"], [1])
        self.assertEqual(old_fams["compaction-record"]["majors"], [1])
        self.assertEqual(new_fams["authority-head"]["majors"], [2])

        # Refused twin: undeclared SCHEMA_MAJOR bump MUST fail closed!
        empty_policy = {"major_transitions": [], "rollback_rules": {"compatible": "ok"}}
        with self.assertRaises(vu.UpgradeCampaignError) as ctx:
            vu.diff_canonical_families(old_fams, new_fams, empty_policy)
        self.assertEqual(ctx.exception.cause, "undeclared_schema_major_change")

        # Permitted twin: explicit upgrade_class declaration passes and surfaces in receipt!
        declared_policy = {
            "major_transitions": [
                {
                    "family": "authority-head",
                    "from_major": 1,
                    "to_major": 2,
                    "upgrade_class": "refuse-older",
                    "rationale": "Test breaking major bump",
                }
            ],
            "rollback_rules": {"refuse-older": "Old binary refuses with exit 2"},
        }
        diff = vu.diff_canonical_families(old_fams, new_fams, declared_policy)
        self.assertEqual(len(diff["major_changes"]), 1)
        self.assertEqual(diff["major_changes"][0]["family"], "authority-head")
        self.assertEqual(diff["major_changes"][0]["upgrade_class"], "refuse-older")
        self.assertEqual(diff["effective_upgrade_class"], "refuse-older")

        # Invalid upgrade class refused fail-closed.
        bad_policy = {
            "major_transitions": [
                {"family": "authority-head", "from_major": 1, "to_major": 2, "upgrade_class": "yolo"}
            ]
        }
        with self.assertRaises(vu.UpgradeCampaignError) as bad_ctx:
            vu.diff_canonical_families(old_fams, new_fams, bad_policy)
        self.assertEqual(bad_ctx.exception.cause, "invalid_upgrade_policy")

        # Refused twin: undeclared family removal MUST fail closed.
        reduced_fams = {"authority-head": old_fams["authority-head"]}
        with self.assertRaises(vu.UpgradeCampaignError) as rm_ctx:
            vu.diff_canonical_families(old_fams, reduced_fams, empty_policy)
        self.assertEqual(rm_ctx.exception.cause, "undeclared_schema_family_removal")

        # Permitted twin: explicitly declared family removal passes and lifts upgrade class.
        declared_rm_policy = {
            "major_transitions": [],
            "removed_families": [
                {
                    "family": "compaction-record",
                    "upgrade_class": "refuse-older",
                    "rationale": "Test declared removal",
                }
            ],
            "rollback_rules": {"refuse-older": "Old binary refuses with exit 2"},
        }
        rm_diff = vu.diff_canonical_families(old_fams, reduced_fams, declared_rm_policy)
        self.assertEqual(len(rm_diff["removed_families"]), 1)
        self.assertEqual(rm_diff["effective_upgrade_class"], "refuse-older")

    def test_schema_family_extractor_handles_midfile_cfg_test_scoped_consts_and_macros(self) -> None:
        sources = {
            "crates/fgit-a/src/a.rs": """
                const LOCAL_MAJOR: u16 = 3;
                #[cfg(test)]
                fn helper_only_for_tests() {
                    let s = "brace } inside string";
                    let _ = s;
                }
                impl CanonicalBody for AfterTestHelper {
                    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("after-cfg-test");
                    const SCHEMA_MAJOR: u16 = LOCAL_MAJOR;
                    const SCHEMA_MINOR: u16 = 0;
                }
            """,
            "crates/fgit-b/src/b.rs": """
                const LOCAL_MAJOR: u16 = 1;
                macro_rules! decoy {
                    ($t:ident, $d:literal, $f:literal) => {
                        let _ = ($d, $f);
                    };
                }
                decoy!(NotACanonicalBody, "domain", "decoy-family-must-be-ignored");

                macro_rules! frame {
                    ($name:ident, $family:literal) => {
                        frame!($name, $family, 1);
                    };
                    ($name:ident, $family:literal, $major:literal) => {
                        struct $name(Vec<u8>);
                        impl CanonicalBody for $name {
                            const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static($family);
                            const SCHEMA_MAJOR: u16 = $major;
                            const SCHEMA_MINOR: u16 = 0;
                        }
                    };
                }
                frame!(V1Frame, "macro-versioned-family");
                frame!(V4Frame, "macro-versioned-family", 4);

                impl CanonicalBody for ScopedBody {
                    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("scoped-const-family");
                    const SCHEMA_MAJOR: u16 = LOCAL_MAJOR;
                    const SCHEMA_MINOR: u16 = 2;
                }
            """,
        }
        fams = vu.extract_canonical_families_from_sources(sources)
        self.assertIn("after-cfg-test", fams)
        self.assertEqual(fams["after-cfg-test"]["majors"], [3])
        self.assertIn("scoped-const-family", fams)
        self.assertEqual(fams["scoped-const-family"]["majors"], [1])
        self.assertEqual(fams["scoped-const-family"]["minors"], [2])
        self.assertNotIn("decoy-family-must-be-ignored", fams)
        self.assertEqual(fams["macro-versioned-family"]["majors"], [1, 4])

    def test_same_sha_invocation_refuses_exit_2(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        rc = vu.main(["--repo-root", str(repo_root), "--old-sha", "HEAD", "--new-sha", "HEAD"])
        self.assertEqual(rc, 2)

    def test_live_workspace_schema_policy_diff_succeeds_for_baseline_to_head(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        policy = json.loads((repo_root / "scripts" / "upgrade_schema_policy.json").read_text(encoding="utf-8"))
        old_sha = vu.run_cmd(
            ["git", "rev-parse", "--verify", f"{policy['default_old_sha']}^{{commit}}"], cwd=repo_root
        ).stdout.strip()
        new_sha = vu.run_cmd(["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=repo_root).stdout.strip()
        self.assertNotEqual(old_sha, new_sha)
        old_fams = vu.extract_canonical_families_at_sha(repo_root, old_sha)
        new_fams = vu.extract_canonical_families_at_sha(repo_root, new_sha)
        self.assertGreaterEqual(len(old_fams), 30)
        self.assertGreaterEqual(len(new_fams), 30)
        self.assertIn("authority-head", old_fams)
        self.assertIn("authority-head", new_fams)
        diff = vu.diff_canonical_families(old_fams, new_fams, policy)
        self.assertIn(diff["effective_upgrade_class"], vu.VALID_UPGRADE_CLASSES)

    def test_storage_feature_audit_passes_on_live_workspace_and_fails_on_planted_undeclared_file_kind(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        policy = json.loads((repo_root / "scripts" / "upgrade_schema_policy.json").read_text(encoding="utf-8"))
        discovered = vu.extract_storage_file_kinds_from_workspace(repo_root)
        self.assertIn("segments", discovered["paths"])
        self.assertIn("compacted", discovered["paths"])
        self.assertIn("dedup_pool_binding.fgdp", discovered["paths"])
        self.assertIn("webhooks", discovered["paths"])
        self.assertIn("notifications", discovered["paths"])
        self.assertIn("maintenance", discovered["paths"])
        self.assertIn("projections", discovered["paths"])
        self.assertIn("object-publication-v1.lock", discovered["paths"])
        self.assertIn("received-pack-cache", discovered["paths"])
        self.assertIn("batch-segments-v1", discovered["known_features"])
        self.assertIn("compacted-generation-v1", discovered["known_features"])
        self.assertIn("dedup-pool-v1", discovered["known_features"])

        audit = vu.audit_storage_features_policy(discovered, policy)
        self.assertEqual(audit["status"], "pass")

        # Planted negative 1 (fgit-object-fabric literal, Path::new, and format!):
        planted_sources = {
            "crates/fgit-object-fabric/src/local_planted_tier.rs": """
                fn tier_dir(&self) -> PathBuf {
                    self.root.join("planted-pack-v99")
                }
                fn tier_fmt(&self, id: u32) -> PathBuf {
                    Path::new(&self.root).join("planted-path-new-v99")
                }
                fn tier_dyn(&self, id: u32) -> PathBuf {
                    self.root.join(format!("planted-fmt-v99-{id}"))
                }
            """,
        }
        planted_discovered = vu.extract_storage_file_kinds_from_sources(planted_sources)
        self.assertIn("planted-pack-v99", planted_discovered["paths"])
        self.assertIn("planted-path-new-v99", planted_discovered["paths"])
        self.assertIn("planted-fmt-v99-{id}", planted_discovered["paths"])
        with self.assertRaises(vu.UpgradeCampaignError) as ctx:
            vu.audit_storage_features_policy(planted_discovered, policy)
        self.assertEqual(ctx.exception.cause, "undeclared_storage_feature_file_kind")
        self.assertIn("planted-pack-v99", ctx.exception.message)
        self.assertIn("crates/fgit-object-fabric/src/local_planted_tier.rs", ctx.exception.message)

        # Permitted twin 1: declaring all three passes cleanly.
        twin_policy = json.loads(json.dumps(policy))
        twin_policy["storage_features"].append(
            {
                "feature": "planted-pack-v99",
                "upgrade_class": "refuse-older",
                "oldest_release": "9.9.0",
                "paths": ["planted-pack-v99", "planted-path-new-v99", "planted-fmt-v99-{id}"],
            }
        )
        twin_audit = vu.audit_storage_features_policy(planted_discovered, twin_policy)
        self.assertEqual(twin_audit["status"], "pass")

        # Planted negative 2 (fgit-node storage_root): undeclared file kind written
        # from fgit-node MUST fail closed naming the exact fgit-node source file.
        planted_node_sources = {
            "crates/fgit-node/src/planted_sidecar.rs": """
                fn sidecar(&self) -> PathBuf {
                    self.config.storage_root.join("planted-node-sidecar-v99")
                }
            """,
        }
        planted_node_discovered = vu.extract_storage_file_kinds_from_sources(planted_node_sources)
        with self.assertRaises(vu.UpgradeCampaignError) as node_ctx:
            vu.audit_storage_features_policy(planted_node_discovered, policy)
        self.assertEqual(node_ctx.exception.cause, "undeclared_storage_feature_file_kind")
        self.assertIn("planted-node-sidecar-v99", node_ctx.exception.message)
        self.assertIn("crates/fgit-node/src/planted_sidecar.rs", node_ctx.exception.message)

        # Permitted twin 2: declaring it as compatible in policy passes cleanly.
        node_twin_policy = json.loads(json.dumps(policy))
        node_twin_policy["compatible_storage_paths"].append(
            {
                "path": "planted-node-sidecar-v99",
                "upgrade_class": "compatible",
                "rationale": "Test declared compatible sidecar",
            }
        )
        node_twin_audit = vu.audit_storage_features_policy(planted_node_discovered, node_twin_policy)
        self.assertEqual(node_twin_audit["status"], "pass")


if __name__ == "__main__":
    unittest.main()
