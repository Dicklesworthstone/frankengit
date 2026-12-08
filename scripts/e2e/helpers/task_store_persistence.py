#!/usr/bin/env python3
"""Real-binary E2E campaign for frankengit-audit-agent-task-store-xcu9.

Drives prebuilt `fg` and real `br 0.7.6` against persisted SHA-1 and SHA-256
OneNode repositories, private temporary `.beads` trackers, and private native
`task.journal` stores. Never touches the repository's own `.beads` directory.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

E2E_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(E2E_ROOT))
sys.path.insert(0, str(E2E_ROOT / "helpers"))
from patch_smoke import loose  # noqa: E402
from source_result_tree import complete_tree  # noqa: E402

TENANT = "d1" * 16
REPO = "d2" * 16
SPONSOR = "e1" * 16
AUTHOR = "Task Store E2E <task-store@example.invalid>"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


class Harness:
    def __init__(self, fg: str, br: str, root: Path, fmt: str) -> None:
        self.fg = fg
        self.br = br
        self.root = private_dir(root)
        self.fmt = fmt
        self.node = self.root / "node"
        self.source = self.root / "source"
        self.req_dir = private_dir(self.root / "requests")
        self.scope = [str(self.node), TENANT, REPO]
        self.seq = 0
        self.issue_num = 0

        (self.source / "refs/heads").mkdir(parents=True)
        (self.source / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (self.source / "config").write_text(
            "[core]\nbare=true\nrepositoryformatversion="
            + ("0\n" if fmt == "sha1" else "1\n[extensions]\nobjectformat=sha256\n"),
            encoding="utf-8",
        )
        base_tree = complete_tree(
            fmt,
            {b"src/lib.rs": (b"100644", b"pub fn ok() -> bool { true }\n")},
            lambda k, b: loose(self.source, fmt, k, b),
        )
        base_oid = loose(
            self.source,
            fmt,
            "commit",
            f"tree {base_tree}\nauthor {AUTHOR} 1 +0000\ncommitter {AUTHOR} 1 +0000\n\ninitial\n".encode(),
        )
        (self.source / "refs/heads/main").write_text(base_oid + "\n", encoding="utf-8")

        self.run_fg("init", ["init", *self.scope, fmt], expect=0)
        imported = json.loads(
            self.run_fg(
                "import",
                ["import", *self.scope, SPONSOR, "seed", str(self.source), "--json"],
                expect=0,
            ).stdout
        )
        self.incarnation = imported["repository_incarnation_id"]

    def run_fg(
        self,
        label: str,
        args: list[str],
        expect: int | tuple[int, ...] | None = 0,
    ) -> subprocess.CompletedProcess[bytes]:
        self.seq += 1
        proc = subprocess.run(
            [self.fg, *args],
            capture_output=True,
            timeout=90,
        )
        prefix = self.root / f"{self.seq:03d}-{label}"
        prefix.with_suffix(".out").write_bytes(proc.stdout)
        prefix.with_suffix(".err").write_bytes(proc.stderr)
        if expect is not None:
            allowed = (expect,) if isinstance(expect, int) else expect
            require(
                proc.returncode in allowed,
                f"{label}: expected exit in {allowed}, got {proc.returncode}\n"
                f"stdout={proc.stdout.decode(errors='replace')}\n"
                f"stderr={proc.stderr.decode(errors='replace')}",
            )
        return proc

    def spawn_fg(self, args: list[str]) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [self.fg, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def run_br(
        self,
        tracker_dir: Path,
        args: list[str],
        explicit: bool = True,
    ) -> bytes:
        beads_root = tracker_dir / ".beads"
        cmd = [self.br]
        if explicit:
            cmd.extend(
                [
                    "--db",
                    str(beads_root / "beads.db"),
                    "--no-auto-import",
                    "--no-auto-flush",
                ]
            )
        cmd.extend(args)
        env = {
            "PATH": "/usr/bin:/bin",
            "NO_COLOR": "1",
            "TERM": "dumb",
            "BEADS_JSONL": str(beads_root / "issues.jsonl"),
        }
        proc = subprocess.run(
            cmd,
            cwd=tracker_dir,
            env=env,
            capture_output=True,
            timeout=60,
        )
        require(
            proc.returncode == 0,
            f"br {' '.join(args)} failed (rc={proc.returncode}): "
            f"stderr={proc.stderr.decode(errors='replace')}",
        )
        return proc.stdout

    def new_beads_tracker(self, name: str) -> tuple[Path, Path]:
        tdir = private_dir(self.root / f"tracker-{name}")
        self.run_br(tdir, ["init", "--prefix", "fg", "--json"], explicit=False)
        return tdir, tdir / ".beads"

    def create_beads_task(self, tdir: Path, title: str) -> str:
        raw = self.run_br(tdir, ["create", title, "--type", "task", "--json"], explicit=True)
        doc = json.loads(raw)
        self.run_br(tdir, ["sync", "--flush-only", "--json"], explicit=True)
        return doc["id"]

    def advance_authority_head(self, label: str) -> dict:
        self.issue_num += 1
        proc = self.run_fg(
            f"advance-{label}",
            [
                "issue",
                "open",
                *self.scope,
                str(self.issue_num),
                "--trusted-local",
                "--principal",
                SPONSOR,
                "--idempotency-key",
                f"advance-{self.fmt}-{self.issue_num}-{label}",
                "--expected-version",
                "0",
                "--title",
                f"Advance head {label}",
                "--body",
                "Canonical mutation to advance repository authority head.",
                "--object-format",
                self.fmt,
            ],
            expect=0,
        )
        return json.loads(proc.stdout)

    def native_base(self, op: str, task_dir: Path) -> list[str]:
        return [
            "agent",
            "task",
            "native",
            op,
            *self.scope,
            str(task_dir),
            "--trusted-local",
            "--sponsor",
            SPONSOR,
            "--expected-incarnation",
            self.incarnation,
            "--object-format",
            self.fmt,
        ]

    def beads_base(self, op: str, beads_root: Path, task_id: str) -> list[str]:
        return [
            "agent",
            "task",
            op,
            *self.scope,
            task_id,
            "--trusted-local",
            "--sponsor",
            SPONSOR,
            "--beads-root",
            str(beads_root),
            "--br",
            self.br,
            "--object-format",
            self.fmt,
        ]

    def current_authority_head(self, task_dir: Path) -> tuple[str, int]:
        shown = json.loads(
            self.run_fg("show-head", self.native_base("show", task_dir), expect=0).stdout
        )
        ar = shown["authority_receipt"]
        return ar["head_id"], int(ar["generation"])

    def create_native_task(self, name: str) -> tuple[Path, dict]:
        task_dir = private_dir(self.root / f"native-{name}")
        def_path = self.root / f"def-{name}.json"
        def_path.write_text(
            json.dumps(
                {
                    "name": f"task-{name}",
                    "objective": f"Exercise durable task coordination for {name}",
                    "acceptance": "At-most-one claim and exact history recovery",
                    "paths": ["src/lib.rs"],
                    "checks": ["unit-check"],
                }
            ),
            encoding="utf-8",
        )
        out = json.loads(
            self.run_fg(
                f"native-create-{name}",
                [*self.native_base("create", task_dir), "--definition", str(def_path)],
                expect=0,
            ).stdout
        )
        return task_dir, out


def run_format(fg: str, br: str, work: Path, fmt: str) -> dict:
    h = Harness(fg, br, work / fmt, fmt)
    tdir, beads_root = h.new_beads_tracker("main")

    # Shared native task used to verify authority head invariance across task ops
    anchor_task_dir, anchor_created = h.create_native_task("anchor")
    head_before_ac1 = (
        anchor_created["authority_receipt"]["head_id"],
        int(anchor_created["authority_receipt"]["generation"]),
    )

    # =========================================================================
    # AC1: Two real adapter clients contend for one unassigned ready task
    # =========================================================================
    # 1a. Real br 0.7.6 contention (two concurrent fg agent task claim processes)
    beads_id_1 = h.create_beads_task(tdir, f"Contended Beads task ({fmt})")
    b_req_a = h.req_dir / "beads-contend-a.req"
    b_req_b = h.req_dir / "beads-contend-b.req"
    prep_ba = json.loads(
        h.run_fg(
            "beads-prep-a",
            [
                *h.beads_base("prepare-claim", beads_root, beads_id_1),
                "--lease-secs",
                "120",
                "--approval-root",
                "11" * 32,
                "--request-file",
                str(b_req_a),
            ],
            expect=0,
        ).stdout
    )
    prep_bb = json.loads(
        h.run_fg(
            "beads-prep-b",
            [
                *h.beads_base("prepare-claim", beads_root, beads_id_1),
                "--lease-secs",
                "120",
                "--approval-root",
                "22" * 32,
                "--request-file",
                str(b_req_b),
            ],
            expect=0,
        ).stdout
    )
    require(prep_ba["envelope_id"] != prep_bb["envelope_id"], "distinct Beads claimants")
    p1 = h.spawn_fg(
        [
            *h.beads_base("claim", beads_root, beads_id_1),
            "--request-file",
            str(b_req_a),
            "--expected-request",
            prep_ba["request_id"],
            "--expected-run",
            prep_ba["expected_run"],
        ]
    )
    p2 = h.spawn_fg(
        [
            *h.beads_base("claim", beads_root, beads_id_1),
            "--request-file",
            str(b_req_b),
            "--expected-request",
            prep_bb["request_id"],
            "--expected-run",
            prep_bb["expected_run"],
        ]
    )
    out1, err1 = p1.communicate(timeout=90)
    out2, err2 = p2.communicate(timeout=90)
    rc1, rc2 = p1.returncode, p2.returncode
    winners_beads = [
        (prep, json.loads(out))
        for prep, rc, out in [(prep_ba, rc1, out1), (prep_bb, rc2, out2)]
        if rc == 0
    ]
    losers_beads = [
        (prep, rc, out, err)
        for prep, rc, out, err in [
            (prep_ba, rc1, out1, err1),
            (prep_bb, rc2, out2, err2),
        ]
        if rc != 0
    ]
    require(
        len(winners_beads) == 1 and len(losers_beads) == 1,
        f"Beads contention must yield exactly 1 winner, got rc=({rc1},{rc2})\n"
        f"out1={out1.decode(errors='replace')} err1={err1.decode(errors='replace')}\n"
        f"out2={out2.decode(errors='replace')} err2={err2.decode(errors='replace')}",
    )
    beads_winner_prep, beads_winner_doc = winners_beads[0]
    require(beads_winner_doc["status"] == "confirmed", "Beads winner confirmed")
    require(
        beads_winner_doc["outcome"]["export_matches_database"] is True,
        "Beads export matches DB",
    )
    # 1b. Real Native task.journal contention (two concurrent fg agent task native claim)
    n_dir_1, n_created_1 = h.create_native_task("contend")
    pos1 = n_created_1["journal_position"]
    gen1 = n_created_1["snapshot"]["generation"]
    n_req_a = h.req_dir / "native-contend-a.req"
    n_req_b = h.req_dir / "native-contend-b.req"
    prep_na = json.loads(
        h.run_fg(
            "native-prep-a",
            [
                *h.native_base("prepare-claim", n_dir_1),
                "--expected-tail-entries",
                str(pos1["entries"]),
                "--expected-tail-bytes",
                str(pos1["bytes"]),
                "--expected-tail-digest",
                pos1["digest"],
                "--expected-generation",
                gen1,
                "--allow-operations",
                "treefs_workspace,submit_evidence,consume_budget",
                "--budget-bytes",
                "16384",
                "--budget-cpu-micros",
                "20000",
                "--lease-secs",
                "120",
                "--approval-root",
                "33" * 32,
                "--request-file",
                str(n_req_a),
            ],
            expect=0,
        ).stdout
    )
    prep_nb = json.loads(
        h.run_fg(
            "native-prep-b",
            [
                *h.native_base("prepare-claim", n_dir_1),
                "--expected-tail-entries",
                str(pos1["entries"]),
                "--expected-tail-bytes",
                str(pos1["bytes"]),
                "--expected-tail-digest",
                pos1["digest"],
                "--expected-generation",
                gen1,
                "--allow-operations",
                "treefs_workspace,submit_evidence,consume_budget",
                "--budget-bytes",
                "16384",
                "--budget-cpu-micros",
                "20000",
                "--lease-secs",
                "120",
                "--approval-root",
                "44" * 32,
                "--request-file",
                str(n_req_b),
            ],
            expect=0,
        ).stdout
    )
    np1 = h.spawn_fg(
        [
            *h.native_base("claim", n_dir_1),
            "--request-file",
            str(n_req_a),
            "--expected-request",
            prep_na["request"]["request_id"],
            "--expected-run",
            prep_na["request"]["expected_run"],
        ]
    )
    np2 = h.spawn_fg(
        [
            *h.native_base("claim", n_dir_1),
            "--request-file",
            str(n_req_b),
            "--expected-request",
            prep_nb["request"]["request_id"],
            "--expected-run",
            prep_nb["request"]["expected_run"],
        ]
    )
    nout1, nerr1 = np1.communicate(timeout=90)
    nout2, nerr2 = np2.communicate(timeout=90)
    nrc1, nrc2 = np1.returncode, np2.returncode
    native_winners = [
        (prep, req, json.loads(out))
        for prep, req, rc, out in [
            (prep_na, n_req_a, nrc1, nout1),
            (prep_nb, n_req_b, nrc2, nout2),
        ]
        if rc == 0
    ]
    native_losers = [
        (prep, req, rc)
        for prep, req, rc in [(prep_na, n_req_a, nrc1), (prep_nb, n_req_b, nrc2)]
        if rc != 0
    ]
    require(
        len(native_winners) == 1 and len(native_losers) == 1,
        f"Native contention must yield 1 winner, got rc=({nrc1},{nrc2})\n"
        f"nout1={nout1.decode(errors='replace')} nerr1={nerr1.decode(errors='replace')}\n"
        f"nout2={nout2.decode(errors='replace')} nerr2={nerr2.decode(errors='replace')}",
    )
    native_win_prep, native_win_req, native_win_doc = native_winners[0]
    native_lose_prep, native_lose_req, _ = native_losers[0]
    require(native_win_doc["activation"] is not None, "Native winner activated")
    require(
        native_win_doc["snapshot"]["generation"] != gen1,
        "Native winner advanced generation",
    )

    # AC4 invariant check mid-run: ZERO authority head change from AC1 task ops!
    head_after_ac1 = h.current_authority_head(anchor_task_dir)
    require(
        head_after_ac1 == head_before_ac1,
        f"AC1 task writes mutated repository authority head: {head_before_ac1} -> {head_after_ac1}",
    )

    # =========================================================================
    # AC2: Crash before/after flush, duplicate request, expired claim, stale
    #      generation, differing run body, changed authority head
    # =========================================================================
    # 2a. Genuine crash before JSONL flush on real br 0.7.6:
    #     Prepare a Beads claim, then execute ONLY `br update --claim --no-auto-flush`
    #     (exact state after process death between DB commit and JSONL flush!).
    beads_id_2 = h.create_beads_task(tdir, f"Crash-before-flush task ({fmt})")
    stale_export_bytes = (beads_root / "issues.jsonl").read_bytes()
    b_req_2 = h.req_dir / "beads-crash.req"
    prep_b2 = json.loads(
        h.run_fg(
            "beads-prep-crash",
            [
                *h.beads_base("prepare-claim", beads_root, beads_id_2),
                "--lease-secs",
                "120",
                "--approval-root",
                "55" * 32,
                "--request-file",
                str(b_req_2),
            ],
            expect=0,
        ).stdout
    )
    # Simulate process crash right after br update --claim and BEFORE br sync --flush-only!
    h.run_br(
        tdir,
        [
            "update",
            beads_id_2,
            "--claim",
            "--actor",
            prep_b2["actor"],
            "--if-unchanged",
            prep_b2["before_updated_at"],
            "--agent-context",
            prep_b2["agent_context_json"],
            "--json",
        ],
        explicit=True,
    )
    # Fresh-process read-only reconcile MUST exit 4 (needs_reconciliation) without writing!
    reconcile_before_flush = json.loads(
        h.run_fg(
            "beads-reconcile-stale-export",
            [
                *h.beads_base("reconcile", beads_root, beads_id_2),
                "--request-file",
                str(b_req_2),
                "--expected-request",
                prep_b2["request_id"],
                "--expected-run",
                prep_b2["expected_run"],
            ],
            expect=4,
        ).stdout
    )
    require(
        reconcile_before_flush["status"] == "needs_reconciliation"
        and reconcile_before_flush["read_only"] is True,
        "reconcile reports needs_reconciliation without writing",
    )
    require(
        (beads_root / "issues.jsonl").read_bytes() == stale_export_bytes,
        "read-only reconcile must not modify issues.jsonl",
    )
    # Fresh-process claim with exact same request flushes dirty DB idempotently without blind retry!
    flushed_b2 = json.loads(
        h.run_fg(
            "beads-claim-flush-recover",
            [
                *h.beads_base("claim", beads_root, beads_id_2),
                "--request-file",
                str(b_req_2),
                "--expected-request",
                prep_b2["request_id"],
                "--expected-run",
                prep_b2["expected_run"],
            ],
            expect=0,
        ).stdout
    )
    require(
        flushed_b2["status"] == "confirmed"
        and flushed_b2["outcome"]["export_matches_database"] is True,
        "idempotent Beads retry flushed export and confirmed",
    )
    # Duplicate request on already-flushed Beads task also exits 0 idempotently!
    dup_beads = json.loads(
        h.run_fg(
            "beads-dup-claim",
            [
                *h.beads_base("claim", beads_root, beads_id_2),
                "--request-file",
                str(b_req_2),
                "--expected-request",
                prep_b2["request_id"],
                "--expected-run",
                prep_b2["expected_run"],
            ],
            expect=0,
        ).stdout
    )
    require(dup_beads["status"] == "confirmed", "duplicate Beads claim is idempotent")
    reconcile_after_flush = json.loads(
        h.run_fg(
            "beads-reconcile-confirmed",
            [
                *h.beads_base("reconcile", beads_root, beads_id_2),
                "--request-file",
                str(b_req_2),
                "--expected-request",
                prep_b2["request_id"],
                "--expected-run",
                prep_b2["expected_run"],
            ],
            expect=0,
        ).stdout
    )
    require(
        reconcile_after_flush["status"] == "confirmed"
        and reconcile_after_flush["read_only"] is True,
        "fresh-process read-only reconcile confirms after flush",
    )

    # 2b. Duplicate request on Native (idempotent retry, identical journal bytes)
    journal_before_dup = (n_dir_1 / "task.journal").read_bytes()
    dup_native = json.loads(
        h.run_fg(
            "native-dup-claim",
            [
                *h.native_base("claim", n_dir_1),
                "--request-file",
                str(native_win_req),
                "--expected-request",
                native_win_prep["request"]["request_id"],
                "--expected-run",
                native_win_prep["request"]["expected_run"],
            ],
            expect=0,
        ).stdout
    )
    require(
        dup_native["status"] == "persisted"
        and (n_dir_1 / "task.journal").read_bytes() == journal_before_dup,
        "duplicate Native claim is idempotent with identical journal bytes",
    )

    # 2c. Expired claim (Beads + Native)
    beads_id_exp = h.create_beads_task(tdir, f"Expired Beads task ({fmt})")
    b_req_exp = h.req_dir / "beads-expired.req"
    prep_b_exp = json.loads(
        h.run_fg(
            "beads-prep-expired",
            [
                *h.beads_base("prepare-claim", beads_root, beads_id_exp),
                "--lease-secs",
                "1",
                "--approval-root",
                "66" * 32,
                "--request-file",
                str(b_req_exp),
            ],
            expect=0,
        ).stdout
    )
    n_dir_exp, n_created_exp = h.create_native_task("expired")
    n_req_exp = h.req_dir / "native-expired.req"
    prep_n_exp = json.loads(
        h.run_fg(
            "native-prep-expired",
            [
                *h.native_base("prepare-claim", n_dir_exp),
                "--expected-tail-entries",
                str(n_created_exp["journal_position"]["entries"]),
                "--expected-tail-bytes",
                str(n_created_exp["journal_position"]["bytes"]),
                "--expected-tail-digest",
                n_created_exp["journal_position"]["digest"],
                "--expected-generation",
                n_created_exp["snapshot"]["generation"],
                "--allow-operations",
                "treefs_workspace",
                "--budget-bytes",
                "4096",
                "--budget-cpu-micros",
                "5000",
                "--lease-secs",
                "1",
                "--approval-root",
                "67" * 32,
                "--request-file",
                str(n_req_exp),
            ],
            expect=0,
        ).stdout
    )
    time.sleep(2.1)
    h.run_fg(
        "beads-claim-expired",
        [
            *h.beads_base("claim", beads_root, beads_id_exp),
            "--request-file",
            str(b_req_exp),
            "--expected-request",
            prep_b_exp["request_id"],
            "--expected-run",
            prep_b_exp["expected_run"],
        ],
        expect=2,
    )
    h.run_fg(
        "native-claim-expired",
        [
            *h.native_base("claim", n_dir_exp),
            "--request-file",
            str(n_req_exp),
            "--expected-request",
            prep_n_exp["request"]["request_id"],
            "--expected-run",
            prep_n_exp["request"]["expected_run"],
        ],
        expect=2,
    )

    # 2d. Stale generation on Native (refusal twin vs permitted current-gen twin)
    h.run_fg(
        "native-stale-gen",
        [
            *h.native_base("prepare-claim", n_dir_1),
            "--expected-tail-entries",
            str(native_win_doc["journal_position"]["entries"]),
            "--expected-tail-bytes",
            str(native_win_doc["journal_position"]["bytes"]),
            "--expected-tail-digest",
            native_win_doc["journal_position"]["digest"],
            "--expected-generation",
            gen1,  # stale!
            "--allow-operations",
            "treefs_workspace",
            "--budget-bytes",
            "4096",
            "--budget-cpu-micros",
            "5000",
            "--lease-secs",
            "60",
            "--approval-root",
            "68" * 32,
            "--request-file",
            str(h.req_dir / "native-stale.req"),
        ],
        expect=2,
    )

    # 2e. Differing run body (mismatched --expected-run and tampered request file)
    tampered_beads = h.req_dir / "beads-tampered.req"
    raw_b = bytearray(b_req_exp.read_bytes())
    raw_b[-1] ^= 0xFF
    tampered_beads.write_bytes(bytes(raw_b))
    tampered_beads.chmod(0o600)
    h.run_fg(
        "beads-diff-run-body",
        [
            *h.beads_base("claim", beads_root, beads_id_exp),
            "--request-file",
            str(tampered_beads),
            "--expected-request",
            prep_b_exp["request_id"],
            "--expected-run",
            prep_b_exp["expected_run"],
        ],
        expect=2,
    )
    h.run_fg(
        "native-diff-run-body",
        [
            *h.native_base("claim", n_dir_1),
            "--request-file",
            str(native_win_req),
            "--expected-request",
            native_win_prep["request"]["request_id"],
            "--expected-run",
            "99" * 32,  # differing run commitment!
        ],
        expect=2,
    )

    # 2f. Changed repository authority head refuses pending Beads + Native claims
    beads_id_head = h.create_beads_task(tdir, f"Changed-head Beads task ({fmt})")
    b_req_head = h.req_dir / "beads-head.req"
    prep_b_head = json.loads(
        h.run_fg(
            "beads-prep-old-head",
            [
                *h.beads_base("prepare-claim", beads_root, beads_id_head),
                "--lease-secs",
                "120",
                "--approval-root",
                "71" * 32,
                "--request-file",
                str(b_req_head),
            ],
            expect=0,
        ).stdout
    )
    n_dir_head, n_created_head = h.create_native_task("changed-head")
    n_req_head = h.req_dir / "native-head.req"
    prep_n_head = json.loads(
        h.run_fg(
            "native-prep-old-head",
            [
                *h.native_base("prepare-claim", n_dir_head),
                "--expected-tail-entries",
                str(n_created_head["journal_position"]["entries"]),
                "--expected-tail-bytes",
                str(n_created_head["journal_position"]["bytes"]),
                "--expected-tail-digest",
                n_created_head["journal_position"]["digest"],
                "--expected-generation",
                n_created_head["snapshot"]["generation"],
                "--allow-operations",
                "treefs_workspace",
                "--budget-bytes",
                "4096",
                "--budget-cpu-micros",
                "5000",
                "--lease-secs",
                "120",
                "--approval-root",
                "72" * 32,
                "--request-file",
                str(n_req_head),
            ],
            expect=0,
        ).stdout
    )
    # Intentionally advance the repository authority head by +1 generation!
    h.advance_authority_head("ac2")
    h.run_fg(
        "beads-claim-changed-head",
        [
            *h.beads_base("claim", beads_root, beads_id_head),
            "--request-file",
            str(b_req_head),
            "--expected-request",
            prep_b_head["request_id"],
            "--expected-run",
            prep_b_head["expected_run"],
        ],
        expect=2,
    )
    h.run_fg(
        "native-claim-changed-head",
        [
            *h.native_base("claim", n_dir_head),
            "--request-file",
            str(n_req_head),
            "--expected-request",
            prep_n_head["request"]["request_id"],
            "--expected-run",
            prep_n_head["request"]["expected_run"],
        ],
        expect=2,
    )
    # Permitted twin: freshly prepared claim at the new authority head succeeds!
    b_req_head_new = h.req_dir / "beads-head-new.req"
    prep_b_head_new = json.loads(
        h.run_fg(
            "beads-prep-new-head",
            [
                *h.beads_base("prepare-claim", beads_root, beads_id_head),
                "--lease-secs",
                "120",
                "--approval-root",
                "73" * 32,
                "--request-file",
                str(b_req_head_new),
            ],
            expect=0,
        ).stdout
    )
    h.run_fg(
        "beads-claim-new-head",
        [
            *h.beads_base("claim", beads_root, beads_id_head),
            "--request-file",
            str(b_req_head_new),
            "--expected-request",
            prep_b_head_new["request_id"],
            "--expected-run",
            prep_b_head_new["expected_run"],
        ],
        expect=0,
    )

    # =========================================================================
    # AC3: Predecessor history recovery vs missing history + Cross-head
    #      transfer requiring receiver's own persisted plan/claim
    # =========================================================================
    # 3a. Missing history refuses (recover-claim on losing contender returns not_observed)
    lose_rec = json.loads(
        h.run_fg(
            "native-recover-loser",
            [
                *h.native_base("recover-claim", n_dir_1),
                "--request-file",
                str(native_lose_req),
                "--expected-request",
                native_lose_prep["request"]["request_id"],
                "--expected-run",
                native_lose_prep["request"]["expected_run"],
            ],
            expect=2,
        ).stdout
    )
    require(lose_rec["status"] == "not_observed", "unobserved claim refuses recovery")
    # Permitted twin: complete predecessor history recovers winning claim even
    # after release & subsequent head advancement!
    released_1 = json.loads(
        h.run_fg(
            "native-release-1",
            [
                *h.native_base("release", n_dir_1),
                "--request-file",
                str(native_win_req),
                "--expected-request",
                native_win_prep["request"]["request_id"],
                "--expected-run",
                native_win_prep["request"]["expected_run"],
                "--disposition",
                "open",
            ],
            expect=0,
        ).stdout
    )
    require(released_1["status"] == "released", "native release succeeded")
    win_rec = json.loads(
        h.run_fg(
            "native-recover-winner",
            [
                *h.native_base("recover-claim", n_dir_1),
                "--request-file",
                str(native_win_req),
                "--expected-request",
                native_win_prep["request"]["request_id"],
                "--expected-run",
                native_win_prep["request"]["expected_run"],
            ],
            expect=0,
        ).stdout
    )
    require(
        win_rec["status"] == "recovered" and win_rec["original_is_current"] is False,
        "complete predecessor history recovers original claim after release",
    )

    # 3b. Cross-head task transfer + receiver activation requires its own plan/claim
    n_dir_xfer, n_created_xfer = h.create_native_task("xfer")
    xfer_src_req = h.req_dir / "xfer-src.req"
    xfer_src_prep = json.loads(
        h.run_fg(
            "xfer-src-prep",
            [
                *h.native_base("prepare-claim", n_dir_xfer),
                "--expected-tail-entries",
                str(n_created_xfer["journal_position"]["entries"]),
                "--expected-tail-bytes",
                str(n_created_xfer["journal_position"]["bytes"]),
                "--expected-tail-digest",
                n_created_xfer["journal_position"]["digest"],
                "--expected-generation",
                n_created_xfer["snapshot"]["generation"],
                "--allow-operations",
                "treefs_workspace,submit_evidence,consume_budget",
                "--budget-bytes",
                "16384",
                "--budget-cpu-micros",
                "20000",
                "--lease-secs",
                "180",
                "--approval-root",
                "81" * 32,
                "--request-file",
                str(xfer_src_req),
            ],
            expect=0,
        ).stdout
    )
    xfer_src_claim = json.loads(
        h.run_fg(
            "xfer-src-claim",
            [
                *h.native_base("claim", n_dir_xfer),
                "--request-file",
                str(xfer_src_req),
                "--expected-request",
                xfer_src_prep["request"]["request_id"],
                "--expected-run",
                xfer_src_prep["request"]["expected_run"],
            ],
            expect=0,
        ).stdout
    )
    source_plan_id = xfer_src_claim["activation"]["plan_id"]

    # Refusal twin: cross-head transfer at the SAME head (not strict descendant) refuses!
    h.run_fg(
        "xfer-same-head-refused",
        [
            *h.native_base("transfer", n_dir_xfer),
            "--request-file",
            str(xfer_src_req),
            "--expected-request",
            xfer_src_prep["request"]["request_id"],
            "--expected-run",
            xfer_src_prep["request"]["expected_run"],
            "--allow-operations",
            "treefs_workspace",
            "--budget-bytes",
            "8192",
            "--budget-cpu-micros",
            "10000",
            "--lease-secs",
            "120",
            "--receiver-run-file",
            str(h.req_dir / "xfer-same-head.run"),
        ],
        expect=2,
    )

    # Advance repository authority head to strict descendant head H_next!
    h.advance_authority_head("ac3-transfer")
    head_before_ac3_ops = h.current_authority_head(anchor_task_dir)

    # Refusal twin: capability escalation beyond source run refuses AND writes no stray file!
    escalated_run_file = h.req_dir / "xfer-escalated.run"
    h.run_fg(
        "xfer-escalation-refused",
        [
            *h.native_base("transfer", n_dir_xfer),
            "--request-file",
            str(xfer_src_req),
            "--expected-request",
            xfer_src_prep["request"]["request_id"],
            "--expected-run",
            xfer_src_prep["request"]["expected_run"],
            "--allow-operations",
            "treefs_workspace,submit_evidence,consume_budget,read_canonical_object",
            "--budget-bytes",
            "32768",
            "--budget-cpu-micros",
            "40000",
            "--lease-secs",
            "120",
            "--receiver-run-file",
            str(escalated_run_file),
        ],
        expect=2,
    )
    require(
        not escalated_run_file.exists(),
        "refused escalation transfer must not leave a stray receiver run file",
    )

    # Permitted cross-head transfer to attenuated receiver run R2!
    recv_run_file = h.req_dir / "xfer-recv.run"
    xfer_doc = json.loads(
        h.run_fg(
            "xfer-commit",
            [
                *h.native_base("transfer", n_dir_xfer),
                "--request-file",
                str(xfer_src_req),
                "--expected-request",
                xfer_src_prep["request"]["request_id"],
                "--expected-run",
                xfer_src_prep["request"]["expected_run"],
                "--allow-operations",
                "treefs_workspace",
                "--budget-bytes",
                "8192",
                "--budget-cpu-micros",
                "10000",
                "--lease-secs",
                "120",
                "--receiver-run-file",
                str(recv_run_file),
            ],
            expect=0,
        ).stdout
    )
    require(xfer_doc["status"] == "transferred", "cross-head transfer confirmed")
    require(xfer_doc["activation"] is None, "transfer must not activate receiver lease")
    require(xfer_doc["activation_required"] is True, "receiver activation required")
    require(xfer_doc["receiver_plan_inherited"] is False, "source plan never inherited")
    require(xfer_doc["snapshot"]["lease"] is None, "transferred task has no active lease")
    xfer_gen = xfer_doc["transfer"]["resulting_generation"]
    xfer_env = xfer_doc["transfer"]["envelope_id"]
    xfer_pos = xfer_doc["journal_position"]
    recv_run_commitment = xfer_doc["receiver_run"]["commitment"]

    # Refusal twin: bystander run (not the transferred receiver) cannot claim!
    h.run_fg(
        "xfer-bystander-refused",
        [
            *h.native_base("prepare-claim", n_dir_xfer),
            "--expected-tail-entries",
            str(xfer_pos["entries"]),
            "--expected-tail-bytes",
            str(xfer_pos["bytes"]),
            "--expected-tail-digest",
            xfer_pos["digest"],
            "--expected-generation",
            xfer_gen,
            "--allow-operations",
            "treefs_workspace",
            "--budget-bytes",
            "4096",
            "--budget-cpu-micros",
            "5000",
            "--lease-secs",
            "60",
            "--approval-root",
            "82" * 32,
            "--request-file",
            str(h.req_dir / "xfer-bystander.req"),
        ],
        expect=2,
    )

    # Permitted twin: receiver R2 constructs & persists its OWN fresh plan & claim!
    recv_claim_req = h.req_dir / "xfer-recv-claim.req"
    recv_prep = json.loads(
        h.run_fg(
            "xfer-recv-prep",
            [
                *h.native_base("prepare-claim", n_dir_xfer),
                "--expected-tail-entries",
                str(xfer_pos["entries"]),
                "--expected-tail-bytes",
                str(xfer_pos["bytes"]),
                "--expected-tail-digest",
                xfer_pos["digest"],
                "--expected-generation",
                xfer_gen,
                "--receiver-run-file",
                str(recv_run_file),
                "--expected-run",
                recv_run_commitment,
                "--lease-secs",
                "90",
                "--approval-root",
                "83" * 32,
                "--request-file",
                str(recv_claim_req),
            ],
            expect=0,
        ).stdout
    )
    recv_claim = json.loads(
        h.run_fg(
            "xfer-recv-claim",
            [
                *h.native_base("claim", n_dir_xfer),
                "--request-file",
                str(recv_claim_req),
                "--expected-request",
                recv_prep["request"]["request_id"],
                "--expected-run",
                recv_prep["request"]["expected_run"],
            ],
            expect=0,
        ).stdout
    )
    require(recv_claim["status"] == "persisted", "receiver claim persisted")
    require(recv_claim["activation"] is not None, "receiver activated its own lease")
    require(
        recv_claim["activation"]["plan_id"] != source_plan_id,
        "receiver plan must be distinct from source plan",
    )

    # Durable lease/transfer history and passive transfer recovery check
    hist_doc = json.loads(
        h.run_fg("xfer-history", h.native_base("history", n_dir_xfer), expect=0).stdout
    )
    kinds = [e["kind"] for e in hist_doc["entries"]]
    require(
        kinds == ["claim", "cross_head_transfer", "claim"],
        f"expected [claim, cross_head_transfer, claim], got {kinds}",
    )
    rec_xfer = json.loads(
        h.run_fg(
            "xfer-recover",
            [
                *h.native_base("recover-transfer", n_dir_xfer),
                "--expected-envelope",
                xfer_env,
            ],
            expect=0,
        ).stdout
    )
    require(
        rec_xfer["status"] == "recovered" and rec_xfer["transfer_is_current"] is False,
        "historical transfer recovers cleanly after receiver claim",
    )
    # Missing transfer envelope refuses with not_observed
    h.run_fg(
        "xfer-recover-missing",
        [
            *h.native_base("recover-transfer", n_dir_xfer),
            "--expected-envelope",
            "ab" * 32,
        ],
        expect=2,
    )
    # Conflict twin: re-attempting transfer from the superseded source claim
    # returns exit 3 (conflict), reports receiver_run_file=null, and writes NO file!
    conflict_run_file = h.req_dir / "xfer-conflict.run"
    conflict_xfer = json.loads(
        h.run_fg(
            "xfer-conflict-after-claim",
            [
                *h.native_base("transfer", n_dir_xfer),
                "--request-file",
                str(xfer_src_req),
                "--expected-request",
                xfer_src_prep["request"]["request_id"],
                "--expected-run",
                xfer_src_prep["request"]["expected_run"],
                "--allow-operations",
                "treefs_workspace",
                "--budget-bytes",
                "4096",
                "--budget-cpu-micros",
                "5000",
                "--lease-secs",
                "60",
                "--receiver-run-file",
                str(conflict_run_file),
            ],
            expect=3,
        ).stdout
    )
    require(
        conflict_xfer["status"] == "conflict"
        and conflict_xfer["receiver_run_file"] is None
        and not conflict_run_file.exists(),
        "conflicting transfer must exit 3, report receiver_run_file=null, and leave no stray file",
    )

    # =========================================================================
    # AC4: Task writes cannot publish repository authority + real tracker
    #      export agrees with receipted final task state
    # =========================================================================
    head_after_ac3_ops = h.current_authority_head(anchor_task_dir)
    require(
        head_after_ac3_ops == head_before_ac3_ops,
        f"AC3 task/transfer writes mutated repository authority head: {head_before_ac3_ops} -> {head_after_ac3_ops}",
    )
    # Independently query real `br --no-db show` (JSONL export) for BOTH
    # contended Beads task (beads_id_1) and crash-recovered task (beads_id_2)
    for tid, expected_doc in [(beads_id_1, beads_winner_doc), (beads_id_2, flushed_b2)]:
        exported_rows = json.loads(
            h.run_br(tdir, ["--no-db", "show", tid, "--json"], explicit=True)
        )
        require(len(exported_rows) == 1, f"br --no-db show returned 1 row for {tid}")
        row = exported_rows[0]
        outcome = expected_doc["outcome"]
        require(row["status"] == "in_progress", f"export status in_progress for {tid}")
        require(row["assignee"] == outcome["actor"], f"export actor matches receipt for {tid}")
        require(
            row["updated_at"] == outcome["export_updated_at"]
            and row["updated_at"] == outcome["database_updated_at"],
            f"export updated_at matches receipt for {tid}",
        )
        raw_ctx = row["agent_context"]
        ctx = json.loads(raw_ctx) if isinstance(raw_ctx, str) else raw_ctx
        hist_ctx = ctx["frankengit_task_v1"]
        require(
            hist_ctx["envelope_id"] == outcome["envelope_id"]
            and hist_ctx["claimed_generation"] == outcome["claimed_generation"]
            and hist_ctx["previous_generation"] == outcome["previous_generation"],
            f"export agent_context.frankengit_task_v1 matches receipt for {tid}",
        )

    return {
        "AC1": {
            "status": "pass",
            "beads_winner_envelope": beads_winner_doc["outcome"]["envelope_id"],
            "native_winner_generation": native_win_doc["snapshot"]["generation"],
        },
        "AC2": {
            "status": "pass",
            "crash_before_flush_reconcile_exit": 4,
            "post_flush_reconcile_exit": 0,
        },
        "AC3": {
            "status": "pass",
            "transfer_envelope": xfer_env,
            "history_kinds": kinds,
            "source_plan_id": source_plan_id,
            "receiver_plan_id": recv_claim["activation"]["plan_id"],
        },
        "AC4": {
            "status": "pass",
            "authority_head_preserved_ac1": head_after_ac1[0],
            "authority_head_preserved_ac3": head_after_ac3_ops[0],
            "verified_export_tasks": [beads_id_1, beads_id_2],
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fg", required=True)
    parser.add_argument("--br", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--summary", required=True)
    args = parser.parse_args()

    work = Path(args.work).resolve()
    summary = {"bead": "frankengit-audit-agent-task-store-xcu9", "formats": {}}
    for fmt in ("sha1", "sha256"):
        summary["formats"][fmt] = run_format(args.fg, args.br, work, fmt)

    out = Path(args.summary)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
